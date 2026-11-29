import { describe, expect, it } from 'vitest';
import { analyseLineTaint } from '../src/scanners/code/linetaint.js';

const classes = (text: string, file: string): string[] =>
  analyseLineTaint(text, file).map((f) => `${f.class}@${f.line}`);

describe('PHP taint', () => {
  it('follows a request value through interpolation into a query', () => {
    const php = [
      '<?php',
      '$id = $_REQUEST[ "id" ];',
      '$query = "SELECT * FROM users WHERE user_id = \'$id\';";',
      '$result = mysqli_query($conn, $query);',
    ].join('\n');
    expect(classes(php, 'a.php')).toEqual(['sql@4']);
  });

  it('treats escaping without quotes as still injectable, but not inside quotes', () => {
    const bare =
      '<?php\n$id = $_POST["id"];\n$id = mysqli_real_escape_string($c, $id);\n$q = "SELECT * FROM u WHERE id = $id;";\nmysqli_query($c, $q);';
    expect(classes(bare, 'a.php')).toEqual(['sql@5']);
    const quoted =
      '<?php\n$id = $_POST["id"];\n$id = mysqli_real_escape_string($c, $id);\n$q = "SELECT * FROM u WHERE id = \'$id\';";\nmysqli_query($c, $q);';
    expect(classes(quoted, 'a.php')).toEqual([]);
  });

  it('is quiet for casts, prepared statements and html escaping', () => {
    const php = [
      '<?php',
      '$id = (int) $_GET["id"];',
      '$q = "SELECT * FROM u WHERE id = $id";',
      'mysqli_query($c, $q);',
      '$st = $db->prepare("SELECT * FROM u WHERE id = :id");',
      'echo htmlspecialchars($_GET["name"]);',
    ].join('\n');
    expect(classes(php, 'a.php')).toEqual([]);
  });

  it('does not trust HTML escaping for SQL or shell escaping for unrelated sinks', () => {
    const php = [
      '<?php',
      '$name = htmlspecialchars($_GET["name"]);',
      '$q = "SELECT * FROM users WHERE name = \'" . $name . "\'";',
      'mysqli_query($conn, $q);',
    ].join('\n');
    expect(classes(php, 'a.php')).toEqual(['sql@4']);

    const weakSqlEscape =
      '<?php\n$id = addslashes($_GET["id"]);\n$q = "SELECT * FROM users WHERE id = \'" . $id . "\'";\nmysqli_query($conn, $q);';
    expect(classes(weakSqlEscape, 'a.php')).toEqual(['sql@4']);

    const shellSafe = '<?php\n$arg = escapeshellarg($_GET["host"]);\nshell_exec("ping " . $arg);';
    expect(classes(shellSafe, 'a.php')).toEqual([]);
  });

  it('detects reflected output, redirects, commands and includes', () => {
    const php = [
      '<?php',
      '$html .= "<pre>Hello " . $_GET["name"] . "</pre>";',
      'header("location: " . $_GET["redirect"]);',
      'shell_exec("ping " . $_REQUEST["ip"]);',
      'include($_GET["page"]);',
    ].join('\n');
    expect(classes(php, 'a.php').sort()).toEqual(['command@4', 'path@5', 'redirect@3', 'xss@2']);
  });

  it('keeps a review candidate when validation control flow cannot be proven', () => {
    const php = '<?php\n$ip = $_REQUEST["ip"];\nis_numeric($ip);\nshell_exec("ping " . $ip);';
    expect(classes(php, 'a.php')).toEqual(['command@4']);
  });

  it('does not let an unrelated upload check suppress a separate upload sink', () => {
    const php =
      '<?php\ngetimagesize($otherFile);\nmove_uploaded_file($_FILES["f"]["tmp_name"], $destination);';
    expect(classes(php, 'a.php')).toEqual(['upload@3']);
  });

  it('flags an upload handler with no type or content validation', () => {
    const bad =
      '<?php\n$p = "up/" . basename($_FILES["f"]["name"]);\nmove_uploaded_file($_FILES["f"]["tmp_name"], $p);';
    expect(classes(bad, 'u.php')).toEqual(['upload@3']);
    const good = `${bad}\n$info = getimagesize($_FILES["f"]["tmp_name"]);`;
    // Presence of a validation call elsewhere is not proof it protects the uploaded file.
    expect(classes(good, 'u.php')).toEqual(['upload@3']);
  });

  it('does not carry taint across function boundaries or into unrelated results', () => {
    const php =
      '<?php\nfunction a() { $x = $_GET["x"]; }\nfunction b() { echo $x; }\n$r = mysqli_query($c, "SELECT 1");\necho $r;';
    expect(classes(php, 'a.php')).toEqual([]);
  });
});

describe('Python taint', () => {
  it('follows request data into execute() but not bound parameters', () => {
    const bad =
      'def h():\n    name = request.args.get("n")\n    q = f"SELECT * FROM t WHERE n = \'{name}\'"\n    cur.execute(q)\n';
    expect(classes(bad, 'a.py')).toEqual(['sql@4']);
    const good =
      'def h():\n    name = request.args.get("n")\n    cur.execute("SELECT * FROM t WHERE n = %s", (name,))\n';
    expect(classes(good, 'a.py')).toEqual([]);
  });

  it('recognises common Django, FastAPI/Starlette and Tornado request sources', () => {
    const django =
      'def view(request):\n    value = request.META["HTTP_X_NAME"]\n    return HttpResponse(value)';
    expect(classes(django, 'view.py')).toEqual(['xss@3']);

    const starlette =
      'async def endpoint(request):\n    value = request.path_params["item"]\n    os.system("tool " + value)';
    expect(classes(starlette, 'view.py')).toEqual(['command@3']);

    const tornado =
      'def get(self):\n    value = self.get_query_argument("name")\n    os.system("tool " + value)';
    expect(classes(tornado, 'view.py')).toEqual(['command@3']);
  });

  it('does not trust HTML escaping for SQL and keeps shell quoting sink-specific', () => {
    const sql =
      'def h():\n    name = html.escape(request.args["name"])\n    cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n';
    expect(classes(sql, 'a.py')).toEqual(['sql@3']);

    const command =
      'def h():\n    arg = shlex.quote(request.args["cmd"])\n    os.system("tool " + arg)\n';
    expect(classes(command, 'a.py')).toEqual([]);
  });

  it('detects command, deserialisation, redirect and SSRF sinks', () => {
    const py = [
      'def h():',
      '    host = request.form["h"]',
      '    os.system("ping " + host)',
      '    pickle.loads(request.data)',
      '    return redirect(request.args["next"])',
      '    requests.get(request.args["u"])',
    ].join('\n');
    expect(classes(py, 'a.py').sort()).toEqual([
      'command@3',
      'deserialization@4',
      'redirect@5',
      'ssrf@6',
    ]);
  });

  it('respects coercion and escaping helpers', () => {
    const py =
      'def h():\n    n = int(request.args["n"])\n    cur.execute("SELECT * FROM t WHERE id = " + str(n))\n    return "<p>" + html.escape(request.args["x"]) + "</p>"\n';
    expect(classes(py, 'a.py')).toEqual([]);
  });

  it('does not mistake regular-expression escaping for HTML escaping', () => {
    const py =
      'def h():\n    value = re.escape(request.args["x"])\n    return "<p>" + value + "</p>"\n';
    expect(classes(py, 'a.py')).toEqual(['xss@3']);
  });

  it('tracks Java request parameters into JDBC queries', () => {
    const java = [
      'public void handler(HttpServletRequest request) {',
      '  String name = request.getParameter("name");',
      '  String query = "SELECT * FROM users WHERE name = " + name;',
      '  statement.executeQuery(query);',
      '}',
    ].join('\n');
    expect(classes(java, 'Handler.java')).toEqual(['sql@4']);
  });

  it('tracks Go request values into database queries', () => {
    const go = [
      'func handler(w http.ResponseWriter, r *http.Request) {',
      '  name := r.FormValue("name")',
      '  query := "SELECT * FROM users WHERE name = " + name',
      '  db.Query(query)',
      '}',
    ].join('\n');
    expect(classes(go, 'handler.go')).toEqual(['sql@4']);
  });

  it('tracks ASP.NET request values into raw Entity Framework SQL', () => {
    const csharp = [
      'public IActionResult Get() {',
      '  var name = Request.Query["name"];',
      '  var query = "SELECT * FROM users WHERE name = " + name;',
      '  db.ExecuteSqlRaw(query);',
      '}',
    ].join('\n');
    expect(classes(csharp, 'Controller.cs')).toEqual(['sql@4']);
  });

  it('tracks Rails params into ActiveRecord raw SQL', () => {
    const ruby = [
      'def show',
      '  name = params[:name]',
      '  query = "SELECT * FROM users WHERE name = " + name',
      '  ActiveRecord::Base.connection.execute(query)',
      'end',
    ].join('\n');
    expect(classes(ruby, 'controller.rb')).toEqual(['sql@4']);
  });

  it('recognises Laravel and Symfony request sources and raw SQL sinks', () => {
    const laravel = [
      '<?php',
      'function show() {',
      '  $name = request()->input("name");',
      '  echo $name;',
      '}',
    ].join('\\n');
    expect(classes(laravel, 'Controller.php')).toEqual(['xss@4']);

    const symfony = [
      '<?php',
      'function search($request) {',
      '  $name = $request->query->get("name");',
      '  DB::select("SELECT * FROM users WHERE name = " . $name);',
      '}',
    ].join('\\n');
    expect(classes(symfony, 'Controller.php')).toEqual(['sql@4']);
  });

  it('recognises async Python HTTP clients as SSRF sinks', () => {
    const python = [
      'async def proxy(request):',
      '    target = request.query_params["url"]',
      '    await client.get(target)',
    ].join('\\n');
    expect(classes(python, 'proxy.py')).toEqual(['ssrf@3']);
  });

  it('ignores other languages', () => {
    expect(classes('$id = $_GET["id"];', 'a.txt')).toEqual([]);
  });
});
