import ts from 'typescript';

export interface ParserInput {
  path: string;
  text: string;
}

function scriptKind(fileName: string): ts.ScriptKind {
  if (/\.tsx$/i.test(fileName)) return ts.ScriptKind.TSX;
  if (/\.[cm]?ts$/i.test(fileName)) return ts.ScriptKind.TS;
  if (/\.jsx$/i.test(fileName)) return ts.ScriptKind.JSX;
  return ts.ScriptKind.JS;
}

/**
 * Surface syntax errors from the parser-backed JavaScript/TypeScript frontend.
 * The scanner may still produce partial findings, but a malformed file must not
 * be represented as fully analysed.
 */
export function inspectParserCoverage(inputs: readonly ParserInput[]): string[] {
  const notes: string[] = [];
  for (const input of inputs) {
    const source = ts.createSourceFile(
      input.path,
      input.text,
      ts.ScriptTarget.Latest,
      true,
      scriptKind(input.path),
    );
    const diagnostics = (
      source as ts.SourceFile & { parseDiagnostics: readonly ts.Diagnostic[] }
    ).parseDiagnostics;
    const count = diagnostics.length;
    if (count > 0) {
      notes.push(
        `Parser coverage incomplete for ${input.path}: TypeScript parser reported ${count} syntax diagnostic(s); AST analysis may be partial.`,
      );
    }
  }
  return notes;
}
