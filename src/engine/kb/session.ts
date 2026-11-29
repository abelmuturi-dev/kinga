import { ex, REF, type TopicMap } from './types.js';

/** Guidance for authenticated-scan findings. */
export const SESSION_TOPICS: TopicMap = {
  'session-fixation': {
    cwe: ['CWE-384'],
    owasp: ['A07'],
    effort: 'minutes',
    summary:
      'Issue a brand-new session identifier at the moment a user signs in (and when privileges change).',
    why: 'If the session ID stays the same across login, an attacker who got the victim to use a known ID (a crafted link, a cookie set from a sibling subdomain) shares the logged-in session.',
    steps: [
      'Regenerate the session ID immediately after successful authentication, and after MFA.',
      'Invalidate the old session on the server, not just in the browser.',
      'Do the same on privilege changes such as role elevation.',
    ],
    examples: [
      ex(
        'express',
        'javascript',
        'Express (express-session)',
        `req.session.regenerate((err) => {
  if (err) return next(err);
  req.session.userId = user.id;
  req.session.save(() => res.redirect('/account'));
});`,
      ),
      ex(
        'django',
        'python',
        'Django',
        `from django.contrib.auth import login
login(request, user)  # cycles the session key; do not set session data before this call`,
      ),
      ex(
        'spring',
        'java',
        'Spring Security',
        `http.sessionManagement(s -> s.sessionFixation(f -> f.migrateSession())); // the default; do not disable`,
      ),
    ],
    verify:
      'Note the session cookie before login and after login (browser dev tools): the values must differ.',
    references: [REF.owasp('Session_Management_Cheat_Sheet'), REF.cwe(384)],
  },
};
