// Passwortschutz für die Lehrerversion /lehrperson/ (Vercel Routing Middleware) – gleich wie bei den NT-Tools und den Lernspielen.
// Das Passwort steht NICHT im Code, sondern in der Vercel-Umgebungsvariable LEHRER_PASSWORD
// (die bisherige Variable TEST_PASSWORD funktioniert weiterhin, falls LEHRER_PASSWORD fehlt).
// Unter /lehrperson/ liegen Kopien der Startseite und der Trainer: alle Spiele frei, eigener Speicher.
// Die alten Adressen /test/… und /lehrer/… leiten auf /lehrperson/… weiter.
import { next } from '@vercel/functions';

export const config = { matcher: ['/lehrperson', '/lehrperson/:path*', '/lehrer', '/lehrer/:path*', '/test', '/test/:path*'] };

const COOKIE = 'lehrer_auth';
const SALT = 'mathe-tools-lehrperson-v1';

async function hash(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
function getCookie(req, name) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'));
  return m ? m[1] : '';
}
function page(msg) {
  const html = `<!doctype html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><title>Mathe Tools – Lehrpersonen</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f4f6fb;color:#1d2433}
form{width:100%;max-width:360px;background:#fff;border:1px solid #dde2ee;border-radius:14px;padding:26px;display:flex;flex-direction:column;gap:12px}
h1{margin:0;font-size:1.3rem}
p{margin:0;color:#6b7488;font-size:.95rem}
input{padding:11px 12px;border-radius:8px;border:2px solid #dde2ee;font-size:1rem}
input:focus{outline:none;border-color:#3b6df0}
button{padding:11px;border:0;border-radius:8px;background:#3b6df0;color:#fff;font-weight:700;font-size:1rem;cursor:pointer}
.err{color:#c92a2a;font-size:.9rem}
a{color:#3b6df0;font-size:.9rem}
</style></head><body>
<form method="POST">
<h1>🔒 Mathe Tools – Lehrpersonen</h1>
<p>Lehrerversion: alle Spiele freigeschaltet, eigener Speicher. Bitte Passwort eingeben.</p>
<input type="password" name="password" placeholder="Passwort" autocomplete="current-password" autofocus required>
${msg ? '<div class="err">' + msg + '</div>' : ''}
<button type="submit">Anmelden</button>
<a href="/">Zur Seite für SuS</a>
</form></body></html>`;
  return new Response(html, { status: 401, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
}
// Passwort aus der Umgebungsvariable; übliche Schreibvarianten werden akzeptiert, sonst das bisherige TEST_PASSWORD
function getPw() {
  const names = ['LEHRER_PASSWORD', 'LEHRER_PASSWORT', 'LEHRERPASSWORD', 'LEHRERPASSWORT', 'LEHRER_PW'];
  for (const n of names) { const v = (process.env[n] || '').trim(); if (v) return v; }
  try { for (const [k, v] of Object.entries(process.env)) if (/^\s*lehrer_?passw(or[dt])?\s*$/i.test(k) && (v || '').trim()) return v.trim(); } catch (e) { }
  return (process.env.TEST_PASSWORD || '').trim();
}

export default async function middleware(request) {
  const u = new URL(request.url);
  // alte Adressen → /lehrperson/…
  if (/^\/(test|lehrer)(\/|$)/.test(u.pathname)) { u.pathname = u.pathname.replace(/^\/(test|lehrer)/, '/lehrperson'); return Response.redirect(u, 308); }
  const pw = getPw();
  if (!pw) return page('Passwortschutz nicht eingerichtet: Die Vercel-Umgebungsvariable LEHRER_PASSWORD fehlt in diesem Deployment. Seite bleibt gesperrt.');
  const token = await hash(pw + ':' + SALT);
  if (getCookie(request, COOKIE) === token) {
    if (u.pathname === '/lehrperson') { u.pathname = '/lehrperson/'; return Response.redirect(u, 308); } // damit die Links in die Lehrerversion führen
    return next();
  }
  if (request.method === 'POST') {
    let given = '';
    try { given = String((await request.formData()).get('password') || ''); } catch (e) { }
    if (given && (await hash(given.trim() + ':' + SALT)) === token) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: (u.pathname === '/lehrperson' ? '/lehrperson/' : u.pathname) + u.search,
          'Set-Cookie': `${COOKIE}=${token}; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax`,
          'cache-control': 'no-store',
        },
      });
    }
    return page('Falsches Passwort.');
  }
  return page('');
}
