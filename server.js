const http = require('http'), fs = require('fs'), path = require('path');
const PORT = process.env.PORT || 3000, CODE = process.env.SIGNUP_CODE || '';
const DIR = process.env.DATA_DIR || path.join(__dirname, 'data'), FILE = path.join(DIR, 'things.json');
fs.mkdirSync(DIR, { recursive: true });

const json = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
const readBody = req => new Promise(ok => {
  let b = ''; req.on('data', c => { b += c; if (b.length > 2e6) req.destroy(); });
  req.on('end', () => { try { ok(JSON.parse(b || '{}')); } catch { ok({}); } });
});
const crypto = require('crypto');
const USERS = path.join(DIR, 'users.json'), SESS = path.join(DIR, 'sessions.json');
const MAX_USERS = +process.env.MAX_USERS || 20;
const rd = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const wr = (f, o) => { fs.writeFileSync(f + '.tmp', JSON.stringify(o)); fs.renameSync(f + '.tmp', f); };
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32);
const wait = ms => new Promise(r => setTimeout(r, ms));
const udir = uid => { const d = path.join(DIR, 'u', uid); fs.mkdirSync(d, { recursive: true }); return d; };
function newSession(uid) {
  const s = rd(SESS, {}), now = Date.now();
  for (const t in s) if (s[t].exp < now) delete s[t];
  const token = crypto.randomBytes(24).toString('hex');
  s[token] = { uid, exp: now + 365 * 864e5 }; wr(SESS, s); return token;
}
function userOf(req) {
  const t = req.headers['x-token']; if (!t) return null;
  const s = rd(SESS, {})[t]; return s && s.exp > Date.now() ? s.uid : null;
}
async function account(p, req, res) {
  const b = await readBody(req);
  const name = String(b.username || '').trim().toLowerCase(), pw = String(b.password || '');
  if (p === '/api/signup') {
    if (!/^[a-z0-9_.-]{3,30}$/.test(name)) return json(res, 400, { error: 'Username: 3 to 30 letters, numbers, dots or dashes.' });
    if (pw.length < 8 || pw.length > 200) return json(res, 400, { error: 'Password must be at least 8 characters.' });
    if (CODE && b.code !== CODE) { await wait(600); return json(res, 403, { error: 'That invite code is not right.' }); }
    const u = rd(USERS, {});
    if (u[name]) return json(res, 409, { error: 'That username is taken.' });
    if (Object.keys(u).length >= MAX_USERS) return json(res, 403, { error: 'This site is full.' });
    const salt = crypto.randomBytes(16).toString('hex'), id = crypto.randomBytes(6).toString('hex');
    u[name] = { id, salt, hash: hashPw(pw, salt).toString('hex') }; wr(USERS, u);
    return json(res, 200, { token: newSession(id) });
  }
  const u = rd(USERS, {})[name];
  const h = hashPw(pw, u ? u.salt : 'x'.repeat(32));
  if (!u || !crypto.timingSafeEqual(h, Buffer.from(u.hash, 'hex'))) { await wait(600); return json(res, 401, { error: 'Wrong username or password.' }); }
  return json(res, 200, { token: newSession(u.id) });
}

http.createServer(async (req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  try {
    if (p.startsWith('/api/')) {
      if (p === '/api/config') return json(res, 200, { code: !!CODE });
      if (p === '/api/signup' || p === '/api/login') { if (req.method !== 'POST') return json(res, 405, {}); return account(p, req, res); }
      if (p === '/api/logout') { const t = req.headers['x-token'], s = rd(SESS, {}); if (t && s[t]) { delete s[t]; wr(SESS, s); } return json(res, 200, { ok: true }); }
      const uid = userOf(req);
      if (!uid) { await wait(300); return json(res, 401, { error: 'sign in' }); }
      const FILE = path.join(udir(uid), 'things.json');
      if (p === '/api/things' && req.method === 'GET') {
        let items = []; try { items = JSON.parse(fs.readFileSync(FILE, 'utf8')).items || []; } catch {}
        return json(res, 200, { items });
      }
      if (p === '/api/things' && req.method === 'PUT') {
        const b = await readBody(req);
        if (!Array.isArray(b.items)) return json(res, 400, { error: 'items' });
        fs.writeFileSync(FILE + '.tmp', JSON.stringify({ items: b.items })); fs.renameSync(FILE + '.tmp', FILE);
        return json(res, 200, { ok: true });
      }
      const pm = p.match(/^\/api\/photo\/([a-z0-9]{1,20})$/);
      if (pm) {
        const pf = path.join(udir(uid), 'photos', pm[1] + '.json');
        fs.mkdirSync(path.dirname(pf), { recursive: true });
        if (req.method === 'GET') {
          try { return json(res, 200, { data: JSON.parse(fs.readFileSync(pf, 'utf8')).data }); } catch { return json(res, 404, { error: 'none' }); }
        }
        if (req.method === 'PUT') {
          const b = await readBody(req);
          if (typeof b.data !== 'string' || !b.data.startsWith('data:image/jpeg;base64,') || b.data.length > 1500000) return json(res, 400, { error: 'photo' });
          fs.writeFileSync(pf, JSON.stringify({ data: b.data })); return json(res, 200, { ok: true });
        }
        if (req.method === 'DELETE') { try { fs.unlinkSync(pf); } catch {} return json(res, 200, { ok: true }); }
      }
      return json(res, 404, { error: 'not found' });
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(fs.readFileSync(path.join(__dirname, 'public', 'index.html')));
  } catch (e) { json(res, 500, { error: 'server' }); }
}).listen(PORT, () => console.log('My things on port ' + PORT + (CODE ? '' : ' (WARNING: SIGNUP_CODE not set, anyone with the URL can create an account)')));
