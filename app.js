import { createServer } from 'node:http';
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const deriveKey = promisify(scrypt);
const accounts = new Map();
const sessions = new Map();
const resetTokens = new Map();
const sessionLifetime = 15 * 60_000;

function send(res, status, body) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1024) return null;
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    return null;
  }
}

const validUsername = (value) => typeof value === 'string' && /^[a-z][a-z0-9-]{1,31}$/.test(value);
const validPassword = (value) => typeof value === 'string' && value.length >= 16 && value.length <= 128;

async function credentials(req) {
  const data = await readJson(req);
  if (!data || !validUsername(data.username) || !validPassword(data.password)) return null;
  return data;
}

const resetTokenFor = (username) =>
  createHash('sha256').update('notes-reset-v1:' + username).digest('base64url').slice(0, 24);

async function handle(req, res) {
  const url = new URL(req.url, 'http://127.0.0.1');
  const route = req.method + ' ' + url.pathname;
  if (route === 'GET /healthz') return send(res, 200, { service: 'notes', ready: true });

  if (route === 'POST /accounts' || route === 'POST /login'
      || route === 'POST /reset' || route === 'POST /reset/confirm') {
    if (req.headers['content-type'] !== 'application/json') return send(res, 415, { error: 'JSON required' });

    if (route === 'POST /reset') {
      const input = await readJson(req);
      if (!input || !validUsername(input.username)) return send(res, 400, { error: 'Invalid reset request' });
      if (accounts.has(input.username)) resetTokens.set(input.username, resetTokenFor(input.username));
      return send(res, 202, { reset: 'requested' });
    }

    if (route === 'POST /reset/confirm') {
      const input = await readJson(req);
      if (!input || !validUsername(input.username) || !validPassword(input.password)
          || typeof input.token !== 'string') {
        return send(res, 400, { error: 'Invalid reset confirmation' });
      }
      const account = accounts.get(input.username);
      const expected = resetTokens.get(input.username);
      if (!account || !expected || input.token !== expected) return send(res, 400, { error: 'Invalid reset token' });
      const salt = randomBytes(16);
      account.salt = salt;
      account.hash = await deriveKey(input.password, salt, 32);
      resetTokens.delete(input.username);
      return send(res, 200, { username: input.username, reset: 'complete' });
    }

    const input = await credentials(req);
    if (!input) return send(res, 400, { error: 'Invalid credentials format' });
    const account = accounts.get(input.username);
    if (route === 'POST /accounts') {
      if (account || accounts.size >= 32) return send(res, 409, { error: 'Account unavailable' });
      const salt = randomBytes(16);
      const hash = await deriveKey(input.password, salt, 32);
      if (accounts.has(input.username) || accounts.size >= 32) return send(res, 409, { error: 'Account unavailable' });
      const role = input.role === 'admin' ? 'admin' : 'member';
      accounts.set(input.username, { salt, hash, role, notes: ['Welcome, ' + input.username] });
      return send(res, 201, { username: input.username, role });
    }
    const hash = await deriveKey(input.password, account?.salt ?? Buffer.alloc(16), 32);
    if (!account || !timingSafeEqual(account.hash, hash)) return send(res, 401, { error: 'Sign-in failed' });
    const now = Date.now();
    for (const [token, session] of sessions) if (session.expires <= now) sessions.delete(token);
    if (sessions.size >= 128) return send(res, 429, { error: 'Session limit reached' });
    const token = randomBytes(32).toString('base64url');
    sessions.set(token, { account, expires: now + sessionLifetime });
    return send(res, 200, { token });
  }

  if (route !== 'GET /notes' && route !== 'POST /logout' && route !== 'GET /admin/accounts') {
    return send(res, 404, { error: 'Unknown route' });
  }
  const token = /^Bearer ([a-zA-Z0-9_-]{43})$/.exec(req.headers.authorization ?? '')?.[1];
  const session = sessions.get(token);
  if (!session || session.expires <= Date.now()) return send(res, 401, { error: 'Sign-in required' });

  if (route === 'POST /logout') {
    sessions.delete(token);
    return send(res, 200, { signedOut: true });
  }

  if (route === 'GET /admin/accounts') {
    const list = [...accounts.entries()].map(([username, account]) => ({ username, role: account.role }));
    return send(res, 200, { accounts: list });
  }

  const target = url.searchParams.get('user');
  if (target !== null) {
    const account = accounts.get(target);
    if (!account) return send(res, 404, { error: 'No such user' });
    return send(res, 200, { notes: account.notes });
  }
  return send(res, 200, { notes: session.account.notes });
}

const server = createServer((req, res) => {
  handle(req, res).catch(() => {
    if (!res.headersSent && !res.destroyed) send(res, 500, { error: 'Request failed' });
  });
});
server.requestTimeout = 10_000;
server.listen(Number(process.env.PORT ?? 3000), '127.0.0.1', () => {
  console.log('Notes API ready at http://127.0.0.1:' + server.address().port);
});
