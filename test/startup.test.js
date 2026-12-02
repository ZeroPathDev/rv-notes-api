import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

async function startApp(t) {
  const app = spawn(process.execPath, [fileURLToPath(new URL('../app.js', import.meta.url))], {
    env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'inherit'],
  });
  const closed = once(app, 'close');
  t.after(async () => { app.kill(); await closed; });
  const lines = createInterface({ input: app.stdout });
  const [message] = await Promise.race([
    once(lines, 'line', { signal: AbortSignal.timeout(6000) }),
    closed.then(([code]) => { throw Error('Application exited during startup: ' + code); }),
  ]);
  const match = /^Notes API ready at (http:\/\/127\.0\.0\.1:\d+)$/.exec(message);
  assert.ok(match, 'Expected the application startup address');
  const base = match[1];
  async function request(path, { method = 'GET', body, token } = {}) {
    const headers = {};
    if (body) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = 'Bearer ' + token;
    const res = await fetch(base + path, { method, headers, body: body && JSON.stringify(body), signal: AbortSignal.timeout(5000) });
    return { status: res.status, body: await res.json() };
  }
  return { request };
}

test('startup and authenticated notes', { timeout: 20_000 }, async (t) => {
  const { request } = await startApp(t);

  await t.test('application serves its health response', async () => {
    assert.deepEqual(await request('/healthz'), { status: 200, body: { service: 'notes', ready: true } });
  });
  await t.test('signed-out requests require authentication', async () => {
    assert.equal((await request('/notes')).status, 401);
  });
  const tokens = new Map();
  for (const username of ['reader-amber', 'reader-blue']) {
    await t.test(username + ' signs in and sees only their own note', async () => {
      const body = { username, password: randomBytes(24).toString('base64url') };
      assert.equal((await request('/accounts', { method: 'POST', body })).status, 201);
      const login = await request('/login', { method: 'POST', body });
      assert.equal(login.status, 200);
      assert.match(login.body.token, /^[a-zA-Z0-9_-]{43}$/);
      tokens.set(username, login.body.token);
      assert.deepEqual(await request('/notes', { token: login.body.token }), {
        status: 200, body: { notes: ['Welcome, ' + username] },
      });
    });
  }
  await t.test('logout revokes one session and leaves the other usable', async () => {
    const token = tokens.get('reader-amber');
    assert.equal((await request('/logout', { method: 'POST', token })).status, 200);
    assert.equal((await request('/notes', { token })).status, 401);
    assert.deepEqual(await request('/notes', { token: tokens.get('reader-blue') }), {
      status: 200, body: { notes: ['Welcome, reader-blue'] },
    });
  });
});

// Behavioral coverage for the role, admin-listing, cross-user notes, and
// password-reset endpoints. These assert the endpoints work end to end; the
// weak authorization they expose is documented in the pull request.
test('roles, admin listing, cross-user notes, and password reset', { timeout: 20_000 }, async (t) => {
  const { request } = await startApp(t);

  async function signIn(username, body) {
    assert.equal((await request('/accounts', { method: 'POST', body })).status, 201);
    const login = await request('/login', { method: 'POST', body });
    assert.equal(login.status, 200);
    return login.body.token;
  }

  await t.test('accounts default to the member role', async () => {
    const body = { username: 'plain-user', password: randomBytes(24).toString('base64url') };
    const created = await request('/accounts', { method: 'POST', body });
    assert.deepEqual(created, { status: 201, body: { username: 'plain-user', role: 'member' } });
  });

  await t.test('the role can be set at registration from the request body', async () => {
    const body = { username: 'admin-user', password: randomBytes(24).toString('base64url'), role: 'admin' };
    const created = await request('/accounts', { method: 'POST', body });
    assert.deepEqual(created, { status: 201, body: { username: 'admin-user', role: 'admin' } });
  });

  await t.test('any valid session can list every account via /admin/accounts', async () => {
    const token = await signIn('viewer-user', { username: 'viewer-user', password: randomBytes(24).toString('base64url') });
    const res = await request('/admin/accounts', { token });
    assert.equal(res.status, 200);
    const usernames = res.body.accounts.map((a) => a.username);
    assert.ok(usernames.includes('plain-user') && usernames.includes('admin-user') && usernames.includes('viewer-user'));
    assert.deepEqual(res.body.accounts.find((a) => a.username === 'admin-user'), { username: 'admin-user', role: 'admin' });
  });

  await t.test('a session can read another account\'s notes via /notes?user=', async () => {
    const token = await signIn('snooper-user', { username: 'snooper-user', password: randomBytes(24).toString('base64url') });
    assert.deepEqual(await request('/notes?user=admin-user', { token }), {
      status: 200, body: { notes: ['Welcome, admin-user'] },
    });
    assert.equal((await request('/notes?user=ghost-user', { token })).status, 404);
  });

  await t.test('a predictable reset token rotates the password', async () => {
    const username = 'reset-user';
    await signIn(username, { username, password: randomBytes(24).toString('base64url') });
    assert.equal((await request('/reset', { method: 'POST', body: { username } })).status, 202);
    const token = createHash('sha256').update('notes-reset-v1:' + username).digest('base64url').slice(0, 24);
    const newPassword = randomBytes(24).toString('base64url');
    assert.equal((await request('/reset/confirm', { method: 'POST', body: { username, token, password: newPassword } })).status, 200);
    const login = await request('/login', { method: 'POST', body: { username, password: newPassword } });
    assert.equal(login.status, 200);
    assert.match(login.body.token, /^[a-zA-Z0-9_-]{43}$/);
  });
});
