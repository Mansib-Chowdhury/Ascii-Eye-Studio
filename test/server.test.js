const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const test = require('node:test');
const { createApp, normalizePhone } = require('../server');

test('phone numbers are normalized to international format', () => {
  assert.equal(normalizePhone(' +1 (555) 123-4567 '), '+15551234567');
  assert.equal(normalizePhone('555-123-4567'), null);
  assert.equal(normalizePhone('not a phone'), null);
});

test('signup is required, passwords stay private, and admin roster is protected', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ascii-eye-test-'));
  const accountFile = path.join(directory, 'accounts.json');
  const { app } = createApp({
    accountFile,
    sessionSecret: 'test-secret-with-more-than-thirty-two-bytes',
    adminPassword: 'a-unique-admin-password-long-enough',
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  async function send(url, { cookie, ...options } = {}) {
    const response = await fetch(`${baseUrl}${url}`, {
      ...options,
      headers: {
        Origin: baseUrl,
        ...(cookie ? { Cookie: cookie } : {}),
        ...options.headers
      },
      redirect: 'manual'
    });
    const cookieParts = response.headers.getSetCookie().map(value => value.split(';')[0]);
    return {
      response,
      cookie: cookieParts.length ? cookieParts.join('; ') : cookie
    };
  }
  const json = body => ({
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });

  const unauthenticated = await send('/');
  assert.equal(unauthenticated.response.status, 302);
  assert.equal(unauthenticated.response.headers.get('location'), '/signup');
  const signupPage = await send('/signup');
  assert.equal(signupPage.response.status, 200);
  assert.match(await signupPage.response.text(), /name="phone"/);
  const adminPage = await send('/admin');
  assert.equal(adminPage.response.status, 200);
  assert.match(await adminPage.response.text(), /Sign-up roster/);

  const invalid = await send('/api/signup', json({
    phone: '5551234567',
    password: 'a sufficiently long password'
  }));
  assert.equal(invalid.response.status, 400);
  const overlong = await send('/api/signup', json({
    phone: '+15551234567',
    password: 'a'.repeat(73)
  }));
  assert.equal(overlong.response.status, 400);

  const created = await send('/api/signup', json({
    phone: '+1 (555) 123-4567',
    password: 'a sufficiently long password'
  }));
  assert.equal(created.response.status, 201);
  const storedUsers = JSON.parse(fs.readFileSync(accountFile, 'utf8'));
  const storedPasswordHash = storedUsers[0].passwordHash;
  assert.equal(fs.statSync(accountFile).mode & 0o777, 0o600);
  assert.notEqual(storedPasswordHash, 'a sufficiently long password');
  assert.match(storedPasswordHash, /^\$2[aby]\$/);
  const userCookie = created.cookie;
  assert.ok(userCookie);

  const studio = await send('/', { cookie: userCookie });
  assert.equal(studio.response.status, 200);
  assert.match(await studio.response.text(), /ASCII Eye/);

  const duplicate = await send('/api/signup', json({
    phone: '+15551234567',
    password: 'a sufficiently long password'
  }));
  assert.equal(duplicate.response.status, 409);

  const deniedRoster = await send('/api/admin/users', { cookie: userCookie });
  assert.equal(deniedRoster.response.status, 401);

  const deniedOrigin = await send('/api/admin/login', {
    ...json({ password: 'a-unique-admin-password-long-enough' }),
    headers: { 'Content-Type': 'application/json', Origin: 'https://attacker.example' }
  });
  assert.equal(deniedOrigin.response.status, 403);

  const adminLogin = await send('/api/admin/login', json({
    password: 'a-unique-admin-password-long-enough'
  }));
  assert.equal(adminLogin.response.status, 200);
  const adminAtStudio = await send('/', { cookie: adminLogin.cookie });
  assert.equal(adminAtStudio.response.status, 302);
  const adminRoster = await send('/api/admin/users', { cookie: adminLogin.cookie });
  assert.equal(adminRoster.response.status, 200);
  const roster = await adminRoster.response.json();
  assert.equal(roster.users.length, 1);
  assert.equal(roster.users[0].phone, '+15551234567');
  assert.ok(roster.users[0].createdAt);
  assert.equal(JSON.stringify(roster).includes('password'), false);

  const wrongLogin = await send('/api/login', json({
    phone: '+15551234567',
    password: 'incorrect password'
  }));
  assert.equal(wrongLogin.response.status, 401);

  const loggedOut = await send('/api/logout', { method: 'POST', cookie: userCookie });
  assert.equal(loggedOut.response.status, 204);
  const afterLogout = await send('/', { cookie: loggedOut.cookie });
  assert.equal(afterLogout.response.status, 302);
  const repeatedLogout = await send('/api/logout', { method: 'POST' });
  assert.equal(repeatedLogout.response.status, 204);

  const userLogin = await send('/api/login', json({
    phone: '+15551234567',
    password: 'a sufficiently long password'
  }));
  assert.equal(userLogin.response.status, 200);
  const studioAfterLogin = await send('/', { cookie: userLogin.cookie });
  assert.equal(studioAfterLogin.response.status, 200);
});
