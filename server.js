const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { BlobPreconditionFailedError, get, list, put } = require('@vercel/blob');
const bcrypt = require('bcryptjs');
const cookieSession = require('cookie-session');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');

const SESSION_MAX_AGE = 7 * 24 * 60 * 60 * 1000;
const PHONE_PATTERN = /^\+[1-9]\d{7,14}$/;

function safeEqual(left, right) {
  const leftHash = crypto.createHash('sha256').update(left).digest();
  const rightHash = crypto.createHash('sha256').update(right).digest();
  return crypto.timingSafeEqual(leftHash, rightHash);
}

function normalizePhone(value) {
  if (typeof value !== 'string') return null;
  const phone = value.trim().replace(/[\s()-]/g, '');
  return PHONE_PATTERN.test(phone) ? phone : null;
}

function userBlobPath(phone) {
  const key = crypto.createHash('sha256').update(phone).digest('hex');
  return `accounts/${key}.json`;
}

function createApp({ accountFile, sessionSecret, adminPassword, production = false }) {
  if (typeof sessionSecret !== 'string' || Buffer.byteLength(sessionSecret) < 32) {
    throw new Error('SESSION_SECRET must contain at least 32 bytes.');
  }
  if (typeof adminPassword !== 'string' || adminPassword.length < 16) {
    throw new Error('ADMIN_PASSWORD must contain at least 16 characters.');
  }

  const usePrivateBlob = Boolean(process.env.VERCEL_ENV);
  if (!usePrivateBlob) {
    fs.mkdirSync(path.dirname(accountFile), { recursive: true });
    if (!fs.existsSync(accountFile)) {
      fs.writeFileSync(accountFile, '[]\n', { flag: 'wx', mode: 0o600 });
    }
  }

  function readUsers() {
    const users = JSON.parse(fs.readFileSync(accountFile, 'utf8'));
    if (!Array.isArray(users)) throw new Error('Account file must contain a JSON array.');
    return users;
  }

  function writeUsers(users) {
    const temporaryFile = `${accountFile}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(temporaryFile, `${JSON.stringify(users, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(temporaryFile, accountFile);
    fs.chmodSync(accountFile, 0o600);
  }

  async function findUser(phone) {
    if (!usePrivateBlob) return readUsers().find(user => user.phone === phone) || null;
    const result = await get(userBlobPath(phone), { access: 'private', useCache: false });
    if (!result || result.statusCode !== 200) return null;
    return JSON.parse(await new Response(result.stream).text());
  }

  async function createUser(user) {
    if (!usePrivateBlob) {
      const users = readUsers();
      if (users.some(existing => existing.phone === user.phone)) return false;
      users.push(user);
      writeUsers(users);
      return true;
    }
    try {
      await put(userBlobPath(user.phone), JSON.stringify(user), {
        access: 'private',
        addRandomSuffix: false
      });
      return true;
    } catch (error) {
      if (error instanceof BlobPreconditionFailedError) return false;
      throw error;
    }
  }

  async function listUsers() {
    if (!usePrivateBlob) return readUsers();
    const users = [];
    let cursor;
    do {
      const page = await list({ prefix: 'accounts/', limit: 1000, cursor });
      const pageUsers = await Promise.all(page.blobs.map(async blob => {
        const result = await get(blob.pathname, { access: 'private', useCache: false });
        if (!result || result.statusCode !== 200) {
          throw new Error(`Could not read private account record ${blob.pathname}.`);
        }
        return JSON.parse(await new Response(result.stream).text());
      }));
      users.push(...pageUsers);
      cursor = page.hasMore ? page.cursor : undefined;
    } while (cursor);
    return users;
  }

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', production ? 1 : false);
  app.use(helmet({ contentSecurityPolicy: false }));
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  app.use(express.json({ limit: '10kb' }));
  app.use(cookieSession({
    name: 'ascii.eye.session',
    keys: [sessionSecret],
    maxAge: SESSION_MAX_AGE,
    httpOnly: true,
    secure: production,
    sameSite: 'lax',
    path: '/'
  }));

  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: { error: 'Too many attempts. Please try again later.' }
  });
  function sameOrigin(req, res, next) {
    const origin = req.get('origin');
    if (!origin) return next();
    try {
      const parsed = new URL(origin);
      if (parsed.host !== req.get('host') || parsed.protocol !== `${req.protocol}:`) {
        return res.status(403).json({ error: 'Request origin is not allowed.' });
      }
    } catch {
      return res.status(403).json({ error: 'Request origin is not allowed.' });
    }
    next();
  }

  function requireAdmin(req, res, next) {
    if (req.session?.admin !== true) return res.status(401).json({ error: 'Admin sign in required.' });
    next();
  }

  app.get('/', (req, res) => {
    if (!req.session?.userId) return res.redirect('/signup');
    res.sendFile(path.join(__dirname, 'index.html'));
  });

  app.get('/signup', (req, res) => {
    if (req.session?.userId) return res.redirect('/');
    res.sendFile(path.join(__dirname, 'signup.html'));
  });

  app.get('/admin', (_req, res) => {
    res.sendFile(path.join(__dirname, 'admin.html'));
  });

  app.post('/api/signup', sameOrigin, authLimiter, async (req, res) => {
    const phone = normalizePhone(req.body?.phone);
    const password = req.body?.password;
    if (!phone) return res.status(400).json({ error: 'Enter a valid phone number in international format, including + and country code.' });
    if (
      typeof password !== 'string' ||
      password.length < 12 ||
      Buffer.byteLength(password, 'utf8') > 72
    ) {
      return res.status(400).json({ error: 'Choose a password with at least 12 characters and no more than 72 UTF-8 bytes.' });
    }

    const user = {
      id: crypto.randomUUID(),
      phone,
      passwordHash: await bcrypt.hash(password, 12),
      createdAt: new Date().toISOString()
    };
    if (!await createUser(user)) {
      return res.status(409).json({ error: 'An account with that phone number already exists.' });
    }
    req.session = null;
    req.session = { userId: user.id };
    res.status(201).json({ authenticated: true });
  });

  app.post('/api/login', sameOrigin, authLimiter, async (req, res) => {
    const phone = normalizePhone(req.body?.phone);
    const password = req.body?.password;
    if (!phone || typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > 72) {
      return res.status(401).json({ error: 'Invalid phone number or password.' });
    }

    const user = await findUser(phone);
    const valid = user
      ? await bcrypt.compare(password, user.passwordHash)
      : await bcrypt.hash(password, 12).then(() => false);
    if (!valid) return res.status(401).json({ error: 'Invalid phone number or password.' });

    req.session = null;
    req.session = { userId: user.id };
    res.json({ authenticated: true });
  });

  app.post('/api/logout', sameOrigin, (req, res) => {
    req.session = null;
    res.status(204).end();
  });

  app.post('/api/admin/login', sameOrigin, authLimiter, (req, res) => {
    const password = req.body?.password;
    if (typeof password !== 'string' || password.length > 256 || !safeEqual(password, adminPassword)) {
      return res.status(401).json({ error: 'Invalid admin password.' });
    }
    req.session = null;
    req.session = { admin: true };
    res.json({ authenticated: true });
  });

  app.post('/api/admin/logout', sameOrigin, (req, res) => {
    req.session = null;
    res.status(204).end();
  });

  app.get('/api/admin/users', requireAdmin, async (_req, res) => {
    const users = (await listUsers())
      .map(({ phone, createdAt }) => ({ phone, createdAt }))
      .sort((left, right) => right.createdAt.localeCompare(left.createdAt));
    res.json({ users });
  });

  app.use((error, _req, res, _next) => {
    if (error.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Request body must be valid JSON.' });
    }
    if (error.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request body is too large.' });
    }
    console.error('Request failed:', error);
    res.status(500).json({ error: 'An unexpected server error occurred.' });
  });

  return { app };
}

if (require.main === module) {
  const sessionSecret = process.env.SESSION_SECRET;
  const adminPassword = process.env.ADMIN_PASSWORD;
  const accountFile = process.env.ACCOUNT_FILE || path.join(__dirname, 'data', 'accounts.json');
  const port = Number(process.env.PORT || 3000);
  const { app } = createApp({
    accountFile,
    sessionSecret,
    adminPassword,
    production: process.env.NODE_ENV === 'production'
  });
  app.listen(port, () => {
    console.log(`ASCII Eye Studio listening on port ${port}`);
  });
}

if (process.env.VERCEL_ENV) {
  const { app } = createApp({
    accountFile: process.env.ACCOUNT_FILE || path.join(__dirname, 'data', 'accounts.json'),
    sessionSecret: process.env.SESSION_SECRET,
    adminPassword: process.env.ADMIN_PASSWORD,
    production: true
  });
  module.exports = app;
} else {
  module.exports = { createApp, normalizePhone };
}
