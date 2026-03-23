require('dotenv').config();
const express = require('express');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { Configuration, PlaidApi, PlaidEnvironments } = require('plaid');

const app = express();
const PORT = process.env.PORT || 3001;

const APP_SECRET = process.env.APP_SECRET || 'dev-app-secret-change-me';
const TOKEN_TTL_DAYS = 30;
const PBKDF2_ITERATIONS = 120000;
const MIN_PASSWORD_LENGTH = 8;

const PLAID_CLIENT_ID = process.env.PLAID_CLIENT_ID;
const PLAID_SECRET = process.env.PLAID_SECRET;
const PLAID_ENV = process.env.PLAID_ENV || 'sandbox';
const DEFAULT_BOOTSTRAP_EMAIL = process.env.BOOTSTRAP_EMAIL || 'owner@local';
const DEFAULT_BOOTSTRAP_PASSWORD = process.env.BOOTSTRAP_PASSWORD || 'changeme123!';

const validPlaidEnv = {
  sandbox: PlaidEnvironments.sandbox,
  development: PlaidEnvironments.development,
  production: PlaidEnvironments.production,
};

let encKeyCache;

function getEncryptionKey() {
  if (encKeyCache) return encKeyCache;
  const raw = process.env.PLAID_TOKEN_ENC_KEY || APP_SECRET;
  encKeyCache = crypto.createHash('sha256').update(raw).digest();
  if (!process.env.PLAID_TOKEN_ENC_KEY) {
    console.warn('PLAID_TOKEN_ENC_KEY is not set; using APP_SECRET-derived key (set explicit key in production).');
  }
  return encKeyCache;
}

function encryptSecret(plainText) {
  const iv = crypto.randomBytes(12);
  const key = getEncryptionKey();
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64')}:${ciphertext.toString('base64')}:${tag.toString('base64')}`;
}

function decryptSecret(payload) {
  const [ivB64, cipherB64, tagB64] = String(payload || '').split(':');
  if (!ivB64 || !cipherB64 || !tagB64) {
    throw new Error('Invalid encrypted payload format');
  }
  const key = getEncryptionKey();
  const iv = Buffer.from(ivB64, 'base64');
  const ciphertext = Buffer.from(cipherB64, 'base64');
  const tag = Buffer.from(tagB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plaintext.toString('utf8');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, 32, 'sha256').toString('hex');
  return `pbkdf2$${PBKDF2_ITERATIONS}$${salt}$${hash}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = Number(parts[1]);
  const salt = parts[2];
  const expected = parts[3];
  if (!iterations || !salt || !expected) return false;
  const candidate = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(candidate, 'hex'), Buffer.from(expected, 'hex'));
}

function randomToken() {
  return crypto.randomBytes(32).toString('base64url');
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function isValidIsoDate(s) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(s));
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || '').trim());
}

function tableExists(db, tableName) {
  const row = db.prepare("SELECT 1 as ok FROM sqlite_master WHERE type='table' AND name=?").get(tableName);
  return !!row;
}

function columnExists(db, tableName, columnName) {
  if (!tableExists(db, tableName)) return false;
  const rows = db.prepare(`PRAGMA table_info(${tableName})`).all();
  return rows.some((r) => r.name === columnName);
}

function seedDefaultCategories(db, userId) {
  const insertCat = db.prepare('INSERT OR IGNORE INTO categories (user_id, name, type, color) VALUES (?, ?, ?, ?)');
  [
    ['Salary', 'income', '#22c55e'],
    ['Freelance', 'income', '#10b981'],
    ['Investment', 'income', '#06b6d4'],
    ['Other Income', 'income', '#84cc16'],
    ['Rent / Mortgage', 'expense', '#ef4444'],
    ['Groceries', 'expense', '#f97316'],
    ['Utilities', 'expense', '#eab308'],
    ['Transport', 'expense', '#8b5cf6'],
    ['Dining Out', 'expense', '#ec4899'],
    ['Entertainment', 'expense', '#f43f5e'],
    ['Health', 'expense', '#14b8a6'],
    ['Subscriptions', 'expense', '#6366f1'],
    ['Other Expense', 'expense', '#94a3b8'],
  ].forEach(([name, type, color]) => insertCat.run(userId, name, type, color));
}

function ensureSchema(db) {
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      type TEXT NOT NULL CHECK(type IN ('income', 'expense')),
      amount REAL NOT NULL,
      category TEXT NOT NULL,
      description TEXT,
      date TEXT NOT NULL,
      is_recurring INTEGER DEFAULT 0,
      recurrence TEXT,
      plaid_transaction_id TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS categories (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      name TEXT NOT NULL,
      type TEXT NOT NULL CHECK(type IN ('income', 'expense')),
      color TEXT DEFAULT '#6366f1',
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      UNIQUE(user_id, name)
    );

    CREATE TABLE IF NOT EXISTS plaid_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      item_id TEXT NOT NULL,
      access_token_enc TEXT NOT NULL,
      institution_name TEXT DEFAULT 'Unknown Bank',
      cursor TEXT DEFAULT NULL,
      last_synced TEXT DEFAULT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      UNIQUE(user_id, item_id)
    );
  `);

  let owner = db.prepare('SELECT id FROM users ORDER BY id ASC LIMIT 1').get();
  if (!owner) {
    const result = db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)').run(
      DEFAULT_BOOTSTRAP_EMAIL,
      hashPassword(DEFAULT_BOOTSTRAP_PASSWORD)
    );
    owner = { id: result.lastInsertRowid };
    console.warn(`Bootstrap user created: ${DEFAULT_BOOTSTRAP_EMAIL} (change password immediately)`);
  }

  const ownerId = owner.id;

  // Migrate legacy categories table.
  if (tableExists(db, 'categories') && !columnExists(db, 'categories', 'user_id')) {
    db.exec(`
      ALTER TABLE categories RENAME TO categories_legacy;
      CREATE TABLE categories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        type TEXT NOT NULL CHECK(type IN ('income', 'expense')),
        color TEXT DEFAULT '#6366f1',
        created_at TEXT DEFAULT (datetime('now')),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        UNIQUE(user_id, name)
      );
    `);
    const legacyRows = db.prepare('SELECT name, type, color FROM categories_legacy').all();
    const insert = db.prepare('INSERT OR IGNORE INTO categories (user_id, name, type, color) VALUES (?, ?, ?, ?)');
    for (const row of legacyRows) insert.run(ownerId, row.name, row.type, row.color || '#6366f1');
    db.exec('DROP TABLE categories_legacy');
  }

  // Migrate legacy transactions table.
  if (tableExists(db, 'transactions') && !columnExists(db, 'transactions', 'user_id')) {
    db.exec('ALTER TABLE transactions ADD COLUMN user_id INTEGER');
  }
  if (tableExists(db, 'transactions') && !columnExists(db, 'transactions', 'plaid_transaction_id')) {
    db.exec('ALTER TABLE transactions ADD COLUMN plaid_transaction_id TEXT');
  }
  if (tableExists(db, 'transactions')) {
    db.prepare('UPDATE transactions SET user_id = ? WHERE user_id IS NULL').run(ownerId);
  }

  // Migrate legacy plaid_items table and plaintext tokens.
  if (tableExists(db, 'plaid_items') && columnExists(db, 'plaid_items', 'access_token')) {
    db.exec(`
      ALTER TABLE plaid_items RENAME TO plaid_items_legacy;
      CREATE TABLE plaid_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        item_id TEXT NOT NULL,
        access_token_enc TEXT NOT NULL,
        institution_name TEXT DEFAULT 'Unknown Bank',
        cursor TEXT DEFAULT NULL,
        last_synced TEXT DEFAULT NULL,
        created_at TEXT DEFAULT (datetime('now')),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        UNIQUE(user_id, item_id)
      );
    `);
    const legacyItems = db.prepare('SELECT item_id, access_token, institution_name, cursor, last_synced, created_at FROM plaid_items_legacy').all();
    const insert = db.prepare(`
      INSERT OR REPLACE INTO plaid_items
      (user_id, item_id, access_token_enc, institution_name, cursor, last_synced, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const item of legacyItems) {
      insert.run(
        ownerId,
        item.item_id,
        encryptSecret(item.access_token),
        item.institution_name || 'Unknown Bank',
        item.cursor || null,
        item.last_synced || null,
        item.created_at || null
      );
    }
    db.exec('DROP TABLE plaid_items_legacy');
  } else if (tableExists(db, 'plaid_items') && !columnExists(db, 'plaid_items', 'user_id')) {
    db.exec('ALTER TABLE plaid_items ADD COLUMN user_id INTEGER');
    db.prepare('UPDATE plaid_items SET user_id = ? WHERE user_id IS NULL').run(ownerId);
  }

  // Ensure owner has default categories after migration.
  seedDefaultCategories(db, ownerId);

  // Indexes and constraints.
  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_transactions_user_date ON transactions(user_id, date);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_transactions_user_plaid_tx
      ON transactions(user_id, plaid_transaction_id)
      WHERE plaid_transaction_id IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_categories_user_type_name ON categories(user_id, type, name);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_categories_user_name ON categories(user_id, name);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_plaid_items_user_item ON plaid_items(user_id, item_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
    CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
  `);

  try {
    db.exec('DROP INDEX IF EXISTS idx_plaid_tx_id');
  } catch (_) {}
}

function issueSession(db, userId) {
  const token = randomToken();
  const tokenHash = sha256Hex(token);
  const expiresAt = new Date(Date.now() + TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000).toISOString();
  db.prepare('INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)').run(userId, tokenHash, expiresAt);
  return { token, expires_at: expiresAt };
}

function makeRateLimiter({ windowMs, max }) {
  const buckets = new Map();
  return (req, res, next) => {
    const now = Date.now();
    const key = `${req.ip}:${req.path}`;
    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }
    bucket.count += 1;
    if (bucket.count > max) {
      const retrySec = Math.ceil((bucket.resetAt - now) / 1000);
      return res.status(429).json({ error: 'Rate limit exceeded', retry_after_seconds: retrySec });
    }
    next();
  };
}

function authRequired(db) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Authentication required' });

    const tokenHash = sha256Hex(token);
    const session = db.prepare(`
      SELECT s.id as session_id, s.expires_at, u.id as user_id, u.email
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?
    `).get(tokenHash);

    if (!session) return res.status(401).json({ error: 'Invalid session' });
    if (new Date(session.expires_at).getTime() <= Date.now()) {
      db.prepare('DELETE FROM sessions WHERE id = ?').run(session.session_id);
      return res.status(401).json({ error: 'Session expired' });
    }

    req.user = { id: session.user_id, email: session.email };
    req.sessionId = session.session_id;
    req.sessionTokenHash = tokenHash;
    next();
  };
}

function normalizeTransactionInput(body) {
  const type = String(body.type || '').trim();
  const category = String(body.category || '').trim();
  const description = String(body.description || '').trim();
  const recurrenceRaw = body.recurrence == null ? null : String(body.recurrence).trim().toLowerCase();

  const amount = Number(body.amount);
  const isRecurring = body.is_recurring ? 1 : 0;

  if (!['income', 'expense'].includes(type)) throw new Error('Invalid transaction type');
  if (!Number.isFinite(amount) || amount <= 0) throw new Error('Amount must be a positive number');
  if (!category || category.length > 80) throw new Error('Invalid category');
  if (description.length > 280) throw new Error('Description too long');
  if (!isValidIsoDate(body.date)) throw new Error('Invalid date format. Use YYYY-MM-DD');

  if (isRecurring && recurrenceRaw && !['weekly', 'monthly', 'yearly'].includes(recurrenceRaw)) {
    throw new Error('Invalid recurrence value');
  }

  return {
    type,
    amount,
    category,
    description,
    date: body.date,
    is_recurring: isRecurring,
    recurrence: isRecurring ? (recurrenceRaw || 'monthly') : null,
  };
}

function validateMonthYear(month, year) {
  if (month == null && year == null) return null;
  if (year == null) throw new Error('year is required when month is provided');
  const y = Number(year);
  const m = month == null ? null : Number(month);

  if (!Number.isInteger(y) || y < 1900 || y > 3000) throw new Error('Invalid year');
  if (m != null && (!Number.isInteger(m) || m < 1 || m > 12)) throw new Error('Invalid month');

  return { y: String(y), m: m == null ? null : String(m).padStart(2, '0') };
}

function ensurePlaidConfigured() {
  return Boolean(PLAID_CLIENT_ID && PLAID_SECRET && validPlaidEnv[PLAID_ENV]);
}

function createPlaidClient() {
  if (!ensurePlaidConfigured()) return null;
  return new PlaidApi(new Configuration({
    basePath: validPlaidEnv[PLAID_ENV],
    baseOptions: {
      headers: {
        'PLAID-CLIENT-ID': PLAID_CLIENT_ID,
        'PLAID-SECRET': PLAID_SECRET,
      },
    },
  }));
}

function mapPlaidCategory(plaidCategories) {
  const primary = (plaidCategories?.[0] || '').toLowerCase();
  const secondary = (plaidCategories?.[1] || '').toLowerCase();

  if (primary.includes('transfer') || primary.includes('payment')) return { type: 'expense', category: 'Other Expense' };
  if (primary.includes('food') || primary.includes('drink')) {
    return { type: 'expense', category: secondary.includes('grocer') ? 'Groceries' : 'Dining Out' };
  }
  if (primary.includes('travel') || primary.includes('transport')) return { type: 'expense', category: 'Transport' };
  if (primary.includes('health') || primary.includes('medical')) return { type: 'expense', category: 'Health' };
  if (primary.includes('entertain') || primary.includes('recreation') || primary.includes('sport')) return { type: 'expense', category: 'Entertainment' };
  if (primary.includes('util') || primary.includes('phone') || primary.includes('internet')) return { type: 'expense', category: 'Utilities' };
  if (primary.includes('rent') || primary.includes('mortgage')) return { type: 'expense', category: 'Rent / Mortgage' };
  if (primary.includes('subscription') || primary.includes('service')) return { type: 'expense', category: 'Subscriptions' };
  if (primary.includes('shop') || primary.includes('retail')) return { type: 'expense', category: 'Other Expense' };
  return { type: 'expense', category: 'Other Expense' };
}

// Ensure data directory exists
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);

// Init SQLite
const db = new Database(path.join(dataDir, 'finances.db'));
ensureSchema(db);

const plaidClient = createPlaidClient();
const authLimiter = makeRateLimiter({ windowMs: 15 * 60 * 1000, max: 40 });
const writeLimiter = makeRateLimiter({ windowMs: 60 * 1000, max: 120 });
const plaidLimiter = makeRateLimiter({ windowMs: 60 * 1000, max: 30 });

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Auth
app.post('/api/auth/register', authLimiter, (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!isValidEmail(email)) return res.status(400).json({ error: 'Invalid email' });
    if (password.length < MIN_PASSWORD_LENGTH) {
      return res.status(400).json({ error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters` });
    }

    const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (exists) return res.status(409).json({ error: 'Email already exists' });

    const result = db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)').run(email, hashPassword(password));
    const userId = Number(result.lastInsertRowid);
    seedDefaultCategories(db, userId);

    const session = issueSession(db, userId);
    return res.status(201).json({
      token: session.token,
      expires_at: session.expires_at,
      user: { id: userId, email },
    });
  } catch (e) {
    console.error('Register error:', e.message);
    return res.status(500).json({ error: 'Registration failed' });
  }
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!isValidEmail(email) || !password) return res.status(400).json({ error: 'Invalid credentials' });

    const user = db.prepare('SELECT id, email, password_hash FROM users WHERE email = ?').get(email);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const session = issueSession(db, user.id);
    return res.json({
      token: session.token,
      expires_at: session.expires_at,
      user: { id: user.id, email: user.email },
    });
  } catch (e) {
    console.error('Login error:', e.message);
    return res.status(500).json({ error: 'Login failed' });
  }
});

const requireAuth = authRequired(db);

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE id = ?').run(req.sessionId);
  res.json({ ok: true });
});

// Protect remaining API routes.
app.use('/api', requireAuth);

// Transactions
app.get('/api/transactions', (req, res) => {
  try {
    const { month, year } = req.query;
    const parsed = validateMonthYear(month, year);
    let query = 'SELECT * FROM transactions WHERE user_id = ?';
    const params = [req.user.id];

    if (parsed?.m && parsed?.y) {
      query += ` AND strftime('%Y', date) = ? AND strftime('%m', date) = ?`;
      params.push(parsed.y, parsed.m);
    } else if (parsed?.y) {
      query += ` AND strftime('%Y', date) = ?`;
      params.push(parsed.y);
    }

    query += ' ORDER BY date DESC, created_at DESC';
    res.json(db.prepare(query).all(...params));
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.post('/api/transactions', writeLimiter, (req, res) => {
  try {
    const tx = normalizeTransactionInput(req.body);
    const category = db.prepare('SELECT id FROM categories WHERE user_id = ? AND name = ? AND type = ?').get(req.user.id, tx.category, tx.type);
    if (!category) return res.status(400).json({ error: 'Category not found for this type' });

    const stmt = db.prepare(`
      INSERT INTO transactions (user_id, type, amount, category, description, date, is_recurring, recurrence)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const result = stmt.run(req.user.id, tx.type, tx.amount, tx.category, tx.description, tx.date, tx.is_recurring, tx.recurrence);
    res.status(201).json({ id: result.lastInsertRowid });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.put('/api/transactions/:id', writeLimiter, (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Invalid transaction id' });

    const tx = normalizeTransactionInput(req.body);
    const category = db.prepare('SELECT id FROM categories WHERE user_id = ? AND name = ? AND type = ?').get(req.user.id, tx.category, tx.type);
    if (!category) return res.status(400).json({ error: 'Category not found for this type' });

    const result = db.prepare(`
      UPDATE transactions
      SET type = ?, amount = ?, category = ?, description = ?, date = ?, is_recurring = ?, recurrence = ?
      WHERE id = ? AND user_id = ?
    `).run(tx.type, tx.amount, tx.category, tx.description, tx.date, tx.is_recurring, tx.recurrence, id, req.user.id);

    if (result.changes === 0) return res.status(404).json({ error: 'Transaction not found' });
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.delete('/api/transactions/:id', writeLimiter, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Invalid transaction id' });

  const result = db.prepare('DELETE FROM transactions WHERE id = ? AND user_id = ?').run(id, req.user.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Transaction not found' });
  res.json({ ok: true });
});

// Categories
app.get('/api/categories', (req, res) => {
  res.json(db.prepare('SELECT id, name, type, color FROM categories WHERE user_id = ? ORDER BY type, name').all(req.user.id));
});

app.post('/api/categories', writeLimiter, (req, res) => {
  const name = String(req.body.name || '').trim();
  const type = String(req.body.type || '').trim();
  const color = String(req.body.color || '#6366f1').trim();

  if (!name || name.length > 80) return res.status(400).json({ error: 'Invalid category name' });
  if (!['income', 'expense'].includes(type)) return res.status(400).json({ error: 'Invalid category type' });
  if (!/^#([A-Fa-f0-9]{6})$/.test(color)) return res.status(400).json({ error: 'Invalid color hex' });

  try {
    const result = db.prepare('INSERT INTO categories (user_id, name, type, color) VALUES (?, ?, ?, ?)').run(req.user.id, name, type, color);
    res.status(201).json({ id: result.lastInsertRowid });
  } catch (e) {
    if (String(e.message).includes('UNIQUE')) return res.status(409).json({ error: 'Category already exists' });
    res.status(500).json({ error: 'Failed to create category' });
  }
});

// Summary
app.get('/api/summary', (req, res) => {
  try {
    const { month, year } = req.query;
    const parsed = validateMonthYear(month, year);

    let where = 'WHERE user_id = ?';
    const params = [req.user.id];

    if (parsed?.m && parsed?.y) {
      where += ` AND strftime('%Y', date) = ? AND strftime('%m', date) = ?`;
      params.push(parsed.y, parsed.m);
    }

    const totals = db.prepare(`
      SELECT type, SUM(amount) as total FROM transactions ${where} GROUP BY type
    `).all(...params);

    const byCategory = db.prepare(`
      SELECT category, type, SUM(amount) as total FROM transactions ${where}
      GROUP BY category, type ORDER BY total DESC
    `).all(...params);

    const monthly = db.prepare(`
      SELECT strftime('%Y-%m', date) as month, type, SUM(amount) as total
      FROM transactions
      WHERE user_id = ?
      GROUP BY month, type
      ORDER BY month ASC
      LIMIT 24
    `).all(req.user.id);

    const recurring = db.prepare(`
      SELECT * FROM transactions
      WHERE user_id = ? AND is_recurring = 1
      ORDER BY date DESC
    `).all(req.user.id);

    res.json({ totals, byCategory, monthly, recurring });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

function ensurePlaidClientOrRespond(res) {
  if (!plaidClient) {
    res.status(500).json({
      error: 'Plaid is not configured. Set PLAID_CLIENT_ID, PLAID_SECRET, and PLAID_ENV.',
    });
    return false;
  }
  return true;
}

// Plaid
app.post('/api/plaid/create-link-token', plaidLimiter, async (req, res) => {
  if (!ensurePlaidClientOrRespond(res)) return;
  try {
    const response = await plaidClient.linkTokenCreate({
      user: { client_user_id: `follio-user-${req.user.id}` },
      client_name: 'Follio',
      products: ['transactions'],
      country_codes: ['US'],
      language: 'en',
    });
    res.json({ link_token: response.data.link_token });
  } catch (e) {
    console.error('Plaid create-link-token error:', e.response?.data || e.message);
    res.status(500).json({ error: e.response?.data?.error_message || e.message });
  }
});

app.post('/api/plaid/exchange-token', plaidLimiter, async (req, res) => {
  if (!ensurePlaidClientOrRespond(res)) return;

  const publicToken = String(req.body.public_token || '').trim();
  const institutionName = String(req.body.institution_name || 'Unknown Bank').trim().slice(0, 120);

  if (!publicToken) return res.status(400).json({ error: 'public_token is required' });

  try {
    const response = await plaidClient.itemPublicTokenExchange({ public_token: publicToken });
    const { access_token, item_id } = response.data;

    db.prepare(`
      INSERT OR REPLACE INTO plaid_items (user_id, item_id, access_token_enc, institution_name, cursor, last_synced)
      VALUES (?, ?, ?, ?, NULL, NULL)
    `).run(req.user.id, item_id, encryptSecret(access_token), institutionName || 'Unknown Bank');

    res.json({ ok: true });
  } catch (e) {
    console.error('Plaid exchange-token error:', e.response?.data || e.message);
    res.status(500).json({ error: e.response?.data?.error_message || e.message });
  }
});

app.get('/api/plaid/accounts', (req, res) => {
  res.json(
    db.prepare(`
      SELECT id, item_id, institution_name, last_synced, created_at
      FROM plaid_items
      WHERE user_id = ?
      ORDER BY created_at DESC
    `).all(req.user.id)
  );
});

app.post('/api/plaid/sync', plaidLimiter, async (req, res) => {
  if (!ensurePlaidClientOrRespond(res)) return;

  const itemIdInput = req.body.item_id == null ? null : String(req.body.item_id).trim();
  if (itemIdInput === '') return res.status(400).json({ error: 'item_id cannot be empty' });

  try {
    const items = itemIdInput
      ? [db.prepare('SELECT * FROM plaid_items WHERE user_id = ? AND item_id = ?').get(req.user.id, itemIdInput)]
      : db.prepare('SELECT * FROM plaid_items WHERE user_id = ?').all(req.user.id);

    let totalAdded = 0;

    for (const item of items) {
      if (!item) continue;

      let cursor = item.cursor || undefined;
      let hasMore = true;
      const added = [];
      const accessToken = decryptSecret(item.access_token_enc);

      while (hasMore) {
        const response = await plaidClient.transactionsSync({
          access_token: accessToken,
          ...(cursor ? { cursor } : {}),
        });

        added.push(...response.data.added);
        cursor = response.data.next_cursor;
        hasMore = response.data.has_more;
      }

      const insertTx = db.prepare(`
        INSERT OR IGNORE INTO transactions
        (user_id, type, amount, category, description, date, plaid_transaction_id)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `);

      const insertBatch = db.transaction((txs) => {
        let count = 0;
        for (const tx of txs) {
          if (tx.pending) continue;

          const amount = Math.abs(Number(tx.amount) || 0);
          if (amount <= 0) continue;

          const mapped = tx.amount < 0
            ? { type: 'income', category: 'Other Income' }
            : mapPlaidCategory(tx.category);

          const result = insertTx.run(
            req.user.id,
            mapped.type,
            amount,
            mapped.category,
            (tx.merchant_name || tx.name || '').slice(0, 280),
            tx.date,
            tx.transaction_id
          );
          if (result.changes > 0) count += 1;
        }
        return count;
      });

      totalAdded += insertBatch(added);
      db.prepare('UPDATE plaid_items SET cursor = ?, last_synced = datetime("now") WHERE user_id = ? AND item_id = ?')
        .run(cursor, req.user.id, item.item_id);
    }

    res.json({ ok: true, added: totalAdded });
  } catch (e) {
    console.error('Plaid sync error:', e.response?.data || e.message);
    res.status(500).json({ error: e.response?.data?.error_message || e.message });
  }
});

app.delete('/api/plaid/disconnect/:item_id', plaidLimiter, async (req, res) => {
  if (!ensurePlaidClientOrRespond(res)) return;

  const itemId = String(req.params.item_id || '').trim();
  if (!itemId) return res.status(400).json({ error: 'Invalid item_id' });

  const item = db.prepare('SELECT * FROM plaid_items WHERE user_id = ? AND item_id = ?').get(req.user.id, itemId);
  if (!item) return res.status(404).json({ error: 'Not found' });

  try {
    await plaidClient.itemRemove({ access_token: decryptSecret(item.access_token_enc) });
  } catch (_) {
    // Ignore Plaid-side failures and clean up local connection anyway.
  }

  db.prepare('DELETE FROM plaid_items WHERE user_id = ? AND item_id = ?').run(req.user.id, itemId);
  res.json({ ok: true });
});

app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Finance Tracker running at http://0.0.0.0:${PORT}`);
});
