const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { DatabaseSync } = require('node:sqlite');

const app = express();
const SESSION_TTL = 7 * 24 * 60 * 60 * 1000;
const COOKIE_NAME = 'finance_session';
const DB_FILE = path.resolve(process.env.DB_FILE || path.join(__dirname, 'finance.sqlite'));
const LEGACY_DATA_FILE = path.resolve(process.env.LEGACY_DATA_FILE || path.join(__dirname, 'data.json'));

fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
const database = new DatabaseSync(DB_FILE);
database.exec(`
  PRAGMA foreign_keys = ON;
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS transactions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    description TEXT NOT NULL,
    category TEXT NOT NULL,
    amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
    note TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL CHECK (type IN ('income', 'expense')),
    date TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS transactions_by_user_date
    ON transactions(user_id, date DESC, created_at DESC);
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_by_expiry ON sessions(expires_at);
  CREATE TABLE IF NOT EXISTS app_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

const transactionColumns = database.prepare('PRAGMA table_info(transactions)').all();
if (!transactionColumns.some((column) => column.name === 'note')) {
  database.exec("ALTER TABLE transactions ADD COLUMN note TEXT NOT NULL DEFAULT ''");
}

function migrateLegacyJsonData() {
  const migration = database.prepare('SELECT value FROM app_meta WHERE key = ?').get('legacy_json_migrated');
  if (migration) return;

  if (fs.existsSync(LEGACY_DATA_FILE)) {
    const legacy = JSON.parse(fs.readFileSync(LEGACY_DATA_FILE, 'utf8'));
    if (!Array.isArray(legacy.users) || !Array.isArray(legacy.transactions)) {
      throw new Error('Legacy finance data file has an invalid structure.');
    }

    database.exec('BEGIN');
    try {
      const insertUser = database.prepare(`
        INSERT OR IGNORE INTO users (id, name, email, salt, password_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `);
      for (const user of legacy.users) {
        insertUser.run(user.id, user.name, user.email, user.salt, user.passwordHash, user.createdAt);
      }

      const insertTransaction = database.prepare(`
        INSERT OR IGNORE INTO transactions
          (id, user_id, description, category, amount_cents, note, type, date, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const transaction of legacy.transactions) {
        insertTransaction.run(
          transaction.id,
          transaction.userId,
          transaction.description,
          transaction.category,
          Math.round(transaction.amount * 100),
          typeof transaction.note === 'string' ? transaction.note : '',
          transaction.type,
          transaction.date,
          transaction.createdAt
        );
      }

      database.prepare('INSERT INTO app_meta (key, value) VALUES (?, ?)').run('legacy_json_migrated', 'true');
      database.exec('COMMIT');
    } catch (error) {
      database.exec('ROLLBACK');
      throw error;
    }
  } else {
    database.prepare('INSERT INTO app_meta (key, value) VALUES (?, ?)').run('legacy_json_migrated', 'true');
  }
}

migrateLegacyJsonData();

app.disable('x-powered-by');
app.use(express.json({ limit: '20kb' }));

app.get('/health', function(req, res) {
  res.json({
    status: 'success',
    message: 'Finance API is running'
  });
});

function sendError(res, status, message) {
  return res.status(status).json({ error: message });
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL / 1000}${secure}`
  );
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`);
}

function getSessionToken(req) {
  const cookie = (req.headers.cookie || '')
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${COOKIE_NAME}=`));
  return cookie && cookie.slice(COOKIE_NAME.length + 1);
}

function hashSessionToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function createSession(res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + SESSION_TTL;
  database.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
  database.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .run(hashSessionToken(token), userId, expiresAt);
  setSessionCookie(res, token);
}

function requireUser(req, res, next) {
  const token = getSessionToken(req);
  const user = token && database.prepare(`
    SELECT users.id, users.name, users.email
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
  `).get(hashSessionToken(token), Date.now());
  if (!user) {
    if (token) database.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashSessionToken(token));
    clearSessionCookie(res);
    return sendError(res, 401, 'Please sign in to continue.');
  }

  req.user = user;
  next();
}

function validateCredentials(name, email, password) {
  if (typeof name !== 'string' || name.trim().length < 1 || name.trim().length > 60) {
    return 'Enter a name between 1 and 60 characters.';
  }
  if (!validEmail(email)) return 'Enter a valid email address.';
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    return 'Password must be between 8 and 128 characters.';
  }
  return null;
}

function validEmail(email) {
  return typeof email === 'string' &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
}

function hashPassword(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (error, derivedKey) => {
      if (error) reject(error);
      else resolve(derivedKey.toString('hex'));
    });
  });
}

function safeUser(user) {
  return { id: user.id, name: user.name, email: user.email };
}

function validDate(date) {
  return typeof date === 'string' &&
    /^\d{4}-\d{2}-\d{2}$/.test(date) &&
    !Number.isNaN(Date.parse(`${date}T00:00:00Z`)) &&
    new Date(`${date}T00:00:00Z`).toISOString().slice(0, 10) === date;
}

function validCategory(category) {
  return typeof category === 'string' &&
    /^[\p{L}\p{N}][\p{L}\p{N} &'’.-]{0,39}$/u.test(category.trim());
}

function validateExpense(body) {
  const item = body && body.item;
  const { amount, category, date } = body || {};
  const note = body && body.note === undefined ? '' : body && body.note;
  if (typeof item !== 'string' || item.trim().length < 1 || item.trim().length > 100) {
    return { error: 'Item must be between 1 and 100 characters.' };
  }
  if (!Number.isFinite(amount) || amount <= 0 || amount > 999999999 || Math.round(amount * 100) < 1) {
    return { error: 'Amount must be greater than zero and less than 1,000,000,000.' };
  }
  if (!validCategory(category)) {
    return { error: 'Enter a valid category using letters, numbers, spaces, or & . -.' };
  }
  if (!validDate(date)) return { error: 'Enter a valid expense date.' };
  if (typeof note !== 'string' || note.length > 500) {
    return { error: 'Note must be 500 characters or fewer.' };
  }
  return {
    value: {
      item: item.trim(),
      amount: Math.round(amount * 100),
      category: category.trim(),
      date,
      note: note.trim()
    }
  };
}

function expenseFromRow(row) {
  return {
    id: row.id,
    item: row.description,
    amount: row.amount_cents / 100,
    category: row.category,
    date: row.date,
    note: row.note
  };
}

app.post('/api/auth/register', async function(req, res) {
  const { name, email, password } = req.body || {};
  const problem = validateCredentials(name, email, password);
  if (problem) return sendError(res, 400, problem);

  const normalizedEmail = email.trim().toLowerCase();
  if (database.prepare('SELECT 1 FROM users WHERE email = ?').get(normalizedEmail)) {
    return sendError(res, 409, 'An account with that email already exists.');
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const passwordHash = await hashPassword(password, salt);
  if (database.prepare('SELECT 1 FROM users WHERE email = ?').get(normalizedEmail)) {
    return sendError(res, 409, 'An account with that email already exists.');
  }

  const user = { id: crypto.randomUUID(), name: name.trim(), email: normalizedEmail };
  database.prepare(`
    INSERT INTO users (id, name, email, salt, password_hash, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(user.id, user.name, user.email, salt, passwordHash, new Date().toISOString());
  createSession(res, user.id);
  return res.status(201).json({ user: safeUser(user) });
});

app.post('/api/auth/login', async function(req, res) {
  const { email, password } = req.body || {};
  if (!validEmail(email)) return sendError(res, 400, 'Enter a valid email address.');
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    return sendError(res, 400, 'Password must be between 8 and 128 characters.');
  }
  const normalizedEmail = email.trim().toLowerCase();
  const user = database.prepare('SELECT * FROM users WHERE email = ?').get(normalizedEmail);
  if (!user) return sendError(res, 401, 'Email or password is incorrect.');

  const submittedHash = await hashPassword(password, user.salt);
  const savedHash = Buffer.from(user.password_hash, 'hex');
  const candidateHash = Buffer.from(submittedHash, 'hex');
  if (savedHash.length !== candidateHash.length || !crypto.timingSafeEqual(savedHash, candidateHash)) {
    return sendError(res, 401, 'Email or password is incorrect.');
  }
  createSession(res, user.id);
  return res.json({ user: safeUser(user) });
});

app.post('/api/auth/logout', function(req, res) {
  const token = getSessionToken(req);
  if (token) database.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashSessionToken(token));
  clearSessionCookie(res);
  return res.json({ ok: true });
});

app.get('/api/auth/me', requireUser, function(req, res) {
  res.json({ user: safeUser(req.user) });
});

app.post('/api/expenses', requireUser, function(req, res) {
  const validated = validateExpense(req.body);
  if (validated.error) return sendError(res, 400, validated.error);

  const expense = { id: crypto.randomUUID(), ...validated.value };
  database.prepare(`
    INSERT INTO transactions
      (id, user_id, description, category, amount_cents, note, type, date, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 'expense', ?, ?)
  `).run(
    expense.id,
    req.user.id,
    expense.item,
    expense.category,
    expense.amount,
    expense.note,
    expense.date,
    new Date().toISOString()
  );
  return res.status(201).json({ expense: { ...expense, amount: expense.amount / 100 } });
});

app.get('/api/expenses', requireUser, function(req, res) {
  const { category, month } = req.query;
  if (category !== undefined && !validCategory(category)) {
    return sendError(res, 400, 'Enter a valid category filter.');
  }
  if (month !== undefined && (typeof month !== 'string' || !/^\d{4}-(0[1-9]|1[0-2])$/.test(month))) {
    return sendError(res, 400, 'Month filter must use YYYY-MM format.');
  }

  const conditions = ['user_id = ?', "type = 'expense'"];
  const parameters = [req.user.id];
  if (category !== undefined) {
    conditions.push('category = ?');
    parameters.push(category.trim());
  }
  if (month !== undefined) {
    conditions.push("substr(date, 1, 7) = ?");
    parameters.push(month);
  }
  const rows = database.prepare(`
    SELECT id, description, category, amount_cents, note, date
    FROM transactions
    WHERE ${conditions.join(' AND ')}
    ORDER BY date DESC, created_at DESC
  `).all(...parameters);
  return res.json({ expenses: rows.map(expenseFromRow) });
});

app.get('/api/expenses/summary', requireUser, function(req, res) {
  const { month } = req.query;
  if (typeof month !== 'string' || !/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) {
    return sendError(res, 400, 'Month is required and must use YYYY-MM format.');
  }

  const categories = database.prepare(`
    SELECT category, SUM(amount_cents) AS total_cents
    FROM transactions
    WHERE user_id = ? AND type = 'expense' AND substr(date, 1, 7) = ?
    GROUP BY category
    ORDER BY total_cents DESC, category ASC
  `).all(req.user.id, month);
  const totalCents = categories.reduce((total, row) => total + row.total_cents, 0);
  return res.json({
    month,
    totalSpent: totalCents / 100,
    categories: categories.map((row) => ({
      category: row.category,
      totalSpent: row.total_cents / 100
    }))
  });
});

app.put('/api/expenses/:id', requireUser, function(req, res) {
  const validated = validateExpense(req.body);
  if (validated.error) return sendError(res, 400, validated.error);

  const expense = validated.value;
  const result = database.prepare(`
    UPDATE transactions
    SET description = ?, amount_cents = ?, category = ?, date = ?, note = ?
    WHERE id = ? AND user_id = ? AND type = 'expense'
  `).run(
    expense.item,
    expense.amount,
    expense.category,
    expense.date,
    expense.note,
    req.params.id,
    req.user.id
  );
  if (result.changes === 0) return sendError(res, 404, 'Expense not found.');
  return res.json({ expense: { id: req.params.id, ...expense, amount: expense.amount / 100 } });
});

app.delete('/api/expenses/:id', requireUser, function(req, res) {
  const result = database.prepare(`
    DELETE FROM transactions WHERE id = ? AND user_id = ? AND type = 'expense'
  `).run(req.params.id, req.user.id);
  if (result.changes === 0) return sendError(res, 404, 'Expense not found.');
  return res.status(204).end();
});

app.get('/api/transactions', requireUser, function(req, res) {
  const transactions = database.prepare(`
    SELECT id, description, category, amount_cents, note, type, date, created_at
    FROM transactions
    WHERE user_id = ?
    ORDER BY date DESC, created_at DESC
  `).all(req.user.id).map((transaction) => ({
    id: transaction.id,
    description: transaction.description,
    category: transaction.category,
    amount: (transaction.type === 'expense' ? -1 : 1) * transaction.amount_cents / 100,
    note: transaction.note,
    type: transaction.type,
    date: transaction.date,
    createdAt: transaction.created_at
  }));
  return res.json({ transactions });
});

app.post('/api/transactions', requireUser, function(req, res) {
  const { description, category, amount, type, date } = req.body || {};
  const note = req.body && req.body.note === undefined ? '' : req.body && req.body.note;
  const numericAmount = typeof amount === 'number' ? amount : Number(amount);
  if (typeof description !== 'string' || description.trim().length < 1 || description.trim().length > 100) {
    return sendError(res, 400, 'Description must be between 1 and 100 characters.');
  }
  if (!validCategory(category)) {
    return sendError(res, 400, 'Enter a valid category.');
  }
  if (!Number.isFinite(numericAmount) || numericAmount <= 0 || numericAmount > 999999999 || Math.round(numericAmount * 100) < 1) {
    return sendError(res, 400, 'Amount must be greater than zero and less than 1,000,000,000.');
  }
  if (type !== 'income' && type !== 'expense') {
    return sendError(res, 400, 'Choose income or expense.');
  }
  if (!validDate(date)) {
    return sendError(res, 400, 'Enter a valid transaction date.');
  }
  if (typeof note !== 'string' || note.length > 500) {
    return sendError(res, 400, 'Note must be 500 characters or fewer.');
  }

  const transaction = {
    id: crypto.randomUUID(),
    description: description.trim(),
    category: category.trim(),
    amount: Math.round(numericAmount * 100) / 100,
    note: note.trim(),
    type,
    date,
    createdAt: new Date().toISOString()
  };
  database.prepare(`
    INSERT INTO transactions (id, user_id, description, category, amount_cents, note, type, date, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    transaction.id,
    req.user.id,
    transaction.description,
    transaction.category,
    Math.round(transaction.amount * 100),
    transaction.note,
    transaction.type,
    transaction.date,
    transaction.createdAt
  );
  return res.status(201).json({ transaction });
});

app.put('/api/transactions/:id', requireUser, function(req, res) {
  const { description, category, amount, type, date } = req.body || {};
  const note = req.body && req.body.note === undefined ? '' : req.body && req.body.note;
  const numericAmount = typeof amount === 'number' ? amount : Number(amount);
  if (typeof description !== 'string' || description.trim().length < 1 || description.trim().length > 100) {
    return sendError(res, 400, 'Description must be between 1 and 100 characters.');
  }
  if (!validCategory(category)) return sendError(res, 400, 'Enter a valid category.');
  if (!Number.isFinite(numericAmount) || numericAmount <= 0 || numericAmount > 999999999 || Math.round(numericAmount * 100) < 1) {
    return sendError(res, 400, 'Amount must be greater than zero and less than 1,000,000,000.');
  }
  if (type !== 'income' && type !== 'expense') return sendError(res, 400, 'Choose income or expense.');
  if (!validDate(date)) return sendError(res, 400, 'Enter a valid transaction date.');
  if (typeof note !== 'string' || note.length > 500) {
    return sendError(res, 400, 'Note must be 500 characters or fewer.');
  }

  const transaction = {
    id: req.params.id,
    description: description.trim(),
    category: category.trim(),
    amount: Math.round(numericAmount * 100) / 100,
    note: note.trim(),
    type,
    date
  };
  const result = database.prepare(`
    UPDATE transactions
    SET description = ?, category = ?, amount_cents = ?, note = ?, type = ?, date = ?
    WHERE id = ? AND user_id = ?
  `).run(
    transaction.description,
    transaction.category,
    Math.round(transaction.amount * 100),
    transaction.note,
    transaction.type,
    transaction.date,
    transaction.id,
    req.user.id
  );
  if (result.changes === 0) return sendError(res, 404, 'Transaction not found.');
  return res.json({ transaction });
});

app.delete('/api/transactions/:id', requireUser, function(req, res) {
  const result = database.prepare('DELETE FROM transactions WHERE id = ? AND user_id = ?')
    .run(req.params.id, req.user.id);
  if (result.changes === 0) return sendError(res, 404, 'Transaction not found.');
  return res.status(204).end();
});

if (process.env.NODE_ENV === 'production') {
  const clientDirectory = path.join(__dirname, '..', 'dist');
  app.use(express.static(clientDirectory));
  app.get('*path', function(req, res) {
    res.sendFile(path.join(clientDirectory, 'index.html'));
  });
}

app.use(function(error, req, res, next) {
  if (res.headersSent) return next(error);
  console.error(error);
  if (error instanceof SyntaxError && error.status === 400 && 'body' in error) {
    return sendError(res, 400, 'Request body must be valid JSON.');
  }
  return sendError(res, 500, 'Something went wrong. Please try again.');
});

app.locals.database = database;
module.exports = app;
