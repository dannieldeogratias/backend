const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const dataDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'finfolk-test-'));
process.env.DB_FILE = path.join(dataDirectory, 'finance.sqlite');
process.env.LEGACY_DATA_FILE = path.join(dataDirectory, 'legacy.json');
const legacySalt = '0123456789abcdef0123456789abcdef';
fs.writeFileSync(process.env.LEGACY_DATA_FILE, JSON.stringify({
  users: [{
    id: 'legacy-user',
    name: 'Legacy User',
    email: 'legacy@example.test',
    salt: legacySalt,
    passwordHash: crypto.scryptSync('legacy-password-123', legacySalt, 64).toString('hex'),
    createdAt: '2026-01-01T00:00:00.000Z'
  }],
  transactions: [{
    id: 'legacy-transaction',
    userId: 'legacy-user',
    description: 'Imported transaction',
    category: 'Other',
    amount: 10.25,
    type: 'expense',
    date: '2026-01-02',
    createdAt: '2026-01-02T00:00:00.000Z'
  }]
}));
const app = require('./index');

let server;
let baseUrl;

test.before(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  app.locals.database.close();
  fs.rmSync(dataDirectory, { recursive: true, force: true });
});

async function createAccount(name, email) {
  const response = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, email, password: 'secure-password-123' })
  });
  assert.equal(response.status, 201);
  return response.headers.get('set-cookie').split(';')[0];
}

async function createTransaction(cookie, description) {
  const response = await fetch(`${baseUrl}/api/transactions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({
      description,
      category: 'Other',
      amount: 25.5,
      type: 'expense',
      date: '2026-12-01'
    })
  });
  assert.equal(response.status, 201);
  return (await response.json()).transaction;
}

async function createExpense(cookie, item, amount, category, date, note) {
  const response = await fetch(`${baseUrl}/api/expenses`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ item, amount, category, date, note })
  });
  assert.equal(response.status, 201);
  return (await response.json()).expense;
}

test('finance data is private to the authenticated account', async () => {
  const firstUserCookie = await createAccount('First User', 'first@example.test');
  const secondUserCookie = await createAccount('Second User', 'second@example.test');
  const savedPassword = app.locals.database.prepare('SELECT salt, password_hash FROM users WHERE email = ?')
    .get('first@example.test');
  assert.ok(savedPassword.salt);
  assert.notEqual(savedPassword.password_hash, 'secure-password-123');
  assert.equal(savedPassword.password_hash.length, 128);

  const privateTransaction = await createTransaction(firstUserCookie, 'Private purchase');

  const secondUserTransactions = await fetch(`${baseUrl}/api/transactions`, {
    headers: { Cookie: secondUserCookie }
  });
  assert.deepEqual((await secondUserTransactions.json()).transactions, []);

  const attemptDelete = await fetch(`${baseUrl}/api/transactions/${privateTransaction.id}`, {
    method: 'DELETE',
    headers: { Cookie: secondUserCookie }
  });
  assert.equal(attemptDelete.status, 404);

  const firstUserTransactions = await fetch(`${baseUrl}/api/transactions`, {
    headers: { Cookie: firstUserCookie }
  });
  assert.equal((await firstUserTransactions.json()).transactions[0].description, 'Private purchase');
});

test('login verifies passwords and logout revokes API access', async () => {
  const wrongPassword = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'first@example.test', password: 'not-the-password' })
  });
  assert.equal(wrongPassword.status, 401);

  const login = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'first@example.test', password: 'secure-password-123' })
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get('set-cookie').split(';')[0];

  const logout = await fetch(`${baseUrl}/api/auth/logout`, {
    method: 'POST',
    headers: { Cookie: cookie }
  });
  assert.equal(logout.status, 200);

  const protectedRequest = await fetch(`${baseUrl}/api/transactions`, {
    headers: { Cookie: cookie }
  });
  assert.equal(protectedRequest.status, 401);
});

test('previous JSON accounts and transactions are imported into SQLite', async () => {
  const login = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'legacy@example.test', password: 'legacy-password-123' })
  });
  assert.equal(login.status, 200);

  const response = await fetch(`${baseUrl}/api/transactions`, {
    headers: { Cookie: login.headers.get('set-cookie').split(';')[0] }
  });
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.transactions[0].description, 'Imported transaction');
  assert.equal(data.transactions[0].amount, 10.25);
});

test('expense API supports private creation, filters, updates, and deletion', async () => {
  const firstUserCookie = await createAccount('Expense Owner', 'expense-owner@example.test');
  const secondUserCookie = await createAccount('Other Owner', 'other-owner@example.test');
  const grocery = await createExpense(
    firstUserCookie,
    'Groceries',
    42.75,
    'Food',
    '2026-12-10',
    'Weekly shopping'
  );
  await createExpense(firstUserCookie, 'Bus pass', 20, 'Transport', '2026-11-02');
  await createExpense(secondUserCookie, 'Private bill', 90, 'Bills', '2026-12-05');

  const filteredResponse = await fetch(`${baseUrl}/api/expenses?category=Food&month=2026-12`, {
    headers: { Cookie: firstUserCookie }
  });
  assert.equal(filteredResponse.status, 200);
  const filtered = (await filteredResponse.json()).expenses;
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].item, 'Groceries');
  assert.equal(filtered[0].note, 'Weekly shopping');
  assert.equal(filtered[0].amount, 42.75);

  const summaryResponse = await fetch(`${baseUrl}/api/expenses/summary?month=2026-12`, {
    headers: { Cookie: firstUserCookie }
  });
  assert.equal(summaryResponse.status, 200);
  const summary = await summaryResponse.json();
  assert.equal(summary.month, '2026-12');
  assert.equal(summary.totalSpent, 42.75);
  assert.deepEqual(summary.categories, [{ category: 'Food', totalSpent: 42.75 }]);

  const otherUserSummary = await fetch(`${baseUrl}/api/expenses/summary?month=2026-12`, {
    headers: { Cookie: secondUserCookie }
  });
  assert.equal((await otherUserSummary.json()).totalSpent, 90);

  const updatedResponse = await fetch(`${baseUrl}/api/expenses/${grocery.id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Cookie: firstUserCookie },
    body: JSON.stringify({
      item: 'Market groceries',
      amount: 48.25,
      category: 'Food',
      date: '2026-12-11',
      note: 'Updated receipt'
    })
  });
  assert.equal(updatedResponse.status, 200);
  assert.equal((await updatedResponse.json()).expense.note, 'Updated receipt');

  const otherUserUpdate = await fetch(`${baseUrl}/api/expenses/${grocery.id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Cookie: secondUserCookie },
    body: JSON.stringify({
      item: 'Not yours',
      amount: 1,
      category: 'Other',
      date: '2026-12-12'
    })
  });
  assert.equal(otherUserUpdate.status, 404);

  const otherUserDelete = await fetch(`${baseUrl}/api/expenses/${grocery.id}`, {
    method: 'DELETE',
    headers: { Cookie: secondUserCookie }
  });
  assert.equal(otherUserDelete.status, 404);

  const deleteResponse = await fetch(`${baseUrl}/api/expenses/${grocery.id}`, {
    method: 'DELETE',
    headers: { Cookie: firstUserCookie }
  });
  assert.equal(deleteResponse.status, 204);
});

test('expense API validates filters and requires authentication', async () => {
  const unauthenticated = await fetch(`${baseUrl}/api/expenses`);
  assert.equal(unauthenticated.status, 401);

  const cookie = await createAccount('Filter User', 'filter-user@example.test');
  const invalidMonth = await fetch(`${baseUrl}/api/expenses?month=2026-13`, {
    headers: { Cookie: cookie }
  });
  assert.equal(invalidMonth.status, 400);
  const missingMonth = await fetch(`${baseUrl}/api/expenses/summary`, {
    headers: { Cookie: cookie }
  });
  assert.equal(missingMonth.status, 400);

  const invalidExpense = await fetch(`${baseUrl}/api/expenses`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({
      item: 'No amount',
      amount: -1,
      category: 'Food',
      date: '2026-12-01'
    })
  });
  assert.equal(invalidExpense.status, 400);
  assert.equal((await invalidExpense.json()).error, 'Amount must be greater than zero and less than 1,000,000,000.');

  const invalidCategory = await fetch(`${baseUrl}/api/expenses`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({
      item: 'Invalid category',
      amount: 10,
      category: '<>',
      date: '2026-12-01'
    })
  });
  assert.equal(invalidCategory.status, 400);
  assert.match((await invalidCategory.json()).error, /valid category/i);

  const invalidDate = await fetch(`${baseUrl}/api/expenses`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({
      item: 'Invalid date',
      amount: 10,
      category: 'Food',
      date: '2026-02-30'
    })
  });
  assert.equal(invalidDate.status, 400);
  assert.match((await invalidDate.json()).error, /valid expense date/i);
});

test('registration and login return clear validation errors', async () => {
  const invalidRegistration = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'Invalid', email: 'not-an-email', password: 'short' })
  });
  assert.equal(invalidRegistration.status, 400);
  assert.equal((await invalidRegistration.json()).error, 'Enter a valid email address.');

  const invalidPassword = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'Invalid', email: 'valid@example.test', password: 'short' })
  });
  assert.equal(invalidPassword.status, 400);
  assert.equal((await invalidPassword.json()).error, 'Password must be between 8 and 128 characters.');

  const invalidLogin = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'invalid', password: 'secure-password-123' })
  });
  assert.equal(invalidLogin.status, 400);
  assert.equal((await invalidLogin.json()).error, 'Enter a valid email address.');
});

test('transaction routes reject unauthenticated access', async () => {
  const response = await fetch(`${baseUrl}/api/transactions`);
  assert.equal(response.status, 401);
});

test('health endpoint reports that the API is running', async () => {
  const response = await fetch(`${baseUrl}/health`);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    status: 'success',
    message: 'Finance API is running'
  });
});
