/*
SuonandoEvent - Availability app (single-service)
Run: npm install && npm start
Env vars:
  PORT (default 3001)
  JWT_SECRET (default 'changeme')
  INVITE_CODE (default 'invite123')

This server uses sqlite3 DB file 'data.db' in the project root.
*/
const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const path = require('path');
const fs = require('fs');
const cors = require('cors');
const bodyParser = require('body-parser');

const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'changeme';
const INVITE_CODE = process.env.INVITE_CODE || 'invite123';

// ensure data directory
if (!fs.existsSync('./data')) fs.mkdirSync('./data');

const db = new sqlite3.Database('./data/data.db');

// create tables
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS availability (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    date TEXT NOT NULL,
    available INTEGER NOT NULL,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, date),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  )`);
});

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

// helpers
function signToken(user) {
  return jwt.sign({ id: user.id, name: user.name, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'Missing Authorization header' });
  const parts = auth.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return res.status(401).json({ error: 'Invalid Authorization format' });
  const token = parts[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// API endpoints
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password, inviteCode } = req.body;
    if (!name || !email || !password || !inviteCode) return res.status(400).json({ error: 'Missing fields' });
    if (inviteCode !== INVITE_CODE) return res.status(403).json({ error: 'Invalid invite code' });
    const hash = await bcrypt.hash(password, 10);
    db.run('INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)', [name, email, hash], function(err) {
      if (err) {
        if (err.message && err.message.includes('UNIQUE')) return res.status(400).json({ error: 'Email already registered' });
        return res.status(500).json({ error: 'DB error' });
      }
      const user = { id: this.lastID, name, email };
      const token = signToken(user);
      res.json({ user, token });
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Missing fields' });
  db.get('SELECT id, name, email, password_hash FROM users WHERE email = ?', [email], async (err, row) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    if (!row) return res.status(400).json({ error: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, row.password_hash);
    if (!ok) return res.status(400).json({ error: 'Invalid credentials' });
    const user = { id: row.id, name: row.name, email: row.email };
    const token = signToken(user);
    res.json({ user, token });
  });
});

// set availability for authenticated user
app.post('/api/availability', authMiddleware, (req, res) => {
  const userId = req.user.id;
  const { date, available } = req.body;
  if (!date || typeof available !== 'boolean') return res.status(400).json({ error: 'Missing fields' });
  db.run(`INSERT INTO availability (user_id, date, available) VALUES (?, ?, ?) 
          ON CONFLICT(user_id, date) DO UPDATE SET available=excluded.available, updated_at=CURRENT_TIMESTAMP`,
         [userId, date, available ? 1 : 0], function(err) {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json({ success: true });
  });
});

// get my availability
app.get('/api/my-availability', authMiddleware, (req, res) => {
  const userId = req.user.id;
  db.all('SELECT date, available, updated_at FROM availability WHERE user_id = ? ORDER BY date DESC', [userId], (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json(rows.map(r => ({ date: r.date, available: !!r.available, updated_at: r.updated_at })));
  });
});

// query availability for a date (returns users available or not)
app.get('/api/availability', (req, res) => {
  const date = req.query.date;
  if (!date) return res.status(400).json({ error: 'Missing date' });
  const sql = `SELECT u.id, u.name, u.email, COALESCE(a.available, 0) AS available
               FROM users u
               LEFT JOIN availability a ON a.user_id = u.id AND a.date = ?`;
  db.all(sql, [date], (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json(rows.map(r => ({ id: r.id, name: r.name, email: r.email, available: !!r.available })));
  });
});

// simple health check
app.get('/health', (req, res) => res.json({ ok: true }));

// serve frontend (if exists)
app.get('*', (req, res) => {
  const index = path.join(__dirname, 'public', 'index.html');
  if (fs.existsSync(index)) return res.sendFile(index);
  res.status(404).send('Not found');
});

app.listen(PORT, () => {
  console.log('Server listening on port', PORT);
});
