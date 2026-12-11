const express = require('express');
const session = require('express-session');
const { DatabaseSync } = require('node:sqlite');
const crypto = require('crypto');

const app = express();

/* ---------- 1. БАЗА ДАННЫХ: таблицы и связи ---------- */
const db = new DatabaseSync('app.db');
db.exec('PRAGMA foreign_keys = ON');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    category_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (category_id) REFERENCES categories(id)
  );
`);
if (db.prepare('SELECT COUNT(*) c FROM categories').get().c === 0) {
  const ins = db.prepare('INSERT INTO categories (name) VALUES (?)');
  ['Учёба', 'Работа', 'Личное'].forEach(n => ins.run(n));
}

/* ---------- Настройки ---------- */
app.use(express.urlencoded({ extended: false }));
app.use(express.static('public'));
// 6. СЕССИИ
app.use(session({
  secret: 'change-this-secret',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, maxAge: 1000 * 60 * 60 }
}));

/* ---------- Помощники ---------- */
const esc = s => String(s).replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// 8. COOKIE: читаем вручную (без cookie-parser)
function getCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

const hashPassword = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');

function page(req, title, body) {
  const theme = getCookies(req).theme === 'dark' ? 'dark' : 'light';
  const user = req.session.username;
  const views = req.session.views || 0;
  const flash = req.session.flash;
  delete req.session.flash;
  return `<!DOCTYPE html>
<html lang="ru"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title><link rel="stylesheet" href="/style.css"></head>
<body class="${theme}">
<header>
  <h1>📝 Notes</h1>
  <nav>
    ${user ? `<span>Привет, ${esc(user)}</span> <a href="/notes">Заметки</a>
      <form action="/logout" method="post" class="inline"><button>Выйти</button></form>`
      : `<a href="/login">Вход</a> <a href="/register">Регистрация</a>`}
    <a href="/theme?mode=${theme === 'dark' ? 'light' : 'dark'}">${theme === 'dark' ? '☀️' : '🌙'}</a>
  </nav>
</header>
<main>
  ${flash ? `<p class="flash ${flash.type}">${esc(flash.text)}</p>` : ''}
  ${body}
</main>
<footer>Просмотров страниц в этой сессии: ${views}</footer>
</body></html>`;
}

// счётчик страниц в сессии (данные между страницами)
app.use((req, res, next) => {
  if (req.method === 'GET' && !req.path.includes('.')) {
    req.session.views = (req.session.views || 0) + 1;
  }
  next();
});

const requireAuth = (req, res, next) =>
  req.session.userId ? next() : res.redirect('/login');

/* ---------- Тема (cookie) ---------- */
app.get('/theme', (req, res) => {
  const mode = req.query.mode === 'dark' ? 'dark' : 'light';
  res.cookie('theme', mode, { maxAge: 1000 * 60 * 60 * 24 * 365 });
  res.redirect(req.get('referer') || '/');
});

app.get('/', (req, res) => res.redirect(req.session.userId ? '/notes' : '/login'));

/* ---------- Регистрация + 5. ВАЛИДАЦИЯ ---------- */
app.get('/register', (req, res) => {
  res.send(page(req, 'Регистрация', `
    <h2>Регистрация</h2>
    <form method="post" action="/register">
      <label>Логин (3–20 символов: буквы, цифры, _)
        <input name="username" required></label>
      <label>Пароль (минимум 6 символов)
        <input type="password" name="password" required></label>
      <button>Создать аккаунт</button>
    </form>`));
});

app.post('/register', (req, res) => {
  const username = (req.body.username || '').trim();
  const password = req.body.password || '';
  const errors = [];
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) errors.push('Неверный логин.');
  if (password.length < 6) errors.push('Пароль слишком короткий.');
  if (!errors.length && db.prepare('SELECT 1 FROM users WHERE username = ?').get(username))
    errors.push('Такой логин уже занят.');
  if (errors.length) {
    req.session.flash = { type: 'error', text: errors.join(' ') };
    return res.redirect('/register');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  db.prepare('INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)')
    .run(username, salt, hashPassword(password, salt));
  req.session.flash = { type: 'ok', text: 'Аккаунт создан. Войдите.' };
  res.redirect('/login');
});

/* ---------- 7. АВТОРИЗАЦИЯ ---------- */
app.get('/login', (req, res) => {
  const lastUser = getCookies(req).lastUser || ''; // cookie: запоминаем логин
  res.send(page(req, 'Вход', `
    <h2>Вход</h2>
    <form method="post" action="/login">
      <label>Логин <input name="username" value="${esc(lastUser)}" required></label>
      <label>Пароль <input type="password" name="password" required></label>
      <button>Войти</button>
    </form>`));
});

app.post('/login', (req, res) => {
  const username = (req.body.username || '').trim();
  const password = req.body.password || '';
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  const ok = user && crypto.timingSafeEqual(
    Buffer.from(hashPassword(password, user.salt), 'hex'),
    Buffer.from(user.password_hash, 'hex'));
  if (!ok) {
    req.session.flash = { type: 'error', text: 'Неверный логин или пароль.' };
    return res.redirect('/login');
  }
  res.cookie('lastUser', username, { maxAge: 1000 * 60 * 60 * 24 * 30, httpOnly: true });
  req.session.regenerate(() => {
    req.session.userId = user.id;
    req.session.username = user.username;
    res.redirect('/notes');
  });
});

app.post('/logout', (req, res) => req.session.destroy(() => res.redirect('/login')));

/* ---------- 3. Динамическая страница из БД (только свои данные) ---------- */
app.get('/notes', requireAuth, (req, res) => {
  const cats = db.prepare('SELECT * FROM categories').all();
  const notes = db.prepare(`
    SELECT n.id, n.title, n.content, n.created_at, c.name AS category
    FROM notes n JOIN categories c ON c.id = n.category_id
    WHERE n.user_id = ? ORDER BY n.id DESC`).all(req.session.userId);

  res.send(page(req, 'Заметки', `
    <h2>Новая заметка</h2>
    <form method="post" action="/notes">
      <label>Заголовок <input name="title" maxlength="100" required></label>
      <label>Категория
        <select name="category_id">
          ${cats.map(c => `<option value="${c.id}">${esc(c.name)}</option>`).join('')}
        </select></label>
      <label>Текст <textarea name="content" rows="3" maxlength="1000"></textarea></label>
      <button>Сохранить</button>
    </form>
    <h2>Мои заметки (${notes.length})</h2>
    ${notes.length ? notes.map(n => `
      <article class="note">
        <h3>${esc(n.title)} <small>[${esc(n.category)}]</small></h3>
        <p>${esc(n.content)}</p>
        <small>${esc(n.created_at)}</small>
        <form method="post" action="/notes/${n.id}/delete" class="inline">
          <button class="danger">Удалить</button>
        </form>
      </article>`).join('') : '<p>Заметок пока нет.</p>'}
  `));
});

/* ---------- 4 + 5. Сохранение данных с валидацией ---------- */
app.post('/notes', requireAuth, (req, res) => {
  const title = (req.body.title || '').trim();
  const content = (req.body.content || '').trim();
  const categoryId = Number(req.body.category_id);
  const errors = [];
  if (!title || title.length > 100) errors.push('Заголовок: 1–100 символов.');
  if (content.length > 1000) errors.push('Текст слишком длинный.');
  if (!db.prepare('SELECT 1 FROM categories WHERE id = ?').get(categoryId))
    errors.push('Неверная категория.');
  if (errors.length) {
    req.session.flash = { type: 'error', text: errors.join(' ') };
    return res.redirect('/notes');
  }
  db.prepare('INSERT INTO notes (user_id, category_id, title, content) VALUES (?, ?, ?, ?)')
    .run(req.session.userId, categoryId, title, content);
  req.session.flash = { type: 'ok', text: 'Заметка сохранена.' };
  res.redirect('/notes');
});

app.post('/notes/:id/delete', requireAuth, (req, res) => {
  // user_id в условии: нельзя удалить чужую заметку
  db.prepare('DELETE FROM notes WHERE id = ? AND user_id = ?')
    .run(Number(req.params.id), req.session.userId);
  res.redirect('/notes');
});

app.listen(3000, () => console.log('http://localhost:3000'));
