const db = require('./db');
const security = require('./security');

async function parseReqBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch (e) {}
  }
  if (Buffer.isBuffer(req.body)) {
    try { return JSON.parse(req.body.toString('utf8')); } catch (e) {}
  }
  return new Promise((resolve) => {
    let data = '';
    req.on('data', chunk => { data += chunk; });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch (e) { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}

module.exports = async (req, res) => {
  security.applyCors(req, res);

  if (req.method === 'OPTIONS') return res.status(200).end();

  try {
    const rawBody = await parseReqBody(req);
    const query = req.query || {};
    const body = { ...query, ...rawBody };
    const action = body.action || query.action || 'login';

    // 1. REGISTER
    if (action === 'register') {
      const username = (body.username || '').trim();
      const password = (body.password || '').trim();
      const confirmPassword = (body.confirmPassword || '').trim();

      if (!username || username.length < 3 || username.length > 20) {
        return res.status(400).json({ ok: false, error: 'Логин должен содержать от 3 до 20 символов' });
      }
      const userRegex = /^[a-zA-Z0-9_]+$/;
      if (!userRegex.test(username)) {
        return res.status(400).json({ ok: false, error: 'Логин может содержать только латинские буквы, цифры и _ (без пробелов)' });
      }
      if (!password || password.length < 6) {
        return res.status(400).json({ ok: false, error: 'Пароль должен содержать минимум 6 символов' });
      }
      if (confirmPassword && password !== confirmPassword) {
        return res.status(400).json({ ok: false, error: 'Пароли не совпадают' });
      }

      const existing = await db.getUserByName(username);
      if (existing) {
        return res.status(400).json({ ok: false, error: 'Пользователь с таким никнеймом уже зарегистрирован' });
      }

      const created = await db.createUser({
        username,
        password,
        role: 'User',
        subscription: 'Не активна',
        subExpiry: '2000-01-01',
        hwid: ''
      });

      const safeUser = security.safeUser(created);
      return res.status(200).json({
        ok: true,
        user: { ...safeUser, token: security.issueToken(created) },
        message: `Успешная регистрация! Присвоен реальный UID: #${created.uid}`
      });
    }

    // 2. CHANGE PASSWORD
    if (action === 'change_password') {
      const uid = parseInt(body.uid, 10);
      const oldPassword = (body.oldPassword || '').trim();
      const newPassword = (body.newPassword || '').trim();
      const confirmNewPassword = (body.confirmNewPassword || '').trim();

      if (!uid || isNaN(uid)) {
        return res.status(400).json({ ok: false, error: 'Не указан UID пользователя' });
      }
      if (!oldPassword || !newPassword) {
        return res.status(400).json({ ok: false, error: 'Заполните текущий и новый пароль' });
      }
      if (newPassword.length < 6) {
        return res.status(400).json({ ok: false, error: 'Новый пароль должен содержать от 6 символов' });
      }
      if (confirmNewPassword && newPassword !== confirmNewPassword) {
        return res.status(400).json({ ok: false, error: 'Новые пароли не совпадают' });
      }

      const user = await db.getUserByUid(uid);
      if (!user) {
        return res.status(404).json({ ok: false, error: 'Пользователь не найден' });
      }
      if (!security.verifyPassword(oldPassword, user.password)) {
        return res.status(401).json({ ok: false, error: 'Текущий пароль указан неверно' });
      }

      const updated = await db.updateUser(uid, { password: newPassword });
      const safeUser = security.safeUser(updated);
      return res.status(200).json({ ok: true, user: safeUser, message: 'Пароль успешно обновлен!' });
    }

    // 3. DELETE ACCOUNT
    if (action === 'delete_account') {
      const uid = parseInt(body.uid, 10);
      const password = (body.password || '').trim();

      if (!uid || isNaN(uid)) {
        return res.status(400).json({ ok: false, error: 'Не указан UID пользователя' });
      }
      if (!password) {
        return res.status(400).json({ ok: false, error: 'Для подтверждения удаления введите пароль' });
      }

      const user = await db.getUserByUid(uid);
      if (!user) {
        return res.status(404).json({ ok: false, error: 'Пользователь не найден' });
      }
      if (!security.verifyPassword(password, user.password)) {
        return res.status(401).json({ ok: false, error: 'Неверный пароль' });
      }

      // Safeguard: protect root admin UID 1
      if (uid === 1) {
        return res.status(403).json({ ok: false, error: 'Основной аккаунт администратора не может быть удален' });
      }

      const deleted = await db.deleteUser(uid);
      if (!deleted) {
        return res.status(500).json({ ok: false, error: 'Не удалось удалить аккаунт' });
      }

      return res.status(200).json({ ok: true, message: 'Аккаунт успешно удален' });
    }

    // 4. GET PROFILE BY UID. Only the account owner (session or password) may read it.
    //    Issuing a token here without a check let anyone mint a session from a UID.
    if (action === 'get_profile') {
      const uid = parseInt(body.uid || req.query.uid, 10);
      if (!uid || isNaN(uid)) {
        return res.status(400).json({ ok: false, error: 'Не указан UID' });
      }
      const user = await db.getUserByUid(uid);
      if (!user) {
        return res.status(404).json({ ok: false, error: 'Пользователь не найден' });
      }
      const session = security.sessionFrom(req, body);
      const password = (body.password || '').trim();
      const owns = (session && Number(session.uid) === uid)
        || (password && security.verifyPassword(password, user.password));
      if (!owns) {
        return res.status(401).json({ ok: false, error: 'Войдите в аккаунт, чтобы обновить профиль' });
      }
      const safeUser = security.safeUser(user);
      return res.status(200).json({
        ok: true,
        hwid: safeUser.hwid || '',
        role: safeUser.role || 'User',
        persistent: !!db.isPostgres,
        user: { ...safeUser, token: security.issueToken(user) }
      });
    }

    // 4b. Change the account tag. Admin may pick any display tag. Everyone else stays User.
    if (action === 'set_tag') {
      const username = (body.username || '').trim();
      const password = (body.password || '').trim();
      const requested = (body.role || body.tag || '').trim();
      if (!username || !password) {
        return res.status(400).json({ ok: false, error: 'Укажите логин и пароль' });
      }
      if (!requested || requested.length > 16 || !/^[A-Za-z0-9_-]+$/.test(requested)) {
        return res.status(400).json({ ok: false, error: 'Тег: 1–16 символов, латиница, цифры, _ и -' });
      }
      const user = await db.getUserByName(username);
      if (!user || !security.verifyPassword(password, user.password)) {
        return res.status(401).json({ ok: false, error: 'Неверный логин или пароль' });
      }
      const allowed = ['User', 'Media', 'VIP', 'Dev', 'Staff', 'Premium'];
      const isAdmin = security.isAdminRole(user.role);
      const canonical = allowed.find(t => t.toLowerCase() === requested.toLowerCase()) || requested;
      if (!isAdmin && canonical.toLowerCase() !== 'user') {
        return res.status(403).json({ ok: false, error: 'Менять тег может только администратор' });
      }
      if (canonical.toLowerCase() === 'admin' && !isAdmin) {
        return res.status(403).json({ ok: false, error: 'Недостаточно прав' });
      }
      const role = canonical.toLowerCase() === 'admin' ? 'Admin' : canonical;
      const updated = await db.updateUser(user.uid, { role });
      const safeUser = security.safeUser(updated || { ...user, role });
      return res.status(200).json({
        ok: true,
        role: safeUser.role,
        hwid: safeUser.hwid || '',
        user: { ...safeUser, token: security.issueToken(updated || user) },
        message: `Тег обновлён: [${safeUser.role}]`
      });
    }

    // 5. LOGIN
    const username = (body.username || '').trim();
    const password = (body.password || '').trim();

    if (!username) {
      return res.status(400).json({ ok: false, error: 'Введите ваш логин или никнейм' });
    }
    if (!password) {
      return res.status(400).json({ ok: false, error: 'Введите пароль' });
    }

    const user = await db.getUserByName(username);
    if (!user) {
      return res.status(404).json({ ok: false, error: 'Пользователь с таким никнеймом не найден' });
    }

    if (!security.verifyPassword(password, user.password)) {
      return res.status(401).json({ ok: false, error: 'Неверный пароль' });
    }

    // Transparently upgrade legacy plaintext rows after a successful login.
    if (!security.isHashedPassword(user.password)) {
      try { await db.updateUser(user.uid, { password }); } catch (e) {}
    }

    const safeUser = security.safeUser(user);
    return res.status(200).json({
      ok: true,
      user: { ...safeUser, token: security.issueToken(user) },
      message: 'Авторизация успешна'
    });

  } catch (err) {
    console.error('[API/auth] Error:', err);
    return res.status(500).json({ ok: false, error: 'Внутренняя ошибка сервера' });
  }
};
