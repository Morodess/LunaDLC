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

function isBound(hwid) {
  return !!(hwid && String(hwid).trim() && String(hwid).trim() !== 'Не привязан');
}

module.exports = async (req, res) => {
  security.applyCors(req, res);

  if (req.method === 'OPTIONS') return res.status(200).end();

  try {
    const rawBody = await parseReqBody(req);
    const query = req.query || {};
    const body = { ...query, ...rawBody };
    const action = (body.action || 'reset').toString().trim().toLowerCase();

    // BIND HWID (launcher login / play)
    if (action === 'bind' || action === 'report') {
      const username = (body.username || '').trim();
      const password = (body.password || '').trim();
      const clientHwid = (body.hwid || '').trim();
      const uidHint = parseInt(body.uid, 10);

      if (!clientHwid) {
        return res.status(400).json({ ok: false, error: 'Не указан HWID' });
      }

      let user = null;
      if (username && password) {
        user = await db.getUserByName(username);
        if (!user || !security.verifyPassword(password, user.password)) {
          return res.status(401).json({ ok: false, error: 'Неверный логин или пароль' });
        }
      } else if (uidHint && password) {
        user = await db.getUserByUid(uidHint);
        if (!user || !security.verifyPassword(password, user.password)) {
          return res.status(401).json({ ok: false, error: 'Неверный логин или пароль' });
        }
      } else {
        return res.status(400).json({ ok: false, error: 'Укажите логин/пароль и HWID' });
      }

      let boundHwid = user.hwid || '';
      if (!isBound(boundHwid)) {
        const updated = await db.updateUser(user.uid, { hwid: clientHwid });
        boundHwid = (updated && updated.hwid) || clientHwid;
      } else if (boundHwid.toUpperCase() !== clientHwid.toUpperCase()) {
        return res.status(403).json({
          ok: false,
          code: 'HWID_MISMATCH',
          error: 'Оборудование не совпадает с привязанным. Сбросьте HWID на сайте в личном кабинете.',
          hwid: boundHwid
        });
      }

      const safeUser = security.safeUser(await db.getUserByUid(user.uid));
      safeUser.hwid = boundHwid;

      return res.status(200).json({
        ok: true,
        user: safeUser,
        hwid: boundHwid,
        persistent: !!db.isPostgres,
        message: 'HWID привязан'
      });
    }

    // RESET HWID (cabinet self-service / default)
    const uid = parseInt(body.uid, 10);
    if (!uid || isNaN(uid)) {
      return res.status(400).json({ ok: false, error: 'Не указан UID' });
    }

    const user = await db.getUserByUid(uid);
    if (!user) {
      return res.status(404).json({ ok: false, error: 'Пользователь не найден' });
    }

    // Self-service reset must prove ownership: either a valid session token for this UID or the
    // account password. Previously anyone could wipe any account's HWID knowing only its number.
    const session = security.sessionFrom(req, body);
    const providedPassword = (body.password || '').trim();
    const ownsAccount = (session && Number(session.uid) === uid)
        || (providedPassword && security.verifyPassword(providedPassword, user.password))
        || (session && (Number(session.uid) === 1 || security.isAdminRole(session.role)));
    if (!ownsAccount) {
      return res.status(401).json({ ok: false, error: 'Требуется авторизация: войдите в аккаунт на сайте' });
    }

    const isSubActive = (user.subscription === 'Lifetime' || (user.subExpiry && new Date(user.subExpiry) >= new Date()))
        && user.subscription !== 'Не активна' && user.subscription !== 'Нет подписки';
    if (!isSubActive && !security.isAdminRole(user.role) && Number(user.uid) !== 1) {
      return res.status(403).json({ ok: false, error: 'Сброс HWID недоступен без активной подписки' });
    }

    if (!isBound(user.hwid)) {
      return res.status(400).json({ ok: false, error: 'HWID еще не привязан к вашей учетной записи' });
    }

    const updated = await db.updateUser(uid, { hwid: '' });
    const safeUser = security.safeUser(updated);

    return res.status(200).json({
      ok: true,
      user: safeUser,
      message: 'HWID успешно сброшен! Теперь вы можете авторизоваться с нового компьютера.'
    });
  } catch (err) {
    console.error('[API/hwid] Error:', err);
    return res.status(500).json({ ok: false, error: 'Внутренняя ошибка сервера' });
  }
};
