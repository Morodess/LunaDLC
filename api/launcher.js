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
    const username = (body.username || '').trim();
    const password = (body.password || '').trim();
    const clientHwid = (body.hwid || '').trim();

    if (!username || !password) {
      return res.status(400).json({ ok: false, error: 'Укажите логин и пароль' });
    }

    const user = await db.getUserByName(username);
    if (!user || !security.verifyPassword(password, user.password)) {
      return res.status(401).json({ ok: false, error: 'Неверный логин или пароль' });
    }

    // Check subscription expiry
    const now = new Date();
    const rLower = (user.role || '').toLowerCase();
    const isPrivileged = user.subscription === 'Lifetime' || rLower === 'admin' || rLower === 'vip' || rLower === 'media' || rLower === 'dev';
    const isSubActive = isPrivileged || (user.subExpiry && new Date(user.subExpiry) >= now && user.subscription !== 'Не активна' && user.subscription !== 'Нет подписки');

    if (!isSubActive) {
      return res.status(403).json({
        ok: false,
        code: 'SUB_EXPIRED',
        error: 'Отсутствует активная подписка Luna Client. Активируйте ключ в личном кабинете на сайте.'
      });
    }

    // HWID Verification / Auto-bind
    let boundHwid = user.hwid || '';
    if (clientHwid) {
      if (!isBound(boundHwid)) {
        // First launch or after reset: auto-bind client HWID
        const updated = await db.updateUser(user.uid, { hwid: clientHwid });
        boundHwid = (updated && updated.hwid) || clientHwid;
        // Re-read to confirm persistence (important on cloud DB)
        const confirmed = await db.getUserByUid(user.uid);
        if (confirmed && isBound(confirmed.hwid)) boundHwid = confirmed.hwid;
        else boundHwid = clientHwid;
      } else if (boundHwid.toUpperCase() !== clientHwid.toUpperCase()) {
        return res.status(403).json({
          ok: false,
          code: 'HWID_MISMATCH',
          error: 'Ошибка HWID: Данный аккаунт уже привязан к другому компьютеру! Сбросьте HWID на сайте в личном кабинете.'
        });
      }
    }

    return res.status(200).json({
      ok: true,
      uid: user.uid,
      username: user.username,
      role: user.role || 'User',
      subscription: user.subscription,
      subExpiry: user.subExpiry || '2099-12-31',
      hwid: boundHwid || clientHwid || '',
      persistent: !!db.isPostgres,
      token: security.issueToken({ ...user, role: user.role })
    });
  } catch (err) {
    console.error('[API/launcher] Error:', err);
    return res.status(500).json({ ok: false, error: 'Внутренняя ошибка сервера' });
  }
};
