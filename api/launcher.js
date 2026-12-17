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
  res.setHeader("Cache-Control", "no-store");

  if (req.method === 'OPTIONS') return res.status(200).end();

  try {
    if (req.method !== 'POST') return res.status(405).json({ ok: false });
    if (!process.env.TOKEN_SECRET || process.env.TOKEN_SECRET.length < 32)
      return res.status(503).json({ok: false, error: 'Сервис авторизации не настроен'});
    const body = (await parseReqBody(req)) || {};
    const clientHwid = String(body.hwid || '').trim().toUpperCase();
    if (!/^[0-9A-F]{12}$/.test(clientHwid))
      return res.status(400).json({ok: false, error: 'Некорректный идентификатор устройства'});
    const launch = body.action === 'manifest' || body.action === 'challenge';
    if (body.action && !launch) return res.status(409).json({ok:false,error:'Обновите лаунчер до протокола 4'});
    let user;
    if (launch) {
      const session = security.verifyToken(body.token);
      if (session && session.device === clientHwid) user = await db.getUserByUid(session.uid);
    } else {
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (username && password) user = await db.getUserByName(username);
      if (user && !security.verifyPassword(password, user.password)) user = null;
    }
    if (!user || Number(user.uid) <= 0 || Number(user.uid) === 777)
      return res.status(401).json({ok: false, error: 'Войдите в аккаунт заново'});

    if (!security.entitled(user)) {
      return res.status(403).json({
        ok: false,
        code: 'SUB_EXPIRED',
        error: 'Отсутствует активная подписка Luna Client. Активируйте ключ в личном кабинете на сайте.'
      });
    }

    if (!isBound(user.hwid) && !launch) {
      await db.updateUser(user.uid, {hwid: clientHwid});
      user = await db.getUserByUid(user.uid);
    }
    const boundHwid = String(user?.hwid || '').toUpperCase();
    if (boundHwid !== clientHwid)
      return res.status(403).json({ok: false, error: 'Проверьте привязку устройства на сайте'});
    if (launch) {
      const sha256 = security.releaseHash();
      if (!sha256 || !process.env.LUNA_LAUNCH_PRIVATE_KEY)
        return res.status(503).json({ok:false,error:'Настройте LUNA_JAR_SHA256 и LUNA_LAUNCH_PRIVATE_KEY'});
      if (body.action === 'manifest') return res.status(200).json({ok:true,sha256});
      if (body.sha256 !== sha256) return res.status(409).json({ok:false,error:'Обновите сборку Luna'});
      const ticket = security.challenge(user, {...body, hwid:clientHwid});
      if (!ticket) return res.status(400).json({ok:false,error:'Неверный ключ LunaGuard'});
      return res.status(200).json({ok:true,ticket});
    }
    return res.status(200).json({
      ok: true, protocol: 4,
      uid: user.uid,
      username: user.username,
      role: user.role || 'User',
      subscription: user.subscription,
      subExpiry: user.subExpiry || '2099-12-31',
      hwid: boundHwid || clientHwid || '',
      persistent: !!db.isPostgres,
      token: security.issueToken(user, boundHwid)
    });
  } catch (err) {
    console.error('[API/launcher] Error:', err);
    return res.status(500).json({ ok: false, error: 'Внутренняя ошибка сервера' });
  }
};
