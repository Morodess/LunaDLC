const db = require('./db');
const security = require('./security');

module.exports = async (req, res) => {
  security.applyCors(req, res);
  if (req.method === 'OPTIONS') return res.status(200).end();

  try {
    const query = req.query || (req.url && req.url.includes('?') ? Object.fromEntries(new URL(req.url, 'http://localhost').searchParams) : {});
    const session = security.sessionFrom(req, query);
    if (!session) {
      return res.status(401).json({ ok: false, error: 'Требуется авторизация на сайте' });
    }
    const user = await db.getUserByUid(session.uid);
    if (!user) {
      return res.status(404).json({ ok: false, error: 'Пользователь не найден' });
    }

    const now = new Date();
    const rLower = (user.role || '').toLowerCase();
    const isPrivileged = user.subscription === 'Lifetime' || rLower === 'admin' || rLower === 'dev';
    const isSubActive = isPrivileged || (user.subExpiry && new Date(user.subExpiry) >= now && user.subscription !== 'Не активна' && user.subscription !== 'Нет подписки');

    if (!isSubActive) {
      return res.status(403).json({ ok: false, error: 'Скачивание лаунчера доступно только с активной подпиской' });
    }

    const target = process.env.LAUNCHER_DOWNLOAD_URL || '';
    if (!target) {
      return res.status(503).json({
        ok: false,
        error: 'LAUNCHER_DOWNLOAD_URL не настроен на сервере.'
      });
    }

    // Redirect to the release asset URL (Vercel Serverless Functions have a 4.5MB response body limit,
    // so a 24MB .exe cannot be buffered through res.send()).
    res.writeHead(302, {
      Location: target,
      'Cache-Control': 'no-store'
    });
    return res.end();
  } catch (err) {
    console.error('[API/download] Error:', err);
    return res.status(500).json({ ok: false, error: 'Ошибка сервера при скачивании' });
  }
};
