const zlib = require('zlib');
const db = require('./db');
const security = require('./security');

function encodeLunaShareCode(dataObj) {
  try {
    const json = JSON.stringify(dataObj);
    const gz = zlib.gzipSync(Buffer.from(json, 'utf8'));
    const b64 = gz.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return 'LUNA1:' + b64;
  } catch (e) {
    return JSON.stringify(dataObj);
  }
}

function decodeConfigInput(raw) {
  if (!raw) return null;
  if (typeof raw === 'object') return raw;
  const trimmed = String(raw).trim();
  if (trimmed.startsWith('LUNA1:')) {
    const b64 = trimmed.slice(6).replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const json = zlib.gunzipSync(Buffer.from(pad, 'base64')).toString('utf8');
    return JSON.parse(json);
  }
  return JSON.parse(trimmed);
}

module.exports = async (req, res) => {
  security.applyCors(req, res);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');

  if (req.method === 'OPTIONS') return res.status(200).end();

  try {
    // GET: list configs or get single config (by numeric ID or #ID)
    if (req.method === 'GET') {
      const rawId = req.query.id;
      if (rawId) {
        const cleanId = String(rawId).replace(/^#/, '').trim();
        const cfg = await db.getConfigById(cleanId);
        if (!cfg) return res.status(404).json({ ok: false, error: 'Конфиг не найден' });
        await db.incrementConfigDownloads(cfg.id);
        return res.status(200).json({
          ok: true,
          shareId: '#' + cfg.id,
          shareCode: encodeLunaShareCode(cfg.data),
          config: cfg
        });
      }
      const configs = await db.listConfigs();
      const enriched = configs.map(c => ({
        ...c,
        shareId: '#' + c.id,
        shareCode: encodeLunaShareCode(c.data)
      }));
      return res.status(200).json({ ok: true, configs: enriched });
    }

    // POST: publish a new config (supports logged-in web users AND direct in-game LunaClient uploads + LUNA1 share codes)
    if (req.method === 'POST') {
      const body = req.body || {};
      const session = security.sessionFrom(req, body);
      const user = session ? await db.getUserByUid(session.uid) : null;

      const name = String(body.name || '').trim().slice(0, 48);
      const author = user
        ? user.username
        : String(body.author || 'Player').replace(/[^\w.\- ]/g, '').trim().slice(0, 32) || 'Player';
      const description = String(body.description || '').trim().slice(0, 180);

      let data = body.data || body.config || body.shareCode;
      if (typeof data === 'string') {
        try {
          data = decodeConfigInput(data);
        } catch (e) {
          return res.status(400).json({ ok: false, error: 'Некорректный JSON или LUNA1 код конфига' });
        }
      }

      if (!name) {
        return res.status(400).json({ ok: false, error: 'Укажите название конфига' });
      }
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        return res.status(400).json({ ok: false, error: 'Данные конфига пусты или некорректны' });
      }
      if (JSON.stringify(data).length > 131072) {
        return res.status(413).json({ ok: false, error: 'Конфиг слишком большой' });
      }

      const created = await db.createConfig({
        name,
        author,
        description,
        data
      });

      const shareCode = encodeLunaShareCode(created.data);
      return res.status(201).json({
        ok: true,
        shareId: '#' + created.id,
        shareCode,
        message: `Конфиг "${name}" опубликован! Код: #${created.id}`,
        config: { ...created, shareId: '#' + created.id, shareCode }
      });
    }

    // DELETE: remove a config (author or admin only)
    if (req.method === 'DELETE') {
      const id = req.query.id || (req.body && req.body.id);
      if (!id) return res.status(400).json({ ok: false, error: 'ID конфига не указан' });
      const session = security.sessionFrom(req, req.body || {});
      const user = session ? await db.getUserByUid(session.uid) : null;
      const cfg = await db.getConfigById(id);
      if (!user) {
        return res.status(401).json({ ok: false, error: 'Войдите в аккаунт, чтобы удалять конфиги' });
      }
      if (!cfg) return res.status(404).json({ ok: false, error: 'Конфиг не найден' });
      if (Number(user.uid) !== 1 && !security.isAdminRole(user.role) && String(cfg.author || '').toLowerCase() !== String(user.username).toLowerCase()) {
        return res.status(403).json({ ok: false, error: 'Можно удалять только свои конфиги' });
      }
      const deleted = await db.deleteConfig(id);
      return res.status(200).json({ ok: deleted, message: deleted ? 'Конфиг удален' : 'Конфиг не найден' });
    }

    return res.status(405).json({ ok: false, error: 'Метод не поддерживается' });
  } catch (err) {
    console.error('[API/configs] Error:', err);
    return res.status(500).json({ ok: false, error: 'Внутренняя ошибка сервера: ' + err.message });
  }
};
