const path = require('path');
const fs = require('fs');
const db = require('./db');
const security = require('./security');

module.exports = async (req, res) => {
  security.applyCors(req, res);

  if (req.method === 'OPTIONS') return res.status(200).end();

  try {
    const session = security.sessionFrom(req, req.body || {});
    if (!session) {
      return res.status(401).json({ ok: false, error: 'Войдите в аккаунт, чтобы устанавливать конфиги' });
    }
    let name = '';
    let data = null;

    if (req.method === 'GET' && req.query.id) {
      const cfg = await db.getConfigById(req.query.id);
      if (cfg) {
        name = cfg.name;
        data = cfg.data;
        await db.incrementConfigDownloads(req.query.id);
      }
    } else if (req.method === 'POST') {
      const body = req.body || {};
      name = body.name;
      data = body.data || body.config;
      if (body.id) {
        await db.incrementConfigDownloads(body.id).catch(() => {});
      }
    }

    if (!name || !data) {
      return res.status(400).json({ ok: false, error: 'Конфиг не найден' });
    }

    const safeName = name.replace(/[^a-zA-Z0-9_\u0400-\u04FF -]/g, '_').trim() || 'CloudConfig';

    // Target directory: %APPDATA%\.minecraft\LunaClient\configs
    const appData = process.env.APPDATA || path.join(process.env.USERPROFILE || '', 'AppData', 'Roaming');
    const targetDirs = [
      path.join(appData, '.minecraft', 'LunaClient', 'configs'),
      path.join(process.cwd(), '..', '.minecraft', 'LunaClient', 'configs')
    ];

    let written = false;
    for (const dir of targetDirs) {
      try {
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        const filePath = path.join(dir, `${safeName}.json`);
        fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
        written = true;
      } catch (e) {}
    }

    return res.status(200).json({
      ok: true,
      message: `Конфиг "${safeName}" успешно установлен в лаунчер и клиент!`,
      name: safeName,
      written
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
};
