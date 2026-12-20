const { randomInt } = require('node:crypto');
const { gunzipSync, inflateRawSync } = require('node:zlib');
const db = require('./db');
const security = require('./security');
const fields = new Set(require('../data/market-config-fields.json'));
const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const codePattern = /^LC-[A-Z0-9]{6}$/;

function readConfig(source) {
    const match = /^(LUNA[12]):([A-Za-z0-9_-]+)$/.exec(source);
    if (match) {
        const decode = match[1] === 'LUNA1' ? gunzipSync : inflateRawSync;
        source = decode(Buffer.from(match[2], 'base64url'), { maxOutputLength: 131072 }).toString('utf8');
    }
    const value = JSON.parse(source);
    if (!value || Array.isArray(value) || typeof value !== 'object') throw new Error();
    const settings = Object.fromEntries(Object.entries(value).filter(([key, val]) =>
        fields.has(key) && ['number', 'boolean'].includes(typeof val)));
    if (!Object.keys(settings).length) throw new Error();
    return settings;
}

module.exports = async (req, res) => {
    security.applyCors(req, res);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.setHeader('Cache-Control', 'no-store');
    if (req.method === 'OPTIONS') return res.status(204).end();
    const reply = (status, error) => res.status(status).json({ ok: false, error });
    if (!db.isPostgres) return reply(503, 'Подключите PostgreSQL для маркета');
    const query = req.query || {};
    const code = String(query.code || '').toUpperCase();
    try {
        if (req.method === 'GET') {
            if (code) {
                if (!codePattern.test(code)) return reply(400, 'Неверный код');
                const { rows } = await db.marketQuery('SELECT code, kind, title, content FROM market_items WHERE code=$1', [code]);
                if (!rows[0]) return reply(404, 'Публикация не найдена');
                return res.json({ ok: true, item: rows[0] });
            }
            const kind = query.kind === 'lua' ? 'lua' : 'config';
            const page = Math.max(0, Math.min(10000, Number.parseInt(query.page, 10) || 0));
            const { rows } = await db.marketQuery(
                'SELECT m.code,m.kind,m.title,m.description,m.cover,m.owner,u.username AS author FROM market_items m JOIN users u ON u.uid=m.owner WHERE m.kind=$1 ORDER BY m.created_at DESC,m.code DESC LIMIT 25 OFFSET $2',
                [kind, page * 24]);
            return res.json({ ok: true, items: rows.slice(0, 24), more: rows.length > 24 });
        }
        if (!['POST', 'DELETE'].includes(req.method)) return reply(405, 'Метод не поддерживается');
        const session = security.sessionFrom(req, {});
        const user = session && await db.getUserByUid(session.uid);
        if (!user) return reply(401, 'Войдите в аккаунт');
        if (req.method === 'DELETE') {
            if (!codePattern.test(code)) return reply(400, 'Неверный код');
            const removed = await db.marketQuery('DELETE FROM market_items WHERE code=$1 AND (owner=$2 OR $3)',
                [code, user.uid, Number(user.uid) === 1 || security.isAdminRole(user.role)]);
            return removed.rowCount ? res.json({ ok: true }) : reply(404, 'Публикация не найдена');
        }
        const { kind, title, description = '', source, cover = null } = req.body || {};
        if (!['config', 'lua'].includes(kind) || typeof title !== 'string' || !title.trim() || title.length > 64
            || typeof description !== 'string' || description.length > 300 || typeof source !== 'string'
            || !source.trim() || Buffer.byteLength(source) > 131072) return reply(400, 'Проверьте поля и размер файла');
        if (cover !== null && (typeof cover !== 'string' || cover.length > 140000
            || !/^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(cover))) {
            return reply(400, 'Обложка должна быть JPEG, PNG или WebP до 100 КБ');
        }
        let content;
        try { content = kind === 'lua' ? source : readConfig(source); }
        catch { return reply(400, 'Вставьте код LUNA1/LUNA2 или JSON с игровыми настройками'); }
        for (let attempt = 0; attempt < 8; attempt++) {
            const id = 'LC-' + Array.from({ length: 6 }, () => alphabet[randomInt(alphabet.length)]).join('');
            const result = await db.marketQuery(
                'INSERT INTO market_items (code,kind,owner,title,description,cover,content) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb) ON CONFLICT (code) DO NOTHING',
                [id, kind, user.uid, title.trim(), description.trim(), cover, JSON.stringify(content)]);
            if (result.rowCount) return res.status(201).json({ ok: true, code: id });
        }
        return reply(503, 'Повторите публикацию');
    } catch (error) {
        console.error('[market]', error.message);
        return reply(500, 'Ошибка маркета');
    }
};

