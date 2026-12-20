const { Pool } = require('pg');
const fs = require('fs');
const path = require('path');
const security = require('./security');

const DB_PATH = path.join(__dirname, '..', 'data', 'users.json');

// Check for Postgres connection string from environment
const connectionString = process.env.POSTGRES_URL || 
                         process.env.DATABASE_URL || 
                         process.env.STORAGE_URL || 
                         process.env.STORAGE_POSTGRES_URL || 
                         process.env.STORAGE_DATABASE_URL || 
                         process.env.POSTGRES_URL_NON_POOLING || 
                         process.env.SUPABASE_DB_URL || 
                         process.env.NEON_DATABASE_URL;

let pool = null;
let tablesInitialized = false;

if (connectionString) {
  // SSL mode enabled for cloud databases (Neon, Supabase, Vercel Postgres, AWS RDS, Railway)
  pool = new Pool({
    connectionString,
    ssl: {
      rejectUnauthorized: false
    },
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000
  });
}

// Ensure database tables exist
async function initPostgres() {
  if (!pool || tablesInitialized) return;
  try {
    const client = await pool.connect();
    try {
      await client.query(`
        CREATE TABLE IF NOT EXISTS users (
          uid SERIAL PRIMARY KEY,
          username VARCHAR(64) UNIQUE NOT NULL,
          password VARCHAR(255) NOT NULL,
          role VARCHAR(32) DEFAULT 'User',
          subscription VARCHAR(64) DEFAULT 'Демо-период (24ч)',
          sub_expiry VARCHAR(32) DEFAULT '2099-12-31',
          hwid VARCHAR(255) DEFAULT '',
          created_at VARCHAR(32)
        );

        CREATE TABLE IF NOT EXISTS license_keys (
          key VARCHAR(64) PRIMARY KEY,
          duration VARCHAR(32) NOT NULL,
          duration_label VARCHAR(64) NOT NULL,
          created_at VARCHAR(32) NOT NULL,
          used BOOLEAN DEFAULT FALSE,
          used_by_uid INTEGER,
          used_at VARCHAR(32)
        );

        CREATE TABLE IF NOT EXISTS market_items (
          code VARCHAR(9) PRIMARY KEY,
          kind VARCHAR(6) NOT NULL CHECK (kind IN ('config', 'lua')),
          owner INTEGER NOT NULL REFERENCES users(uid) ON DELETE CASCADE,
          title VARCHAR(64) NOT NULL,
          description VARCHAR(300) NOT NULL,
          cover TEXT,
          content JSONB NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS market_items_kind_date ON market_items (kind, created_at DESC);

        CREATE TABLE IF NOT EXISTS shared_configs (
          id SERIAL PRIMARY KEY,
          name VARCHAR(64) NOT NULL,
          author VARCHAR(64) NOT NULL,
          description TEXT DEFAULT '',
          data JSONB NOT NULL,
          downloads INTEGER DEFAULT 0,
          created_at VARCHAR(32) NOT NULL
        );
      `);
      try {
        await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS hwid VARCHAR(255) DEFAULT ''`);
        await client.query(`ALTER TABLE users ALTER COLUMN role TYPE VARCHAR(32)`);
      } catch (migrateErr) {
        console.error('[DB] column migrate:', migrateErr.message);
      }

      // Optional first-run admin bootstrap. Nothing is inserted by default: shipping a hardcoded
      // admin/admin123 account was a full remote takeover waiting to happen.
      const bootstrapUser = process.env.BOOTSTRAP_ADMIN_USER;
      const bootstrapPass = process.env.BOOTSTRAP_ADMIN_PASSWORD;
      if (bootstrapUser && bootstrapPass) {
        const checkAdmin = await client.query(
          `SELECT uid FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1`, [bootstrapUser]
        );
        if (checkAdmin.rows.length === 0) {
          await client.query(
            `INSERT INTO users (username, password, role, subscription, sub_expiry, hwid, created_at)
             VALUES ($1, $2, 'Admin', 'Lifetime', '2099-12-31', '', $3)
             ON CONFLICT (username) DO NOTHING`,
            [bootstrapUser, security.hashPassword(bootstrapPass), new Date().toISOString().split('T')[0]]
          );
        }
      }
      tablesInitialized = true;
    } finally {
      client.release();
    }
  } catch (err) {
    console.error('[DB] Postgres init error:', err.message);
  }
}

const ALT_DB_PATH = path.join(__dirname, '..', 'Site', 'data', 'users.json');
const ROOT_DB_PATH = path.join(__dirname, '..', '..', 'data', 'users.json');
const TMP_DB_PATH = path.join(process.platform === 'win32' ? (process.env.TEMP || 'C:\\Windows\\Temp') : '/tmp', 'luna_users.json');

// Local JSON file fallback (used when no cloud DB env var is provided)
function loadLocalDb() {
  const candidates = [TMP_DB_PATH, DB_PATH, ALT_DB_PATH, ROOT_DB_PATH];
  for (const p of candidates) {
    try {
      if (fs.existsSync(p)) {
        const data = JSON.parse(fs.readFileSync(p, 'utf8'));
        if (data && Array.isArray(data.users) && data.users.length > 0) {
          if (!data.keys) data.keys = [];
          return data;
        }
      }
    } catch (e) {}
  }
  const bootstrapUser = process.env.BOOTSTRAP_ADMIN_USER;
  const bootstrapPass = process.env.BOOTSTRAP_ADMIN_PASSWORD;
  return {
    users: bootstrapUser && bootstrapPass
      ? [{
          uid: 1,
          username: bootstrapUser,
          password: security.hashPassword(bootstrapPass),
          role: 'Admin',
          subscription: 'Lifetime',
          subExpiry: '2099-12-31',
          hwid: '',
          createdAt: new Date().toISOString().split('T')[0]
        }]
      : [],
    keys: []
  };
}

function saveLocalDb(db) {
  const json = JSON.stringify(db, null, 2);
  const targets = [TMP_DB_PATH, DB_PATH, ALT_DB_PATH, ROOT_DB_PATH];
  for (const t of targets) {
    try {
      const dir = path.dirname(t);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(t, json, 'utf8');
    } catch (e) {}
  }
}


function mapPgUser(row) {
  if (!row) return null;
  return {
    uid: row.uid,
    username: row.username,
    password: row.password,
    role: row.role || 'User',
    subscription: row.subscription || 'Демо-период (24ч)',
    subExpiry: row.sub_expiry || '2099-12-31',
    hwid: row.hwid || '',
    createdAt: row.created_at || ''
  };
}

function mapPgKey(row) {
  if (!row) return null;
  return {
    key: row.key,
    duration: row.duration,
    durationLabel: row.duration_label,
    createdAt: row.created_at,
    used: !!row.used,
    usedByUid: row.used_by_uid,
    usedAt: row.used_at
  };
}

// ================= API METHODS =================

async function getUserByName(username) {
  if (pool) {
    await initPostgres();
    const res = await pool.query('SELECT * FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1', [username.trim()]);
    return mapPgUser(res.rows[0]);
  }
  const db = loadLocalDb();
  return db.users.find(u => u.username.toLowerCase() === username.trim().toLowerCase()) || null;
}

async function getUserByUid(uid) {
  const numericUid = parseInt(uid, 10);
  if (!numericUid || isNaN(numericUid)) return null;

  if (pool) {
    await initPostgres();
    const res = await pool.query('SELECT * FROM users WHERE uid = $1 LIMIT 1', [numericUid]);
    return mapPgUser(res.rows[0]);
  }
  const db = loadLocalDb();
  return db.users.find(u => u.uid === numericUid) || null;
}

async function createUser({ username, password, role = 'User', subscription = 'Не активна', subExpiry = '2000-01-01', hwid = '' }) {
  const now = new Date().toISOString().split('T')[0];
  if (pool) {
    await initPostgres();
    const res = await pool.query(
      `INSERT INTO users (username, password, role, subscription, sub_expiry, hwid, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING *`,
      [username.trim(), security.hashPassword(password), role, subscription, subExpiry, hwid, now]
    );
    return mapPgUser(res.rows[0]);
  }

  const db = loadLocalDb();
  const maxUid = db.users.reduce((m, u) => Math.max(m, u.uid || 0), 0);
  const newUid = maxUid + 1;
  const newUser = {
    uid: newUid,
    username: username.trim(),
    password: security.hashPassword(password),
    role,
    subscription,
    subExpiry,
    hwid,
    createdAt: now
  };
  db.users.push(newUser);
  saveLocalDb(db);
  return newUser;
}

async function updateUser(uid, fields) {
  const numericUid = parseInt(uid, 10);
  if (!numericUid) return null;

  if (pool) {
    await initPostgres();
    const sets = [];
    const values = [];
    let idx = 1;

    if (fields.password !== undefined) {
      sets.push(`password = $${idx++}`);
      values.push(security.hashPassword(fields.password));
    }
    if (fields.role !== undefined) {
      sets.push(`role = $${idx++}`);
      values.push(fields.role);
    }
    if (fields.subscription !== undefined) {
      sets.push(`subscription = $${idx++}`);
      values.push(fields.subscription);
    }
    if (fields.subExpiry !== undefined) {
      sets.push(`sub_expiry = $${idx++}`);
      values.push(fields.subExpiry);
    }
    if (fields.hwid !== undefined) {
      sets.push(`hwid = $${idx++}`);
      values.push(fields.hwid);
    }

    if (sets.length === 0) return await getUserByUid(numericUid);

    values.push(numericUid);
    const query = `UPDATE users SET ${sets.join(', ')} WHERE uid = $${idx} RETURNING *`;
    const res = await pool.query(query, values);
    return mapPgUser(res.rows[0]);
  }

  const db = loadLocalDb();
  const user = db.users.find(u => u.uid === numericUid);
  if (!user) return null;
  if (fields.password !== undefined) user.password = security.hashPassword(fields.password);
  if (fields.role !== undefined) user.role = fields.role;
  if (fields.subscription !== undefined) user.subscription = fields.subscription;
  if (fields.subExpiry !== undefined) user.subExpiry = fields.subExpiry;
  if (fields.hwid !== undefined) user.hwid = fields.hwid;
  saveLocalDb(db);
  return user;
}

async function deleteUser(uid) {
  const numericUid = parseInt(uid, 10);
  if (!numericUid) return false;

  if (pool) {
    await initPostgres();
    const res = await pool.query('DELETE FROM users WHERE uid = $1 RETURNING uid', [numericUid]);
    return res.rowCount > 0;
  }

  const db = loadLocalDb();
  const idx = db.users.findIndex(u => u.uid === numericUid);
  if (idx !== -1) {
    db.users.splice(idx, 1);
    saveLocalDb(db);
    return true;
  }
  return false;
}

async function listUsers() {
  if (pool) {
    await initPostgres();
    const res = await pool.query('SELECT uid, username, role, subscription, sub_expiry, hwid, created_at FROM users ORDER BY uid ASC');
    return res.rows.map(mapPgUser);
  }
  const db = loadLocalDb();
  return db.users.map(u => {
    const c = { ...u };
    delete c.password;
    return c;
  });
}

// License Key Methods
async function getKey(keyStr) {
  if (!keyStr) return null;
  const cleanKey = keyStr.trim().toUpperCase();

  if (pool) {
    await initPostgres();
    const res = await pool.query('SELECT * FROM license_keys WHERE UPPER(key) = $1 LIMIT 1', [cleanKey]);
    return mapPgKey(res.rows[0]);
  }
  const db = loadLocalDb();
  return (db.keys || []).find(k => k.key.toUpperCase() === cleanKey) || null;
}

async function createKey(keyObj) {
  if (pool) {
    await initPostgres();
    await pool.query(
      `INSERT INTO license_keys (key, duration, duration_label, created_at, used, used_by_uid, used_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [keyObj.key.toUpperCase(), keyObj.duration, keyObj.durationLabel, keyObj.createdAt, false, null, null]
    );
    return keyObj;
  }
  const db = loadLocalDb();
  if (!db.keys) db.keys = [];
  db.keys.unshift(keyObj);
  saveLocalDb(db);
  return keyObj;
}

async function redeemKeyInDb(keyStr, uid, newExpiry, subscriptionLabel) {
  const numericUid = parseInt(uid, 10);
  const cleanKey = keyStr.trim().toUpperCase();
  const now = new Date().toISOString().split('T')[0];

  if (pool) {
    await initPostgres();
    const keyRes = await pool.query(
      `UPDATE license_keys SET used = TRUE, used_by_uid = $1, used_at = $2 WHERE UPPER(key) = $3 AND used = FALSE RETURNING *`,
      [numericUid, now, cleanKey]
    );
    if (keyRes.rowCount === 0) {
      throw new Error('KEY_ALREADY_USED');
    }
    const updatedUser = await pool.query(
      `UPDATE users SET subscription = $1, sub_expiry = $2 WHERE uid = $3 RETURNING *`,
      [subscriptionLabel, newExpiry, numericUid]
    );
    return mapPgUser(updatedUser.rows[0]);
  }

  const db = loadLocalDb();
  const k = (db.keys || []).find(item => item.key.toUpperCase() === cleanKey);
  if (k) {
    k.used = true;
    k.usedByUid = numericUid;
    k.usedAt = now;
  }
  const u = db.users.find(item => item.uid === numericUid);
  if (u) {
    u.subscription = subscriptionLabel;
    u.subExpiry = newExpiry;
  }
  saveLocalDb(db);
  return u;
}

async function listKeys() {
  if (pool) {
    await initPostgres();
    const res = await pool.query('SELECT * FROM license_keys ORDER BY created_at DESC');
    return res.rows.map(mapPgKey);
  }
  const db = loadLocalDb();
  return db.keys || [];
}

const CONFIGS_DB_PATH = path.join(__dirname, '..', 'data', 'configs.json');

function loadLocalConfigs() {
  try {
    if (fs.existsSync(CONFIGS_DB_PATH)) {
      const data = JSON.parse(fs.readFileSync(CONFIGS_DB_PATH, 'utf8'));
      if (Array.isArray(data)) return data;
    }
  } catch (e) {}
  return [];
}

function saveLocalConfigs(configs) {
  try {
    const dir = path.dirname(CONFIGS_DB_PATH);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(CONFIGS_DB_PATH, JSON.stringify(configs, null, 2), 'utf8');
  } catch (e) {}
}

async function listConfigs() {
  if (pool) {
    await initPostgres();
    const res = await pool.query('SELECT * FROM shared_configs ORDER BY id DESC');
    return res.rows.map(r => ({
      id: r.id,
      name: r.name,
      author: r.author,
      description: r.description || '',
      data: r.data,
      downloads: r.downloads || 0,
      createdAt: r.created_at
    }));
  }
  return loadLocalConfigs();
}

async function getConfigById(id) {
  const numId = parseInt(id, 10);
  if (pool) {
    await initPostgres();
    const res = await pool.query('SELECT * FROM shared_configs WHERE id = $1', [numId]);
    if (res.rows.length === 0) return null;
    const r = res.rows[0];
    return {
      id: r.id,
      name: r.name,
      author: r.author,
      description: r.description || '',
      data: r.data,
      downloads: r.downloads || 0,
      createdAt: r.created_at
    };
  }
  const configs = loadLocalConfigs();
  return configs.find(c => c.id === numId) || null;
}

async function createConfig({ name, author, description, data }) {
  const now = new Date().toISOString().split('T')[0];
  if (pool) {
    await initPostgres();
    const res = await pool.query(
      `INSERT INTO shared_configs (name, author, description, data, downloads, created_at)
       VALUES ($1, $2, $3, $4, 0, $5) RETURNING *`,
      [name, author || 'Player', description || '', JSON.stringify(data), now]
    );
    const r = res.rows[0];
    return {
      id: r.id,
      name: r.name,
      author: r.author,
      description: r.description || '',
      data: r.data,
      downloads: 0,
      createdAt: r.created_at
    };
  }
  const configs = loadLocalConfigs();
  const nextId = configs.reduce((max, c) => Math.max(max, c.id || 0), 0) + 1;
  const newCfg = {
    id: nextId,
    name,
    author: author || 'Player',
    description: description || '',
    data,
    downloads: 0,
    createdAt: now
  };
  configs.unshift(newCfg);
  saveLocalConfigs(configs);
  return newCfg;
}

async function deleteConfig(id) {
  const numId = parseInt(id, 10);
  if (pool) {
    await initPostgres();
    await pool.query('DELETE FROM shared_configs WHERE id = $1', [numId]);
    return true;
  }
  let configs = loadLocalConfigs();
  const before = configs.length;
  configs = configs.filter(c => c.id !== numId);
  saveLocalConfigs(configs);
  return configs.length < before;
}

async function incrementConfigDownloads(id) {
  const numId = parseInt(id, 10);
  if (pool) {
    await initPostgres();
    await pool.query('UPDATE shared_configs SET downloads = downloads + 1 WHERE id = $1', [numId]);
    return;
  }
  const configs = loadLocalConfigs();
  const c = configs.find(item => item.id === numId);
  if (c) {
    c.downloads = (c.downloads || 0) + 1;
    saveLocalConfigs(configs);
  }
}

// A unique insert is the redemption point across serverless instances.
const localRedemptions = new Map();
async function consumeLaunch(nonce, expires) {
  const now = Math.floor(Date.now()/1000);
  if (expires <= now) return false;
  if (!pool) {
    if (process.env.VERCEL || process.env.NODE_ENV === 'production')
      throw new Error('Launch redemption requires Postgres in production');
    for (const [id, end] of localRedemptions) if (end <= now) localRedemptions.delete(id);
    if (localRedemptions.has(nonce)) return false;
    localRedemptions.set(nonce, expires);
    return true;
  }
  await pool.query('CREATE TABLE IF NOT EXISTS luna_redemptions (nonce TEXT PRIMARY KEY, expires BIGINT NOT NULL)');
  await pool.query('DELETE FROM luna_redemptions WHERE expires <= EXTRACT(EPOCH FROM NOW())');
  const result = await pool.query(
    'INSERT INTO luna_redemptions SELECT $1::text, $2::bigint WHERE $2::bigint > EXTRACT(EPOCH FROM NOW()) ON CONFLICT DO NOTHING',
    [nonce, expires]);
  return result.rowCount === 1;
}

module.exports = {
  consumeLaunch,
  isPostgres: !!pool,
  async marketQuery(sql, args) {
    await initPostgres();
    return pool.query(sql, args);
  },
  getUserByName,
  getUserByUid,
  createUser,
  updateUser,
  deleteUser,
  listUsers,
  getKey,
  createKey,
  redeemKeyInDb,
  listKeys,
  listConfigs,
  getConfigById,
  createConfig,
  deleteConfig,
  incrementConfigDownloads
};

