'use strict';

/**
 * Small shared security helpers: signed session tokens, CORS and password hashing.
 *
 * Passwords are stored as `scrypt$<salt>$<hash>` strings. Verification accepts the old plaintext
 * format for backwards compatibility so existing rows are upgraded on the next successful login.
 */

const crypto = require('crypto');

const TOKEN_TTL_SECONDS = 60 * 60 * 24 * 14; // two weeks

function secret() {
  if (process.env.TOKEN_SECRET) return process.env.TOKEN_SECRET;
  if (!secret.cached) {
    // Without an explicit secret tokens only live as long as the process. That is fine for local
    // development, but production deployments must set TOKEN_SECRET so sessions survive a restart
    // and are valid across serverless instances.
    secret.cached = crypto.randomBytes(32).toString('hex');
    if (process.env.NODE_ENV === 'production') {
      console.warn('[security] TOKEN_SECRET is not set; sessions will not survive a restart.');
    }
  }
  return secret.cached;
}

function base64url(input) {
  return Buffer.from(input).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64url(input) {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(padded, 'base64').toString('utf8');
}

function sign(payload) {
  return crypto.createHmac('sha256', secret())
    .update(base64url(JSON.stringify(payload)))
    .digest('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function issueToken(user) {
  if (!user || !user.uid) return null;
  const payload = {
    uid: user.uid,
    role: user.role || 'User',
    exp: Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS
  };
  return `${base64url(JSON.stringify(payload))}.${sign(payload)}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  try {
    const payload = JSON.parse(fromBase64url(parts[0]));
    if (!payload || !payload.uid || !payload.exp) return null;
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    const expected = sign(payload);
    const a = Buffer.from(expected);
    const b = Buffer.from(parts[1]);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    return payload;
  } catch (e) {
    return null;
  }
}

function tokenFromRequest(req, body) {
  const header = req && req.headers ? (req.headers.authorization || req.headers.Authorization) : null;
  if (header && /^Bearer\s+/i.test(header)) return header.replace(/^Bearer\s+/i, '').trim();
  if (body && typeof body.token === 'string') return body.token.trim();
  if (req && req.query && typeof req.query.token === 'string') return req.query.token.trim();
  return null;
}

/**
 * Returns the verified session payload, or null. Callers decide whether a missing session is fatal.
 */
function sessionFrom(req, body) {
  return verifyToken(tokenFromRequest(req, body));
}

function isAdminRole(role) {
  return String(role || '').toLowerCase() === 'admin';
}

/** Only emit a CORS header when an origin is explicitly configured. Same-origin requests need none. */
function applyCors(req, res) {
  const allowed = process.env.CORS_ORIGIN;
  if (!allowed) return;
  const origin = req && req.headers ? req.headers.origin : null;
  const list = allowed.split(',').map(s => s.trim()).filter(Boolean);
  if (origin && (list.includes('*') || list.includes(origin))) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

function isHashedPassword(stored) {
  return typeof stored === 'string' && stored.startsWith('scrypt$');
}

function verifyPassword(password, stored) {
  if (typeof stored !== 'string' || stored.length === 0) return false;
  if (!isHashedPassword(stored)) {
    // Legacy plaintext row: constant-time compare, then the caller re-hashes it on success.
    const a = Buffer.from(String(password));
    const b = Buffer.from(stored);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  try {
    const [, salt, hash] = stored.split('$');
    const actual = crypto.scryptSync(String(password), salt, 64);
    const expected = Buffer.from(hash, 'hex');
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch (e) {
    return false;
  }
}

/** Strip secrets before a user object leaves the API. */
function safeUser(user) {
  if (!user) return user;
  const copy = { ...user };
  delete copy.password;
  delete copy.token;
  return copy;
}

module.exports = {
  issueToken,
  verifyToken,
  tokenFromRequest,
  sessionFrom,
  isAdminRole,
  applyCors,
  hashPassword,
  isHashedPassword,
  verifyPassword,
  safeUser
};
