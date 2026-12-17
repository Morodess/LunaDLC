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
  throw new Error('TOKEN_SECRET is required');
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

function issueToken(user, device) {
  if (!user || !user.uid) return null;
  const payload = {
    uid: user.uid,
    ...(device ? {device} : {}),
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

function entitled(user) {
  return !!user && Number(user.uid)>0 && Number(user.uid)!==777 &&
    (user.subscription === 'Lifetime' || ['admin','dev'].includes(String(user.role).toLowerCase()) ||
    (user.subscription && !['Не активна','Нет подписки'].includes(user.subscription) &&
      Date.parse(user.subExpiry) >= Date.now()));
}

function releaseHash() {
  const hash = (process.env.LUNA_JAR_SHA256 || '').trim().toLowerCase();
  return /^[a-f0-9]{64}$/.test(hash) ? hash : null;
}

function launchMac(encoded) {
  return crypto.createHmac('sha256', secret()).update('luna/launch/4:' + encoded).digest();
}

function challenge(user, body) {
  if (typeof body.publicKey !== 'string' || !/^[A-Za-z0-9_-]{59}$/.test(body.publicKey)) return null;
  try {
    const key = crypto.createPublicKey({key:Buffer.from(body.publicKey,'base64url'),format:'der',type:'spki'});
    if (key.asymmetricKeyType !== 'ed25519') return null;
  } catch { return null; }
  const iat = Math.floor(Date.now()/1000);
  const claims = {uid:user.uid,hwid:body.hwid,sha256:body.sha256,publicKey:body.publicKey,
    iat,exp:iat+60,nonce:crypto.randomBytes(32).toString('hex')};
  const data = base64url(JSON.stringify(claims));
  return data+'.'+launchMac(data).toString('base64url');
}

async function confirmLaunch(req,res) {
  res.setHeader('Cache-Control','no-store');
  const fail=(status,error)=>res.status(status).json({ok:false,error});
  if (req.method !== 'POST') return fail(405,'POST required');
  if (!process.env.TOKEN_SECRET || process.env.TOKEN_SECRET.length<32) return fail(503,'Сервер не настроен');
  const body=req.body || {};
  const session=verifyToken(body.token);
  if (!session || !session.device || session.device!==body.hwid) return fail(401,'Повторите вход');
  const ticket=body.ticket;
  if (typeof ticket!=='string' || ticket.length>2048 || typeof body.proof!=='string' || body.proof.length!==86)
    return fail(400,'Некорректный запрос LunaGuard');
  const [encoded,tag,extra]=ticket.split('.');
  const mac=Buffer.from(tag||'','base64url');
  if (extra!==undefined || mac.length!==32 || !crypto.timingSafeEqual(mac,launchMac(encoded)))
    return fail(403,'Подпись сессии не совпадает');
  const c=JSON.parse(fromBase64url(encoded));
  const now=Math.floor(Date.now()/1000);
  if (c.exp<=now || c.iat>now || c.exp-c.iat!==60) return fail(410,'Время запуска истекло');
  if (c.uid!==session.uid || c.hwid!==session.device || c.sha256!==releaseHash())
    return fail(403,'Профиль, устройство или версия изменились');
  if (!crypto.verify(null, Buffer.from(ticket), {key:Buffer.from(c.publicKey,'base64url'),format:'der',type:'spki'},
      Buffer.from(body.proof,'base64url'))) return fail(403,'LunaGuard не подтвердил сессию');
  const db=require('./db');
  const user=await db.getUserByUid(c.uid);
  if (!entitled(user) || String(user.hwid).toUpperCase()!==c.hwid) return fail(403,'Проверьте подписку и устройство');
  const pem=process.env.LUNA_LAUNCH_PRIVATE_KEY;
  if (!pem) return fail(503,'Не задан ключ подписи');
  const payload=base64url(JSON.stringify({protocol:4,uid:c.uid,hwid:c.hwid,sha256:c.sha256,exp:c.exp,
    ticketHash:crypto.createHash('sha256').update(ticket).digest('hex'),
    minecraft:'26.3',configApi:'/api/configs',role:user.role||'User'}));
  const signature=crypto.sign('RSA-SHA256',Buffer.from(payload),pem.replace(/\\n/g,'\n')).toString('base64url');
  if (!await db.consumeLaunch(c.nonce,c.exp)) return fail(409,'Сессия уже использована или истекла');
  return res.status(200).json({ok:true,payload,signature});
}

async function endpoint(req,res) {
  try {return await confirmLaunch(req,res);}
  catch (error) {
    console.error('[LunaGuard]',error.code || error.name);
    return res.status(503).json({ok:false,error:'Проверьте ключ подписи и БД сервера'});
  }
}

module.exports = Object.assign(endpoint, {
  entitled, releaseHash, challenge,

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
});
