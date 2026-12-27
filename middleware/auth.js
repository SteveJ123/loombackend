import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

const SECRET = process.env['SESSION_SECRET'] || 'dev-secret-change-me';

function signPayload(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyPayload(token) {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expected = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

export function hashPasswordScrypt(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPasswordScrypt(password, stored) {
  const [salt, key] = stored.split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export function createCustomerSessionToken(uid, email, name) {
  return signPayload({ role: 'customer', uid, email, name, iat: Date.now() });
}

export function createAdminSessionToken(email) {
  return signPayload({ role: 'admin', sub: email, iat: Date.now() });
}

export function verifyAdminSessionToken(token) {
  const data = verifyPayload(token);
  if (!data || data.role !== 'admin' || typeof data.sub !== 'string') return null;
  return { sub: data.sub };
}

export async function isFirebaseUserAdmin(_decodedToken) {
  return false;
}

// export function requireAuth(req, res, next) {
//   const authHeader = req.headers.authorization;
//   if (!authHeader?.startsWith('Bearer ')) {
//     res.status(401).json({ error: 'Unauthorized' });
//     return;
//   }
//   const payload = verifyPayload(authHeader.slice('Bearer '.length).trim());
//   if (!payload || typeof payload.uid !== 'string') {
//     res.status(401).json({ error: 'Invalid or expired token' });
//     return;
//   }
//   req.user = {
//     uid: payload.uid,
//     email: typeof payload.email === 'string' ? payload.email : undefined,
//     name: typeof payload.name === 'string' ? payload.name : undefined,
//   };
//   next();
// }

// export function requireAuth(req, res, next) {
//   const authHeader = req.headers.authorization;
//   if (!authHeader?.startsWith('Bearer ')) {
//     res.status(401).json({ error: 'Unauthorized' });
//     return;
//   }

//   const token = authHeader.slice('Bearer '.length).trim();

//   // 1. Try custom/legacy payload verifier if your app still uses it
//   let payload = typeof verifyPayload === 'function' ? verifyPayload(token) : null;

//   // 2. Fallback to JWT signed by /api/auth/login
//   if (!payload) {
//     try {
//       payload = jwt.verify(token, JWT_SECRET);
//     } catch {
//       res.status(401).json({ error: 'Invalid or expired token' });
//       return;
//     }
//   }

//   const rawUid = payload?.uid ?? payload?.sub;
//   if (rawUid === undefined || rawUid === null || String(rawUid).trim() === '') {
//     res.status(401).json({ error: 'Invalid or expired token' });
//     return;
//   }

//   req.user = {
//     uid: String(rawUid),
//     email: typeof payload.email === 'string' ? payload.email : undefined,
//     name: typeof payload.name === 'string' ? payload.name : undefined,
//     role: typeof payload.role === 'string' ? payload.role : undefined,
//   };

//   next();
// }

function getJwtSecret() {
  return process.env.JWT_SECRET || 'change_this_in_production';
}

export function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();

  let payload;
  try {
    payload = jwt.verify(token, getJwtSecret());
  } catch (err) {
    console.error('Auth JWT verify error:', err?.name, err?.message);
    res.status(401).json({ error: 'Invalid or expired token' });
    return;
  }

  const rawUid = payload?.uid ?? payload?.sub;
  if (rawUid === undefined || rawUid === null || String(rawUid).trim() === '') {
    res.status(401).json({ error: 'Invalid or expired token' });
    return;
  }

  req.user = {
    uid: String(rawUid),
    email: typeof payload.email === 'string' ? payload.email : undefined,
    name: typeof payload.name === 'string' ? payload.name : undefined,
    role: typeof payload.role === 'string' ? payload.role : undefined,
  };

  next();
}

export function requireAdmin(req, res, next) {
  const adminToken = req.headers['x-admin-token'];
  if (typeof adminToken === 'string' && verifyAdminSessionToken(adminToken.trim())) {
    next();
    return;
  }
  res.status(403).json({ error: 'Admin access required' });
}