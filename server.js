import crypto from 'node:crypto';
import express from 'express';
import dotenv from 'dotenv';
import cors from 'cors';
import { pool } from './db/mysql.js';
import {
  createAdminSessionToken,
  createCustomerSessionToken,
  hashPasswordScrypt,
  isFirebaseUserAdmin,
  requireAdmin,
  requireAuth,
  verifyAdminSessionToken,
  verifyPasswordScrypt,
} from './middleware/auth.js';
import { isSmtpConfigured, isWhatsappApiConfigured } from './lib/notifications.js';

dotenv.config();

const app = express();
const PORT = Number(process.env['PORT'] || 3000);

app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

const allowedOrigins = [
  'https://loom.younghappyandhealthy.com',
  'http://localhost:4200',
  'http://127.0.0.1:4200',
];

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        callback(null, true);
        return;
      }
      callback(new Error(`Origin ${origin} not allowed by CORS`));
    },
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Admin-Token'],
    credentials: true,
  })
);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MOBILE_RE = /^[+]?[0-9\s\-()]{8,18}$/;

function isSafeImageUrl(url) {
  const trimmed = url.trim();
  if (trimmed.startsWith('/src/assets/')) return true;
  if (trimmed.startsWith('svg:')) return true;
  if (/^https:\/\/[^\s]+$/i.test(trimmed)) return true;
  if (/^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=]+$/i.test(trimmed)) {
    return trimmed.length <= 450_000;
  }
  return false;
}

function sanitizeUser(row) {
  return {
    uid: row.uid,
    name: row.name,
    email: row.email,
    mobileNumber: row.mobile_number,
    defaultAddress: row.default_address,
    createdAt: row.created_at,
  };
}

async function findUserByEmail(email) {
  const [rows] = await pool.query(
    'SELECT * FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1',
    [email]
  );
  return rows[0] ?? null;
}

async function getOrCreateUser(uid, email, name) {
  const [existing] = await pool.query(
    'SELECT * FROM users WHERE uid = ? LIMIT 1',
    [uid]
  );
  if (existing[0]) return sanitizeUser(existing[0]);

  const fallbackName = name.trim() || email.split('@')[0] || 'Customer';
  await pool.query(
    `INSERT INTO users (uid, name, email, mobile_number, default_address)
     VALUES (?, ?, ?, '', '')
     ON DUPLICATE KEY UPDATE name = IF(name = '', VALUES(name), name)`,
    [uid, fallbackName, email.toLowerCase()]
  );

  const [created] = await pool.query(
    'SELECT * FROM users WHERE uid = ? LIMIT 1',
    [uid]
  );
  return sanitizeUser(created[0]);
}

async function listOrdersForUser(uid) {
  const [orders] = await pool.query(
    'SELECT * FROM orders WHERE firebase_uid = ? ORDER BY created_at DESC',
    [uid]
  );
  return orders;
}

async function getStoreSettings() {
  const [rows] = await pool.query(
    'SELECT * FROM store_settings WHERE id = 1 LIMIT 1'
  );
  const row = rows[0] ?? {};
  return {
    adminEmail: String(row.admin_email || ''),
    adminWhatsapp: String(row.admin_whatsapp || ''),
    adminLoginEmail: row.admin_login_email ? String(row.admin_login_email) : '',
    adminPasswordHash: row.admin_password_hash ? String(row.admin_password_hash) : '',
  };
}

app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, db: 'mysql' });
  } catch {
    res.status(500).json({ ok: false, db: 'disconnected' });
  }
});

// Public Customer Sign Up & Sign In (Node.js + Express + MySQL)
app.post('/api/auth/signup', async (req, res) => {
  try {
    const name = String(req.body?.name || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const mobileNumber = String(req.body?.mobileNumber || '').trim();
    const defaultAddress = String(req.body?.defaultAddress || '').trim();
    const password = String(req.body?.password || '');

    if (name.length < 2 || name.length > 120) {
      res.status(400).json({ error: 'Please enter your full name.' });
      return;
    }
    if (!EMAIL_RE.test(email)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (!MOBILE_RE.test(mobileNumber)) {
      res.status(400).json({ error: 'Please enter a valid mobile number (8-15 digits).' });
      return;
    }
    if (defaultAddress.length < 8 || defaultAddress.length > 500) {
      res.status(400).json({ error: 'Please provide your delivery mailing address.' });
      return;
    }
    if (password.length < 6 || password.length > 100) {
      res.status(400).json({ error: 'Password must be between 6 and 100 characters.' });
      return;
    }

    const existing = await findUserByEmail(email);
    if (existing) {
      if (existing.password_hash) {
        res.status(409).json({ error: 'An account with this email already exists. Please sign in.' });
        return;
      }
      res.status(409).json({
        error: 'This email is already linked with Google Sign-In. Please continue with Google.',
      });
      return;
    }

    const uid = `local_${crypto.randomUUID()}`;
    const passwordHash = hashPasswordScrypt(password);

    await pool.query(
      `INSERT INTO users (uid, name, email, mobile_number, default_address, password_hash)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [uid, name, email, mobileNumber, defaultAddress, passwordHash]
    );

    const [createdRows] = await pool.query(
      'SELECT * FROM users WHERE uid = ? LIMIT 1',
      [uid]
    );
    const user = sanitizeUser(createdRows[0]);
    const token = createCustomerSessionToken(user.uid, user.email, user.name);
    res.status(201).json({ token, user, orders: [] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Sign up failed.';
    res.status(500).json({ error: message });
  }
});

app.post('/api/auth/signin', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!EMAIL_RE.test(email) || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const user = await findUserByEmail(email);
    if (!user) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }
    if (!user.password_hash) {
      res.status(401).json({
        error: 'This account uses Google Sign-In. Please click Continue with Google.',
      });
      return;
    }
    if (!verifyPasswordScrypt(password, user.password_hash)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const sanitized = sanitizeUser(user);
    const token = createCustomerSessionToken(sanitized.uid, sanitized.email, sanitized.name);
    const orders = await listOrdersForUser(sanitized.uid);
    res.json({ token, user: sanitized, orders });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Sign in failed.';
    res.status(500).json({ error: message });
  }
});

// Public Products Catalog
app.get('/api/products', async (req, res) => {
  try {
    const category = typeof req.query.category === 'string' ? req.query.category.trim() : '';
    const search = typeof req.query.q === 'string' ? req.query.q.trim() : '';

    let sql = 'SELECT * FROM products WHERE is_active = 1';
    const params = [];

    if (category && category !== 'all') {
      sql += ' AND category = ?';
      params.push(category);
    }
    if (search) {
      sql += ' AND (title LIKE ? OR product_type LIKE ? OR material LIKE ? OR description LIKE ?)';
      const like = `%${search}%`;
      params.push(like, like, like, like);
    }
    sql += ' ORDER BY id DESC';

    const [rows] = await pool.query(sql, params);
    res.json({ products: rows });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to load products.';
    res.status(500).json({ error: message });
  }
});

// Public Contact Submission
app.post('/api/contact', async (req, res) => {
  try {
    const name = String(req.body?.name || '').trim();
    const email = String(req.body?.email || '').trim();
    const mobile = String(req.body?.mobile || '').trim();
    const subject = String(req.body?.subject || '').trim();
    const message = String(req.body?.message || '').trim();

    if (name.length < 2 || name.length > 100) {
      res.status(400).json({ error: 'Please enter your full name.' });
      return;
    }
    if (!EMAIL_RE.test(email)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (!MOBILE_RE.test(mobile)) {
      res.status(400).json({ error: 'Please enter a valid mobile number.' });
      return;
    }
    if (subject.length < 2 || message.length < 5) {
      res.status(400).json({ error: 'Please enter a subject and message.' });
      return;
    }

    const [result] = await pool.query(
      `INSERT INTO contact_messages (name, email, mobile, subject, message)
       VALUES (?, ?, ?, ?, ?)`,
      [name, email, mobile, subject, message]
    );
    const [rows] = await pool.query(
      'SELECT * FROM contact_messages WHERE id = ? LIMIT 1',
      [result.insertId]
    );
    res.status(201).json({ inquiry: rows[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to send inquiry.';
    res.status(500).json({ error: message });
  }
});

// Authenticated Customer Profile & Order History
app.get('/api/me', requireAuth, async (req, res) => {
  try {
    const uid = req.user.uid;
    const email = req.user.email ?? '';
    const name = typeof req.user.name === 'string' ? req.user.name : '';
    const user = await getOrCreateUser(uid, email, name);
    const myOrders = await listOrdersForUser(uid);
    const isAdmin = await isFirebaseUserAdmin(req.user);
    res.json({ user, orders: myOrders, isAdmin });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to load profile.';
    res.status(500).json({ error: message });
  }
});

app.put('/api/me/profile', requireAuth, async (req, res) => {
  try {
    const uid = req.user.uid;
    const email = req.user.email ?? '';
    const name = String(req.body?.name || '').trim();
    const mobileNumber = String(req.body?.mobileNumber || '').trim();
    const defaultAddress = String(req.body?.defaultAddress || '').trim();

    if (name.length < 2 || name.length > 120) {
      res.status(400).json({ error: 'Please provide your full name.' });
      return;
    }
    if (!MOBILE_RE.test(mobileNumber)) {
      res.status(400).json({ error: 'Please enter a valid 8-15 digit mobile number.' });
      return;
    }
    if (defaultAddress.length > 500) {
      res.status(400).json({ error: 'Address is too long.' });
      return;
    }

    await getOrCreateUser(uid, email, name);
    await pool.query(
      `UPDATE users
       SET name = ?, mobile_number = ?, default_address = ?
       WHERE uid = ?`,
      [name, mobileNumber, defaultAddress, uid]
    );
    const [rows] = await pool.query(
      'SELECT * FROM users WHERE uid = ? LIMIT 1',
      [uid]
    );
    res.json({ user: sanitizeUser(rows[0]) });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to save profile.';
    res.status(500).json({ error: message });
  }
});

// Authenticated Purchase / Order Placement (Transactional Stock Decrement + Admin Notification)
app.post('/api/orders', requireAuth, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const uid = req.user.uid;
    const firebaseEmail = req.user.email ?? '';
    const customerName = String(req.body?.customerName || '').trim();
    const customerEmail = String(req.body?.customerEmail || firebaseEmail).trim().toLowerCase();
    const customerMobile = String(req.body?.customerMobile || '').trim();
    const shippingAddress = String(req.body?.shippingAddress || '').trim();
    const items = Array.isArray(req.body?.items) ? req.body.items : [];

    if (customerName.length < 2 || customerName.length > 120) {
      res.status(400).json({ error: 'Recipient name is required.' });
      return;
    }
    if (!EMAIL_RE.test(customerEmail)) {
      res.status(400).json({ error: 'A valid customer email address is required.' });
      return;
    }
    if (!MOBILE_RE.test(customerMobile)) {
      res.status(400).json({ error: 'A valid customer mobile number is required.' });
      return;
    }
    if (shippingAddress.length < 10 || shippingAddress.length > 500) {
      res.status(400).json({ error: 'Please provide your complete mailing address for delivery.' });
      return;
    }
    if (items.length === 0 || items.length > 30) {
      res.status(400).json({ error: 'Your shopping bag is empty.' });
      return;
    }

    await conn.beginTransaction();

    let totalInr = 0;
    const lineItems = [];

    for (const rawItem of items) {
      const productId = Number(rawItem?.productId);
      const quantity = Number(rawItem?.quantity);
      if (!Number.isInteger(productId) || productId <= 0 || !Number.isInteger(quantity) || quantity <= 0) {
        await conn.rollback();
        res.status(400).json({ error: 'Invalid item or quantity in order.' });
        return;
      }

      const [prodRows] = await conn.query(
        'SELECT id, title, price_inr, stock_quantity, is_active FROM products WHERE id = ? FOR UPDATE',
        [productId]
      );
      const product = prodRows[0];
      if (!product || !product.is_active) {
        await conn.rollback();
        res.status(400).json({ error: `Product #${productId} is unavailable.` });
        return;
      }
      if (Number(product.stock_quantity) < quantity) {
        await conn.rollback();
        res.status(409).json({ error: `Insufficient stock for "${product.title}".` });
        return;
      }

      await conn.query(
        'UPDATE products SET stock_quantity = stock_quantity - ? WHERE id = ?',
        [quantity, productId]
      );

      const unitPrice = Number(product.price_inr);
      totalInr += unitPrice * quantity;
      lineItems.push({
        productId,
        title: String(product.title),
        priceInr: unitPrice,
        quantity,
      });
    }

    const [orderRes] = await conn.query(
      `INSERT INTO orders
        (firebase_uid, firebase_email, customer_name, customer_email, customer_mobile, shipping_address, total_inr, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'confirmed')`,
      [uid, firebaseEmail, customerName, customerEmail, customerMobile, shippingAddress, totalInr]
    );
    const orderId = orderRes.insertId;

    for (const li of lineItems) {
      await conn.query(
        `INSERT INTO order_items (order_id, product_id, title_snapshot, price_inr_snapshot, quantity)
         VALUES (?, ?, ?, ?, ?)`,
        [orderId, li.productId, li.title, li.priceInr, li.quantity]
      );
    }

    await conn.query(
      'INSERT INTO admin_notifications (order_id, message) VALUES (?, ?)',
      [orderId, `New order #${orderId} from ${customerName} (₹${totalInr})`]
    );

    await conn.commit();

    const [createdOrderRows] = await conn.query(
      'SELECT * FROM orders WHERE id = ? LIMIT 1',
      [orderId]
    );
    res.status(201).json({ order: createdOrderRows[0], items: lineItems });
  } catch (error) {
    await conn.rollback();
    const message = error instanceof Error ? error.message : 'Failed to place order.';
    res.status(500).json({ error: message });
  } finally {
    conn.release();
  }
});

// Admin Portal Auth Status
app.get('/api/admin/status', async (req, res) => {
  try {
    const settings = await getStoreSettings();
    const hasEnvPasscode = Boolean((process.env['ADMIN_PASSCODE'] || '').trim());
    const hasClaimedHash = Boolean(settings.adminPasswordHash);
    const needsBootstrap = !hasEnvPasscode && !hasClaimedHash;

    let authenticated = false;
    let adminEmail = '';

    const adminTokenHeader = req.headers['x-admin-token'];
    if (typeof adminTokenHeader === 'string' && adminTokenHeader.trim()) {
      const session = verifyAdminSessionToken(adminTokenHeader.trim());
      if (session) {
        authenticated = true;
        adminEmail = session.sub;
      }
    }

    if (!authenticated && req.headers.authorization?.startsWith('Bearer ')) {
      const token = req.headers.authorization.slice('Bearer '.length).trim();
      if (token) {
        try {
          // const decoded = await adminAuth.verifyIdToken(token);
          // if (await isFirebaseUserAdmin(decoded)) {
          //   authenticated = true;
          //   adminEmail = decoded.email ?? '';
          // }
        } catch {
          // ignore invalid Firebase token
        }
      }
    }

    res.json({
      authenticated,
      adminEmail,
      needsBootstrap,
      hasEnvPasscode,
      claimedAdminEmail: settings.adminLoginEmail || settings.adminEmail,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to verify admin status.';
    res.status(500).json({ error: message });
  }
});

app.post('/api/admin/bootstrap', async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const envPasscode = (process.env['ADMIN_PASSCODE'] || '').trim();
    if (envPasscode) {
      res.status(403).json({ error: 'Admin passcode is already managed via server environment.' });
      return;
    }

    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!EMAIL_RE.test(email)) {
      res.status(400).json({ error: 'Please enter a valid admin email address.' });
      return;
    }
    if (password.length < 6 || password.length > 100) {
      res.status(400).json({ error: 'Admin password must be between 6 and 100 characters.' });
      return;
    }

    const hash = hashPasswordScrypt(password);

    await conn.beginTransaction();
    const [rows] = await conn.query(
      'SELECT admin_password_hash FROM store_settings WHERE id = 1 FOR UPDATE'
    );
    if (rows[0]?.admin_password_hash) {
      await conn.rollback();
      res.status(409).json({ error: 'Admin portal is already claimed. Please sign in.' });
      return;
    }

    await conn.query(
      `UPDATE store_settings
       SET admin_email = ?, admin_login_email = ?, admin_password_hash = ?
       WHERE id = 1`,
      [email, email, hash]
    );
    await conn.commit();

    const token = createAdminSessionToken(email);
    res.status(201).json({ token, adminEmail: email });
  } catch (error) {
    await conn.rollback();
    const message = error instanceof Error ? error.message : 'Failed to claim admin access.';
    res.status(500).json({ error: message });
  } finally {
    conn.release();
  }
});

function verifyAdminPassword(password, storedHash) {
  if (!password || !storedHash) return false;

  // Format 1: "salt:derivedHex" (scrypt)
  if (storedHash.includes(':')) {
    const [salt, keyHex] = storedHash.split(':');
    if (!salt || !keyHex) return false;
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(keyHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  }

  // Format 2: hex SHA-256 digest (e.g., MySQL SHA2('1234', 256))
  const sha256Hex = crypto.createHash('sha256').update(password).digest('hex');
  const a = Buffer.from(sha256Hex.toLowerCase(), 'utf8');
  const b = Buffer.from(storedHash.trim().toLowerCase(), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

app.post('/api/admin/login', async (req, res) => {
  try {
    const identifier = String(req.body?.email ?? req.body?.username ?? '')
      .trim()
      .toLowerCase();
    const password = String(req.body?.password ?? '');

    if (!identifier || !password) {
      res.status(400).json({ error: 'Username/email and password are required.' });
      return;
    }

    const [rows] = await pool.query(
      `SELECT id, username, password_hash
       FROM admins
       WHERE LOWER(username) = ?
       LIMIT 1`,
      [identifier]
    );

    const admin = rows[0];
    if (!admin || !verifyAdminPassword(password, admin.password_hash)) {
      res.status(401).json({ error: 'Invalid admin credentials.' });
      return;
    }

    const token = createAdminSessionToken(admin.username);
    res.json({
      success: true,
      token,
      adminEmail: admin.username,
      username: admin.username,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Admin login failed.';
    res.status(500).json({ error: message });
  }
});

// Admin Protected Routes
app.get('/api/admin/dashboard', requireAdmin, async (_req, res) => {
  try {
    const [[inventory], [allOrders], [notifications], [inquiries], settings] = await Promise.all([
      pool.query('SELECT * FROM products ORDER BY id DESC'),
      pool.query('SELECT * FROM orders ORDER BY created_at DESC'),
      pool.query('SELECT * FROM admin_notifications ORDER BY created_at DESC'),
      pool.query('SELECT * FROM contact_messages ORDER BY created_at DESC'),
      getStoreSettings(),
    ]);

    res.json({
      products: inventory,
      orders: allOrders,
      notifications,
      inquiries,
      settings: {
        adminEmail: settings.adminEmail,
        adminWhatsapp: settings.adminWhatsapp,
      },
      channelStatus: {
        smtpConfigured: isSmtpConfigured(),
        whatsappApiConfigured: isWhatsappApiConfigured(),
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to load admin dashboard.';
    res.status(500).json({ error: message });
  }
});

// app.post('/api/admin/products', async (req, res) => {
//   try {
//     const title = String(req.body?.title || '').trim();
//     const category = String(req.body?.category || '').trim();
//     const productType = String(req.body?.productType || '').trim();
//     const material = String(req.body?.material || '').trim();
//     const description = String(req.body?.description || '').trim();
//     const priceInr = Math.round(Number(req.body?.priceInr));
//     const stockQuantity = Math.round(Number(req.body?.stockQuantity));
//     const imageUrl = String(req.body?.imageUrl || '').trim();

//     if (title.length < 2 || title.length > 140) {
//       res.status(400).json({ error: 'Product title must be 2-140 characters.' });
//       return;
//     }
//     if (!['saree', 'blouse', 'household'].includes(category)) {
//       res.status(400).json({ error: 'Category must be saree, blouse, or household.' });
//       return;
//     }
//     if (productType.length < 2 || productType.length > 80) {
//       res.status(400).json({ error: 'Product type / variety is required.' });
//       return;
//     }
//     if (description.length < 5 || description.length > 1000) {
//       res.status(400).json({ error: 'Please provide a product description.' });
//       return;
//     }
//     if (!Number.isFinite(priceInr) || priceInr <= 0 || priceInr > 10_000_000) {
//       res.status(400).json({ error: 'Price must be a positive whole number.' });
//       return;
//     }
//     if (!Number.isFinite(stockQuantity) || stockQuantity < 0 || stockQuantity > 100_000) {
//       res.status(400).json({ error: 'Stock quantity must be 0 or greater.' });
//       return;
//     }
//     if (!isSafeImageUrl(imageUrl)) {
//       res.status(400).json({
//         error: 'Please upload a valid JPG/PNG/WebP image (under 300KB) or provide an HTTPS image URL.',
//       });
//       return;
//     }

//     const [insertRes] = await pool.query(
//       `INSERT INTO products
//         (title, category, product_type, material, description, price_inr, stock_quantity, image_url, is_active)
//        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)`,
//       [title, category, productType, material, description, priceInr, stockQuantity, imageUrl]
//     );
//     const [rows] = await pool.query(
//       'SELECT * FROM products WHERE id = ? LIMIT 1',
//       [insertRes.insertId]
//     );
//     res.status(201).json({ product: rows[0] });
//   } catch (error) {
//     const message = error instanceof Error ? error.message : 'Failed to create product.';
//     res.status(500).json({ error: message });
//   }
// });

app.post('/api/admin/products', async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const category = String(req.body?.category || '').trim();
    const productType = String(req.body?.productType || '').trim();
    const rawClothLength = req.body?.clothLength ?? req.body?.cloth_length ?? '1m';
    const clothLength = String(rawClothLength).trim();
    const material = String(req.body?.material || '').trim();
    const description = String(req.body?.description || '').trim();
    const priceInr = Math.round(Number(req.body?.priceInr));
    const stockQuantity = Math.round(Number(req.body?.stockQuantity));
    const imageUrl = String(req.body?.imageUrl || '').trim();
    const color = String(req.body?.color || '').trim();

    if (title.length < 2 || title.length > 140) {
      res.status(400).json({ error: 'Product title must be 2-140 characters.' });
      return;
    }
    if (!['blouse', 'saree', 'household'].includes(category)) {
      res.status(400).json({ error: 'Category must be blouse, saree, or household.' });
      return;
    }
    if (category === 'blouse' && !['1m', '0.5m'].includes(clothLength)) {
      res.status(400).json({ error: 'Cloth length must be 1m or 0.5m.' });
      return;
    }
    if (productType.length < 2 || productType.length > 80) {
      res.status(400).json({ error: 'Product type / variety is required.' });
      return;
    }
    if (description.length < 5 || description.length > 1000) {
      res.status(400).json({ error: 'Please provide a product description.' });
      return;
    }
    if (!Number.isFinite(priceInr) || priceInr <= 0 || priceInr > 10_000_000) {
      res.status(400).json({ error: 'Price must be a positive whole number.' });
      return;
    }
    if (!Number.isFinite(stockQuantity) || stockQuantity < 0 || stockQuantity > 100_000) {
      res.status(400).json({ error: 'Stock quantity must be 0 or greater.' });
      return;
    }
    if (!isSafeImageUrl(imageUrl)) {
      res.status(400).json({
        error: 'Please upload a valid JPG/PNG/WebP image (under 300KB) or provide an HTTPS image URL.',
      });
      return;
    }

    const dbClothLength = category === 'blouse' ? clothLength : null;

    const [insertRes] = await pool.query(
      `INSERT INTO products
        (title, category, product_type, cloth_length, material, description, price_inr, stock_quantity, image_url, color, is_active)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
      [title, category, productType, dbClothLength, material, description, priceInr, stockQuantity, imageUrl, color]
    );
    const [rows] = await pool.query(
      'SELECT * FROM products WHERE id = ? LIMIT 1',
      [insertRes.insertId]
    );
    res.status(201).json({ product: rows[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to create product.';
    res.status(500).json({ error: message });
  }
});

// app.put('/api/admin/products/:id', requireAdmin, async (req, res) => {
//   try {
//     const id = Number(req.params.id);
//     if (!Number.isInteger(id) || id <= 0) {
//       res.status(400).json({ error: 'Invalid product ID.' });
//       return;
//     }

//     const updates = [];
//     const values = [];

//     if (req.body?.title !== undefined) {
//       const v = String(req.body.title).trim();
//       if (v.length < 2 || v.length > 140) {
//         res.status(400).json({ error: 'Invalid product title.' });
//         return;
//       }
//       updates.push('title = ?');
//       values.push(v);
//     }
//     if (req.body?.category !== undefined) {
//       const v = String(req.body.category).trim();
//       if (!['saree', 'blouse', 'household'].includes(v)) {
//         res.status(400).json({ error: 'Invalid category.' });
//         return;
//       }
//       updates.push('category = ?');
//       values.push(v);
//     }
//     if (req.body?.productType !== undefined) {
//       updates.push('product_type = ?');
//       values.push(String(req.body.productType).trim());
//     }
//     if (req.body?.material !== undefined) {
//       updates.push('material = ?');
//       values.push(String(req.body.material).trim());
//     }
//     if (req.body?.description !== undefined) {
//       updates.push('description = ?');
//       values.push(String(req.body.description).trim());
//     }
//     if (req.body?.priceInr !== undefined) {
//       const p = Math.round(Number(req.body.priceInr));
//       if (!Number.isFinite(p) || p <= 0) {
//         res.status(400).json({ error: 'Price must be positive.' });
//         return;
//       }
//       updates.push('price_inr = ?');
//       values.push(p);
//     }
//     if (req.body?.stockQuantity !== undefined) {
//       const s = Math.round(Number(req.body.stockQuantity));
//       if (!Number.isFinite(s) || s < 0) {
//         res.status(400).json({ error: 'Stock quantity cannot be negative.' });
//         return;
//       }
//       updates.push('stock_quantity = ?');
//       values.push(s);
//     }
//     if (req.body?.imageUrl !== undefined) {
//       const url = String(req.body.imageUrl).trim();
//       if (!isSafeImageUrl(url)) {
//         res.status(400).json({ error: 'Invalid image URL or upload.' });
//         return;
//       }
//       updates.push('image_url = ?');
//       values.push(url);
//     }
//     if (req.body?.isActive !== undefined) {
//       updates.push('is_active = ?');
//       values.push(Boolean(req.body.isActive) ? 1 : 0);
//     }

//     if (updates.length === 0) {
//       res.status(400).json({ error: 'No valid fields to update.' });
//       return;
//     }

//     values.push(id);
//     const [updRes] = await pool.query(
//       `UPDATE products SET ${updates.join(', ')} WHERE id = ?`,
//       values
//     );
//     if (updRes.affectedRows === 0) {
//       res.status(404).json({ error: 'Product not found.' });
//       return;
//     }

//     const [rows] = await pool.query(
//       'SELECT * FROM products WHERE id = ? LIMIT 1',
//       [id]
//     );
//     res.json({ product: rows[0] });
//   } catch (error) {
//     const message = error instanceof Error ? error.message : 'Failed to update product.';
//     res.status(500).json({ error: message });
//   }
// });


// app.put('/api/admin/products/:id', requireAdmin, async (req, res) => {
//   try {
//     const id = Number(req.params.id);
//     if (!Number.isInteger(id) || id <= 0) {
//       res.status(400).json({ error: 'Invalid product ID.' });
//       return;
//     }

//     const updates = [];
//     const values = [];

//     if (req.body?.title !== undefined) {
//       const v = String(req.body.title).trim();
//       if (v.length < 2 || v.length > 140) {
//         res.status(400).json({ error: 'Product title must be 2-140 characters.' });
//         return;
//       }
//       updates.push('title = ?');
//       values.push(v);
//     }
//     if (req.body?.category !== undefined) {
//       const v = String(req.body.category).trim();
//       if (!['blouse', 'saree', 'household'].includes(v)) {
//         res.status(400).json({ error: 'Category must be blouse, saree, or household.' });
//         return;
//       }
//       updates.push('category = ?');
//       values.push(v);
//     }
//     if (req.body?.productType !== undefined) {
//       const v = String(req.body.productType).trim();
//       if (v.length < 2 || v.length > 80) {
//         res.status(400).json({ error: 'Product type / variety is required.' });
//         return;
//       }
//       updates.push('product_type = ?');
//       values.push(v);
//     }

//     const rawClothLength = req.body?.clothLength ?? req.body?.cloth_length;
//     if (rawClothLength !== undefined) {
//       const clothLength = String(rawClothLength).trim();
//       const effectiveCategory =
//         req.body?.category !== undefined ? String(req.body.category).trim() : 'blouse';
//       if (effectiveCategory === 'blouse' && !['1m', '0.5m'].includes(clothLength)) {
//         res.status(400).json({ error: 'Cloth length must be 1m or 0.5m.' });
//         return;
//       }
//       updates.push('cloth_length = ?');
//       values.push(effectiveCategory === 'blouse' ? clothLength : null);
//     }

//     if (req.body?.material !== undefined) {
//       updates.push('material = ?');
//       values.push(String(req.body.material).trim());
//     }
//     if (req.body?.description !== undefined) {
//       const v = String(req.body.description).trim();
//       if (v.length < 5 || v.length > 1000) {
//         res.status(400).json({ error: 'Please provide a product description.' });
//         return;
//       }
//       updates.push('description = ?');
//       values.push(v);
//     }
//     if (req.body?.priceInr !== undefined) {
//       const p = Math.round(Number(req.body.priceInr));
//       if (!Number.isFinite(p) || p <= 0 || p > 10_000_000) {
//         res.status(400).json({ error: 'Price must be a positive whole number.' });
//         return;
//       }
//       updates.push('price_inr = ?');
//       values.push(p);
//     }
//     if (req.body?.stockQuantity !== undefined) {
//       const s = Math.round(Number(req.body.stockQuantity));
//       if (!Number.isFinite(s) || s < 0 || s > 100_000) {
//         res.status(400).json({ error: 'Stock quantity must be 0 or greater.' });
//         return;
//       }
//       updates.push('stock_quantity = ?');
//       values.push(s);
//     }
//     if (req.body?.imageUrl !== undefined) {
//       const url = String(req.body.imageUrl).trim();
//       if (!isSafeImageUrl(url)) {
//         res.status(400).json({
//           error: 'Please upload a valid JPG/PNG/WebP image (under 300KB) or provide an HTTPS image URL.',
//         });
//         return;
//       }
//       updates.push('image_url = ?');
//       values.push(url);
//     }
//     if (req.body?.isActive !== undefined) {
//       updates.push('is_active = ?');
//       values.push(Boolean(req.body.isActive) ? 1 : 0);
//     }

//     if (updates.length === 0) {
//       res.status(400).json({ error: 'No valid fields to update.' });
//       return;
//     }

//     values.push(id);
//     const [updRes] = await pool.query(
//       `UPDATE products SET ${updates.join(', ')} WHERE id = ?`,
//       values
//     );
//     if (updRes.affectedRows === 0) {
//       res.status(404).json({ error: 'Product not found.' });
//       return;
//     }

//     const [rows] = await pool.query(
//       'SELECT * FROM products WHERE id = ? LIMIT 1',
//       [id]
//     );
//     res.json({ product: rows[0] });
//   } catch (error) {
//     const message = error instanceof Error ? error.message : 'Failed to update product.';
//     res.status(500).json({ error: message });
//   }
// });

app.put('/api/admin/products/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid product ID.' });
      return;
    }

    const updates = [];
    const values = [];

    if (req.body?.title !== undefined) {
      const v = String(req.body.title).trim();
      if (v.length < 2 || v.length > 140) {
        res.status(400).json({ error: 'Product title must be 2-140 characters.' });
        return;
      }
      updates.push('title = ?');
      values.push(v);
    }
    if (req.body?.category !== undefined) {
      const v = String(req.body.category).trim();
      if (!['blouse', 'saree', 'household'].includes(v)) {
        res.status(400).json({ error: 'Category must be blouse, saree, or household.' });
        return;
      }
      updates.push('category = ?');
      values.push(v);
    }
    if (req.body?.productType !== undefined) {
      const v = String(req.body.productType).trim();
      if (v.length < 2 || v.length > 80) {
        res.status(400).json({ error: 'Product type / variety is required.' });
        return;
      }
      updates.push('product_type = ?');
      values.push(v);
    }

    const rawClothLength = req.body?.clothLength ?? req.body?.cloth_length;
    if (rawClothLength !== undefined) {
      const clothLength = String(rawClothLength).trim();
      const effectiveCategory =
        req.body?.category !== undefined ? String(req.body.category).trim() : 'blouse';
      if (effectiveCategory === 'blouse' && !['1m', '0.5m'].includes(clothLength)) {
        res.status(400).json({ error: 'Cloth length must be 1m or 0.5m.' });
        return;
      }
      updates.push('cloth_length = ?');
      values.push(effectiveCategory === 'blouse' ? clothLength : null);
    }

    if (req.body?.material !== undefined) {
      updates.push('material = ?');
      values.push(String(req.body.material).trim());
    }

    // Added: color support (accepts `color`, trims, allows empty string -> null or keeps string)
    if (req.body?.color !== undefined) {
      const color = req.body.color === null ? '' : String(req.body.color).trim();
      if (color.length > 64) {
        res.status(400).json({ error: 'Color must be 64 characters or fewer.' });
        return;
      }
      updates.push('color = ?');
      values.push(color.length > 0 ? color : null);
    }

    if (req.body?.description !== undefined) {
      const v = String(req.body.description).trim();
      if (v.length < 5 || v.length > 1000) {
        res.status(400).json({ error: 'Please provide a product description.' });
        return;
      }
      updates.push('description = ?');
      values.push(v);
    }
    if (req.body?.priceInr !== undefined) {
      const p = Math.round(Number(req.body.priceInr));
      if (!Number.isFinite(p) || p <= 0 || p > 10_000_000) {
        res.status(400).json({ error: 'Price must be a positive whole number.' });
        return;
      }
      updates.push('price_inr = ?');
      values.push(p);
    }
    if (req.body?.stockQuantity !== undefined) {
      const s = Math.round(Number(req.body.stockQuantity));
      if (!Number.isFinite(s) || s < 0 || s > 100_000) {
        res.status(400).json({ error: 'Stock quantity must be 0 or greater.' });
        return;
      }
      updates.push('stock_quantity = ?');
      values.push(s);
    }
    if (req.body?.imageUrl !== undefined) {
      const url = String(req.body.imageUrl).trim();
      if (!isSafeImageUrl(url)) {
        res.status(400).json({
          error: 'Please upload a valid JPG/PNG/WebP image (under 300KB) or provide an HTTPS image URL.',
        });
        return;
      }
      updates.push('image_url = ?');
      values.push(url);
    }
    if (req.body?.isActive !== undefined) {
      updates.push('is_active = ?');
      values.push(Boolean(req.body.isActive) ? 1 : 0);
    }

    if (updates.length === 0) {
      res.status(400).json({ error: 'No valid fields to update.' });
      return;
    }

    values.push(id);
    const [updRes] = await pool.query(
      `UPDATE products SET ${updates.join(', ')} WHERE id = ?`,
      values
    );
    if (updRes.affectedRows === 0) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }

    const [rows] = await pool.query(
      'SELECT * FROM products WHERE id = ? LIMIT 1',
      [id]
    );
    res.json({ product: rows[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to update product.';
    res.status(500).json({ error: message });
  }
});


app.delete('/api/admin/products/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid product ID.' });
      return;
    }
    const [delRes] = await pool.query(
      'DELETE FROM products WHERE id = ?',
      [id]
    );
    res.json({ deleted: delRes.affectedRows > 0, id });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to delete product.';
    res.status(500).json({ error: message });
  }
});

app.patch('/api/admin/orders/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const status = String(req.body?.status || '').trim();
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid order ID.' });
      return;
    }
    if (!['confirmed', 'packed', 'shipped', 'delivered'].includes(status)) {
      res.status(400).json({ error: 'Invalid order status.' });
      return;
    }

    const [updRes] = await pool.query(
      'UPDATE orders SET status = ? WHERE id = ?',
      [status, id]
    );
    if (updRes.affectedRows === 0) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }

    const [rows] = await pool.query('SELECT * FROM orders WHERE id = ? LIMIT 1', [id]);
    res.json({ order: rows[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to update order.';
    res.status(500).json({ error: message });
  }
});

app.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
});