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
import { isSmtpConfigured, isWhatsappApiConfigured, sendOrderNotifications } from './lib/notifications.js';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import Razorpay from 'razorpay';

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
  'https://crfashionclubembroidery.com',
  'https://www.crfashionclubembroidery.com',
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


app.get('/api/me', requireCustomer, async (req, res) => {
  try {
    const row = await findActiveUser(req.userId);
    if (!row) return res.status(404).json({ error: 'Account not found.' });

    const orders = await listOrdersForUser(String(req.userId));
    res.json({
      user: sanitizeUser_login(row),
      orders,
      isAdmin: row.role === 'admin',
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Failed to load profile.' });
  }
});

app.put('/api/me', requireCustomer, async (req, res) => {
  try {
    const clean = (key) => String(req.body?.[key] ?? '').trim();
    const fullName = clean('fullName');
    const mobileNumber = clean('mobileNumber');
    const addressLine1 = clean('addressLine1');
    const city = clean('city');
    const state = clean('state');
    const pincode = clean('pincode');

    if (fullName.length < 2 || fullName.length > 140) {
      return res.status(400).json({ error: 'Full name must be 2–140 characters.' });
    }
    if (!mobileRegex.test(mobileNumber)) {
      return res.status(400).json({ error: 'Enter a valid 10-digit mobile number.' });
    }
    if (addressLine1.length < 5 || addressLine1.length > 255) {
      return res.status(400).json({ error: 'Street address must be 5–255 characters.' });
    }
    if (city.length < 2 || city.length > 100) {
      return res.status(400).json({ error: 'City is required.' });
    }
    if (state.length < 2 || state.length > 100) {
      return res.status(400).json({ error: 'State is required.' });
    }
    if (!pincodeRegex.test(pincode)) {
      return res.status(400).json({ error: 'Enter a valid 6-digit PIN code.' });
    }

    if (!(await findActiveUser(req.userId))) {
      return res.status(404).json({ error: 'Account not found.' });
    }

    await pool.query(
      `UPDATE users
       SET full_name = ?, mobile_number = ?, address_line1 = ?, city = ?, state = ?, pincode = ?
       WHERE id = ?`,
      [fullName, mobileNumber, addressLine1, city, state, pincode, req.userId]
    );

    res.json({ user: sanitizeUser_login(await findActiveUser(req.userId)) });
  } catch (error) {
    if (error.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'Mobile number is already registered.' });
    }
    console.error(error);
    res.status(500).json({ error: 'Failed to save profile.' });
  }
});

app.delete('/api/me', requireCustomer, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const user = await findActiveUser(req.userId);
    if (!user) {
      return res.status(404).json({ error: 'Account not found.' });
    }

    // Optional: require password confirmation for account deletion
    const password = String(req.body?.password ?? '');
    if (user.password_hash) {
      if (!password) {
        return res.status(400).json({ error: 'Password is required to delete your account.' });
      }
      const matches = await bcrypt.compare(password, user.password_hash);
      if (!matches) {
        return res.status(401).json({ error: 'Invalid password.' });
      }
    }

    await conn.beginTransaction();

    // Soft-deactivate and clear credentials/PII so the account cannot log in
    // or re-register cleanly while keeping historical orders intact.
    const anonymizedEmail = `deleted_${req.userId}_${Date.now()}@deleted.local`;
    await conn.query(
      `UPDATE users
       SET is_active = 0,
           email = ?,
           mobile_number = NULL,
           password_hash = NULL,
           address_line1 = '',
           city = '',
           state = '',
           pincode = '',
           deleted_at = NOW()
       WHERE id = ? AND is_active = 1`,
      [anonymizedEmail, req.userId]
    );

    await conn.commit();
    return res.json({ success: true, deleted: true });
  } catch (error) {
    await conn.rollback();
    console.error(error);
    return res.status(500).json({ error: 'Failed to delete profile.' });
  } finally {
    conn.release();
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
// app.get('/api/admin/dashboard', requireAdmin, async (_req, res) => {
//   try {
//     const [[inventory], [allOrders], [notifications], [inquiries], settings] = await Promise.all([
//       pool.query('SELECT * FROM products ORDER BY id DESC'),
//       pool.query('SELECT * FROM orders ORDER BY created_at DESC'),
//       pool.query('SELECT * FROM admin_notifications ORDER BY created_at DESC'),
//       pool.query('SELECT * FROM contact_messages ORDER BY created_at DESC'),
//       getStoreSettings(),
//     ]);

//     res.json({
//       products: inventory,
//       orders: allOrders,
//       notifications,
//       inquiries,
//       settings: {
//         adminEmail: settings.adminEmail,
//         adminWhatsapp: settings.adminWhatsapp,
//       },
//       channelStatus: {
//         smtpConfigured: isSmtpConfigured(),
//         whatsappApiConfigured: isWhatsappApiConfigured(),
//       },
//     });
//   } catch (error) {
//     const message = error instanceof Error ? error.message : 'Failed to load admin dashboard.';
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
    const isFeatured = [true, 1, 'true', '1'].includes(req.body?.isFeatured) ? 1 : 0;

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
        (title, category, product_type, cloth_length, material, description, price_inr, stock_quantity, image_url, color, is_featured, is_active)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
      [title, category, productType, dbClothLength, material, description, priceInr, stockQuantity, imageUrl, color, isFeatured]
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

    if (req.body?.isFeatured !== undefined) {
      updates.push('is_featured = ?');
      values.push([true, 1, 'true', '1'].includes(req.body.isFeatured) ? 1 : 0);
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


// app.delete('/api/admin/products/:id', requireAdmin, async (req, res) => {
//   try {
//     const id = Number(req.params.id);
//     if (!Number.isInteger(id) || id <= 0) {
//       res.status(400).json({ error: 'Invalid product ID.' });
//       return;
//     }
//     const [delRes] = await pool.query(
//       'DELETE FROM products WHERE id = ?',
//       [id]
//     );
//     res.json({ deleted: delRes.affectedRows > 0, id });
//   } catch (error) {
//     const message = error instanceof Error ? error.message : 'Failed to delete product.';
//     res.status(500).json({ error: message });
//   }
// });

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

    if (delRes.affectedRows === 0) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }

    res.json({ deleted: true, archived: false, id });
  } catch (error) {
    if (error && (error.code === 'ER_ROW_IS_REFERENCED_2' || error.errno === 1451)) {
      const id = Number(req.params.id);
      await pool.query(
        'UPDATE products SET is_active = 0, stock_quantity = 0 WHERE id = ?',
        [id]
      );
      res.status(200).json({
        deleted: false,
        archived: true,
        id,
        message: 'Product is part of existing orders, so it was archived instead of deleted.',
      });
      return;
    }

    const message = error instanceof Error ? error.message : 'Failed to delete product.';
    res.status(500).json({ error: message });
  }
});

app.get('/api/admin/products/:id', async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid product ID.' });
      return;
    }

    const [rows] = await pool.query(
      'SELECT * FROM products WHERE id = ? LIMIT 1',
      [id]
    );

    if (!rows.length) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }

    res.json({ product: rows[0] });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to fetch product.';
    res.status(500).json({ error: message });
  }
});

app.get('/api/products/by-title', async (req, res) => {
  try {
    const rawTitle = String(req.query?.title ?? '').trim();
    if (!rawTitle) {
      res.status(400).json({ error: 'Product title is required.' });
      return;
    }

    const excludeId = Number(req.query?.excludeId);
    const hasExcludeId = Number.isInteger(excludeId) && excludeId > 0;

    const sql = hasExcludeId
      ? `SELECT * FROM products
         WHERE LOWER(TRIM(title)) = LOWER(TRIM(?))
           AND is_active = 1
           AND id <> ?
         ORDER BY id ASC`
      : `SELECT * FROM products
         WHERE LOWER(TRIM(title)) = LOWER(TRIM(?))
           AND is_active = 1
         ORDER BY id ASC`;

    const params = hasExcludeId ? [rawTitle, excludeId] : [rawTitle];
    const [rows] = await pool.query(sql, params);

    res.json({ products: rows });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to fetch products by title.';
    res.status(500).json({ error: message });
  }
});


// app.patch('/api/admin/orders/:id', requireAdmin, async (req, res) => {
//   try {
//     const id = Number(req.params.id);
//     const status = String(req.body?.status || '').trim();
//     if (!Number.isInteger(id) || id <= 0) {
//       res.status(400).json({ error: 'Invalid order ID.' });
//       return;
//     }
//     if (!['confirmed', 'packed', 'shipped', 'delivered'].includes(status)) {
//       res.status(400).json({ error: 'Invalid order status.' });
//       return;
//     }

//     const [updRes] = await pool.query(
//       'UPDATE orders SET status = ? WHERE id = ?',
//       [status, id]
//     );
//     if (updRes.affectedRows === 0) {
//       res.status(404).json({ error: 'Order not found.' });
//       return;
//     }

//     const [rows] = await pool.query('SELECT * FROM orders WHERE id = ? LIMIT 1', [id]);
//     res.json({ order: rows[0] });
//   } catch (error) {
//     const message = error instanceof Error ? error.message : 'Failed to update order.';
//     res.status(500).json({ error: message });
//   }
// });

// user login

app.patch('/api/admin/orders/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid order ID.' });
      return;
    }

    const status = String(req.body?.status || '').trim();
    const validStatuses = ['confirmed', 'packed', 'shipped', 'delivered'];
    if (status && !validStatuses.includes(status)) {
      res.status(400).json({ error: 'Invalid order status.' });
      return;
    }

    const courierName =
      req.body?.courierName !== undefined ? String(req.body.courierName).trim() : undefined;
    const trackingNumber =
      req.body?.trackingNumber !== undefined ? String(req.body.trackingNumber).trim() : undefined;
    const trackingUrl =
      req.body?.trackingUrl !== undefined ? String(req.body.trackingUrl).trim() : undefined;

    const updates = [];
    const params = [];

    if (status) {
      updates.push('status = ?');
      params.push(status);
      if (status === 'shipped') {
        updates.push('couriered_at = COALESCE(couriered_at, NOW())');
      }
    }
    if (courierName !== undefined) {
      updates.push('courier_name = ?');
      params.push(courierName || null);
    }
    if (trackingNumber !== undefined) {
      updates.push('tracking_number = ?');
      params.push(trackingNumber || null);
    }
    if (trackingUrl !== undefined) {
      updates.push('tracking_url = ?');
      params.push(trackingUrl || null);
    }

    if (!updates.length) {
      res.status(400).json({ error: 'No valid order fields provided.' });
      return;
    }

    params.push(id);
    const [updRes] = await pool.query(
      `UPDATE orders SET ${updates.join(', ')} WHERE id = ?`,
      params
    );
    if (updRes.affectedRows === 0) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }

    const [rows] = await pool.query('SELECT * FROM orders WHERE id = ? LIMIT 1', [id]);
    const [hydrated] = await attachItemsToOrders(rows);
    res.json({ order: hydrated });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to update order.';
    res.status(500).json({ error: message });
  }
});

const JWT_SECRET = process.env.JWT_SECRET || 'change_this_in_production';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';

const mobileRegex = /^[6-9]\d{9}$/;
const pincodeRegex = /^\d{6}$/;
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function signToken(user) {
  return jwt.sign(
    { sub: user.id, email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

function sanitizeUser_login(row) {
  return {
    id: row.id,
    fullName: row.full_name,
    mobileNumber: row.mobile_number,
    email: row.email,
    role: row.role,
    address: {
      addressLine1: row.address_line1,
      city: row.city,
      state: row.state,
      pincode: row.pincode,
    },
    createdAt: row.created_at,
  };
}

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  try {
    const fullName = String(req.body?.fullName || '').trim();
    const mobileNumber = String(req.body?.mobileNumber || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    const addr = req.body?.address || {};
    const addressLine1 = String(addr.addressLine1 ?? req.body?.addressLine1 ?? '').trim();
    const city = String(addr.city ?? req.body?.city ?? '').trim();
    const state = String(addr.state ?? req.body?.state ?? '').trim();
    const pincode = String(addr.pincode ?? req.body?.pincode ?? '').trim();

    if (fullName.length < 2 || fullName.length > 140) {
      return res.status(400).json({ error: 'Full name must be 2–140 characters.' });
    }
    if (!mobileRegex.test(mobileNumber)) {
      return res.status(400).json({ error: 'Enter a valid 10-digit mobile number.' });
    }
    if (!emailRegex.test(email)) {
      return res.status(400).json({ error: 'Enter a valid email address.' });
    }
    if (password.length < 6 || password.length > 128) {
      return res.status(400).json({ error: 'Password must be 6–128 characters.' });
    }
    if (addressLine1.length < 5 || addressLine1.length > 255) {
      return res.status(400).json({ error: 'Street address must be at least 5 characters.' });
    }
    if (city.length < 2 || city.length > 100) {
      return res.status(400).json({ error: 'City is required.' });
    }
    if (!pincodeRegex.test(pincode)) {
      return res.status(400).json({ error: 'Enter a valid 6-digit PIN code.' });
    }
    if (state.length < 2 || state.length > 100) {
      return res.status(400).json({ error: 'State is required.' });
    }

    const [existing] = await pool.query(
      'SELECT id, email, mobile_number FROM users WHERE email = ? OR mobile_number = ? LIMIT 1',
      [email, mobileNumber]
    );

    if (existing.length > 0) {
      const conflictField =
        existing[0].email === email ? 'Email is already registered.' : 'Mobile number is already registered.';
      return res.status(409).json({ error: conflictField });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const [insertResult] = await pool.query(
      `INSERT INTO users
          (full_name, mobile_number, email, password_hash, role, address_line1, city, state, pincode, is_active)
         VALUES (?, ?, ?, ?, 'customer', ?, ?, ?, ?, 1)`,
      [fullName, mobileNumber, email, passwordHash, addressLine1, city, state, pincode]
    );

    const [rows] = await pool.query(
      `SELECT id, full_name, mobile_number, email, role, address_line1, city, state, pincode, created_at
         FROM users WHERE id = ? LIMIT 1`,
      [insertResult.insertId]
    );

    const user = sanitizeUser_login(rows[0]);
    const token = signToken(user);

    return res.status(201).json({
      success: true,
      token,
      user,
    });
  } catch (error) {
    if (error && error.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'Account with this email or mobile number already exists.' });
    }
    const message = error instanceof Error ? error.message : 'Registration failed.';
    return res.status(500).json({ error: message });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!emailRegex.test(email) || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const [rows] = await pool.query(
      `SELECT id, full_name, mobile_number, email, password_hash, role,
                address_line1, city, state, pincode, is_active, created_at
         FROM users
         WHERE email = ?
         LIMIT 1`,
      [email]
    );

    if (!rows.length || !rows[0].is_active) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const row = rows[0];
    const matches = await bcrypt.compare(password, row.password_hash);
    if (!matches) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user = sanitizeUser_login(row);
    const token = signToken(user);

    return res.json({
      success: true,
      token,
      user,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Login failed.';
    return res.status(500).json({ error: message });
  }
});



const razorpay =
  process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET
    ? new Razorpay({
      key_id: process.env.RAZORPAY_KEY_ID,
      key_secret: process.env.RAZORPAY_KEY_SECRET,
    })
    : null;

// Step 1: Validate items from DB, create pending order + order_items, create Razorpay order
app.post('/api/payments/create-order', requireAuth, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    if (!razorpay) {
      res.status(500).json({ error: 'Razorpay is not configured on the server.' });
      return;
    }

    const uid = req.user.uid;
    const authEmail = req.user.email ?? '';
    const customerName = String(req.body?.customerName || '').trim();
    const customerEmail = String(req.body?.customerEmail || authEmail).trim().toLowerCase();
    const customerMobile = String(req.body?.customerMobile || '').trim();
    const shippingAddress = String(req.body?.shippingAddress || '').trim();
    const items = Array.isArray(req.body?.items) ? req.body.items : [];

    if (customerName.length < 2 || !EMAIL_RE.test(customerEmail) || !MOBILE_RE.test(customerMobile)) {
      res.status(400).json({ error: 'Valid customer name, email, and mobile number are required.' });
      return;
    }
    if (shippingAddress.length < 10 || items.length === 0 || items.length > 30) {
      res.status(400).json({ error: 'Shipping address and at least one cart item are required.' });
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
        res.status(400).json({ error: 'Invalid item or quantity in bag.' });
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

      const unitPrice = Number(product.price_inr);
      totalInr += unitPrice * quantity;
      lineItems.push({ productId, title: String(product.title), priceInr: unitPrice, quantity });
    }

    const [orderRes] = await conn.query(
      `INSERT INTO orders
        (firebase_uid, firebase_email, customer_name, customer_email, customer_mobile,
         shipping_address, total_inr, status, payment_status)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_payment', 'pending')`,
      [uid, authEmail, customerName, customerEmail, customerMobile, shippingAddress, totalInr]
    );
    const orderId = orderRes.insertId;

    for (const li of lineItems) {
      await conn.query(
        `INSERT INTO order_items (order_id, product_id, title_snapshot, price_inr_snapshot, quantity)
         VALUES (?, ?, ?, ?, ?)`,
        [orderId, li.productId, li.title, li.priceInr, li.quantity]
      );
    }

    const rzpOrder = await razorpay.orders.create({
      amount: Math.round(totalInr * 100), // INR -> paise
      currency: 'INR',
      receipt: `cvr_order_${orderId}`,
      notes: {
        orderId: String(orderId),
        customerEmail,
        itemCount: String(lineItems.length),
      },
    });

    await conn.query(
      'UPDATE orders SET razorpay_order_id = ? WHERE id = ?',
      [rzpOrder.id, orderId]
    );

    await conn.commit();

    res.status(201).json({
      success: true,
      key_id: process.env.RAZORPAY_KEY_ID,
      order_id: rzpOrder.id,
      amount: rzpOrder.amount,
      currency: rzpOrder.currency,
      dbOrderId: orderId,
      items: lineItems,
    });
  } catch (error) {
    await conn.rollback();
    const message = error instanceof Error ? error.message : 'Failed to initialize payment.';
    res.status(500).json({ error: message });
  } finally {
    conn.release();
  }
});

// Step 2: Verify Razorpay signature, decrement stock atomically, and mark order paid
// app.post('/api/payments/verify', requireAuth, async (req, res) => {
//   const conn = await pool.getConnection();
//   try {
//     const razorpayOrderId = String(req.body?.razorpay_order_id || '').trim();
//     const razorpayPaymentId = String(req.body?.razorpay_payment_id || '').trim();
//     const razorpaySignature = String(req.body?.razorpay_signature || '').trim();

//     if (!razorpayOrderId || !razorpayPaymentId || !razorpaySignature) {
//       res.status(400).json({ success: false, error: 'Missing payment verification parameters.' });
//       return;
//     }

//     const secret = process.env.RAZORPAY_KEY_SECRET || '';
//     const expectedSignature = crypto
//       .createHmac('sha256', secret)
//       .update(`${razorpayOrderId}|${razorpayPaymentId}`)
//       .digest('hex');

//     const valid =
//       expectedSignature.length === razorpaySignature.length &&
//       crypto.timingSafeEqual(Buffer.from(expectedSignature), Buffer.from(razorpaySignature));

//     if (!valid) {
//       await pool.query(
//         `UPDATE orders SET payment_status = 'failed' WHERE razorpay_order_id = ?`,
//         [razorpayOrderId]
//       );
//       res.status(400).json({ success: false, error: 'Invalid payment signature.' });
//       return;
//     }

//     await conn.beginTransaction();

//     const [orderRows] = await conn.query(
//       'SELECT * FROM orders WHERE razorpay_order_id = ? FOR UPDATE',
//       [razorpayOrderId]
//     );
//     const order = orderRows[0];
//     if (!order) {
//       await conn.rollback();
//       res.status(404).json({ success: false, error: 'Order not found.' });
//       return;
//     }

//     if (order.payment_status === 'paid') {
//       await conn.commit();
//       res.json({ success: true, orderId: order.id, alreadyVerified: true });
//       return;
//     }

//     const [orderItems] = await conn.query(
//       'SELECT product_id, quantity, title_snapshot FROM order_items WHERE order_id = ?',
//       [order.id]
//     );

//     for (const item of orderItems) {
//       const [prodRows] = await conn.query(
//         'SELECT stock_quantity FROM products WHERE id = ? FOR UPDATE',
//         [item.product_id]
//       );
//       const stock = Number(prodRows[0]?.stock_quantity ?? 0);
//       if (stock < Number(item.quantity)) {
//         await conn.rollback();
//         res.status(409).json({ success: false, error: `Insufficient stock for ${item.title_snapshot}.` });
//         return;
//       }
//       await conn.query(
//         'UPDATE products SET stock_quantity = stock_quantity - ? WHERE id = ?',
//         [item.quantity, item.product_id]
//       );
//     }

//     await conn.query(
//       `UPDATE orders
//        SET payment_status = 'paid',
//            status = 'confirmed',
//            razorpay_payment_id = ?
//        WHERE id = ?`,
//       [razorpayPaymentId, order.id]
//     );

//     await conn.query(
//       'INSERT INTO admin_notifications (order_id, message) VALUES (?, ?)',
//       [order.id, `Paid order #${order.id} from ${order.customer_name} (₹${order.total_inr})`]
//     );

//     await conn.commit();
//     res.json({ success: true, orderId: order.id, paymentId: razorpayPaymentId });
//   } catch (error) {
//     await conn.rollback();
//     const message = error instanceof Error ? error.message : 'Payment verification failed.';
//     res.status(500).json({ success: false, error: message });
//   } finally {
//     conn.release();
//   }
// });

// app.post('/api/payments/verify', requireAuth, async (req, res) => {
//   const conn = await pool.getConnection();
//   try {
//     const razorpayOrderId = String(req.body?.razorpay_order_id || '').trim();
//     const razorpayPaymentId = String(req.body?.razorpay_payment_id || '').trim();
//     const razorpaySignature = String(req.body?.razorpay_signature || '').trim();

//     if (!razorpayOrderId || !razorpayPaymentId || !razorpaySignature) {
//       res.status(400).json({ success: false, error: 'Missing payment verification parameters.' });
//       return;
//     }

//     const secret = process.env.RAZORPAY_KEY_SECRET || '';
//     const expectedSignature = crypto
//       .createHmac('sha256', secret)
//       .update(`${razorpayOrderId}|${razorpayPaymentId}`)
//       .digest('hex');

//     const valid =
//       expectedSignature.length === razorpaySignature.length &&
//       crypto.timingSafeEqual(Buffer.from(expectedSignature), Buffer.from(razorpaySignature));

//     if (!valid) {
//       await pool.query(
//         `UPDATE orders SET payment_status = 'failed' WHERE razorpay_order_id = ?`,
//         [razorpayOrderId]
//       );
//       res.status(400).json({ success: false, error: 'Invalid payment signature.' });
//       return;
//     }

//     await conn.beginTransaction();

//     const [orderRows] = await conn.query(
//       'SELECT * FROM orders WHERE razorpay_order_id = ? FOR UPDATE',
//       [razorpayOrderId]
//     );
//     const order = orderRows[0];
//     if (!order) {
//       await conn.rollback();
//       res.status(404).json({ success: false, error: 'Order not found.' });
//       return;
//     }

//     if (order.payment_status === 'paid') {
//       await conn.commit();
//       res.json({ success: true, orderId: order.id, alreadyVerified: true });
//       return;
//     }

//     const [orderItems] = await conn.query(
//       'SELECT product_id, quantity, title_snapshot, price_inr_snapshot FROM order_items WHERE order_id = ?',
//       [order.id]
//     );

//     for (const item of orderItems) {
//       const [prodRows] = await conn.query(
//         'SELECT stock_quantity FROM products WHERE id = ? FOR UPDATE',
//         [item.product_id]
//       );
//       const stock = Number(prodRows[0]?.stock_quantity ?? 0);
//       if (stock < Number(item.quantity)) {
//         await conn.rollback();
//         res.status(409).json({ success: false, error: `Insufficient stock for ${item.title_snapshot}.` });
//         return;
//       }
//       await conn.query(
//         'UPDATE products SET stock_quantity = stock_quantity - ? WHERE id = ?',
//         [item.quantity, item.product_id]
//       );
//     }

//     await conn.query(
//       `UPDATE orders
//        SET payment_status = 'paid',
//            status = 'confirmed',
//            razorpay_payment_id = ?
//        WHERE id = ?`,
//       [razorpayPaymentId, order.id]
//     );

//     await conn.query(
//       'INSERT INTO admin_notifications (order_id, message) VALUES (?, ?)',
//       [order.id, `Paid order #${order.id} from ${order.customer_name} (₹${order.total_inr})`]
//     );

//     await conn.commit();

//     const settings = await getStoreSettings();
//     const ownerEmail = (process.env.OWNER_EMAIL || settings.adminEmail || process.env.SMTP_USER || '').trim();
//     const items = orderItems.map((item) => ({
//       title: String(item.title_snapshot),
//       priceInr: Number(item.price_inr_snapshot ?? 0),
//       quantity: Number(item.quantity),
//     }));

//     const notifications = await sendOrderNotifications({
//       order: {
//         ...order,
//         payment_status: 'paid',
//         status: 'confirmed',
//         razorpay_payment_id: razorpayPaymentId,
//       },
//       items,
//       ownerEmail,
//       ownerWhatsapp: settings.adminWhatsapp,
//     });

//     res.json({
//       success: true,
//       orderId: order.id,
//       paymentId: razorpayPaymentId,
//       notifications,
//     });
//   } catch (error) {
//     await conn.rollback();
//     const message = error instanceof Error ? error.message : 'Payment verification failed.';
//     res.status(500).json({ success: false, error: message });
//   } finally {
//     conn.release();
//   }
// });

app.post('/api/payments/verify', requireAuth, async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const razorpayOrderId = String(req.body?.razorpay_order_id || '').trim();
    const razorpayPaymentId = String(req.body?.razorpay_payment_id || '').trim();
    const razorpaySignature = String(req.body?.razorpay_signature || '').trim();

    if (!razorpayOrderId || !razorpayPaymentId || !razorpaySignature) {
      res.status(400).json({ success: false, error: 'Missing payment verification parameters.' });
      return;
    }

    const secret = process.env.RAZORPAY_KEY_SECRET || '';
    const expectedSignature = crypto
      .createHmac('sha256', secret)
      .update(`${razorpayOrderId}|${razorpayPaymentId}`)
      .digest('hex');

    const valid =
      expectedSignature.length === razorpaySignature.length &&
      crypto.timingSafeEqual(Buffer.from(expectedSignature), Buffer.from(razorpaySignature));

    if (!valid) {
      await pool.query(
        `UPDATE orders SET payment_status = 'failed' WHERE razorpay_order_id = ?`,
        [razorpayOrderId]
      );
      res.status(400).json({ success: false, error: 'Invalid payment signature.' });
      return;
    }

    await conn.beginTransaction();

    const [orderRows] = await conn.query(
      'SELECT * FROM orders WHERE razorpay_order_id = ? FOR UPDATE',
      [razorpayOrderId]
    );
    const order = orderRows[0];
    if (!order) {
      await conn.rollback();
      res.status(404).json({ success: false, error: 'Order not found.' });
      return;
    }

    if (order.payment_status === 'paid') {
      await conn.commit();
      res.json({ success: true, orderId: order.id, alreadyVerified: true });
      return;
    }

    const [orderItems] = await conn.query(
      'SELECT product_id, quantity, title_snapshot, price_inr_snapshot FROM order_items WHERE order_id = ?',
      [order.id]
    );

    for (const item of orderItems) {
      const [prodRows] = await conn.query(
        'SELECT stock_quantity FROM products WHERE id = ? FOR UPDATE',
        [item.product_id]
      );
      const stock = Number(prodRows[0]?.stock_quantity ?? 0);
      if (stock < Number(item.quantity)) {
        await conn.rollback();
        res.status(409).json({ success: false, error: `Insufficient stock for ${item.title_snapshot}.` });
        return;
      }
      await conn.query(
        'UPDATE products SET stock_quantity = stock_quantity - ? WHERE id = ?',
        [item.quantity, item.product_id]
      );
    }

    await conn.query(
      `UPDATE orders
       SET payment_status = 'paid',
           status = 'confirmed',
           razorpay_payment_id = ?
       WHERE id = ?`,
      [razorpayPaymentId, order.id]
    );

    // await conn.query(
    //   'INSERT INTO admin_notifications (order_id, message) VALUES (?, ?)',
    //   [order.id, `Paid order #${order.id} from ${order.customer_name} (₹${order.total_inr})`]
    // );


    const [notifRes] = await conn.query(
      'INSERT INTO admin_notifications (order_id, message, is_read) VALUES (?, ?, 0)',
      [order.id, `Paid order #${order.id} from ${order.customer_name} (₹${order.total_inr})`]
    );
    const notificationId = notifRes.insertId;

    await conn.commit();

    const items = orderItems.map((item) => ({
      productId: item.product_id,
      title: String(item.title_snapshot),
      priceInr: Number(item.price_inr_snapshot ?? 0),
      quantity: Number(item.quantity),
      lineTotalInr: Number(item.price_inr_snapshot ?? 0) * Number(item.quantity),
    }));

    const paidOrder = {
      ...order,
      payment_status: 'paid',
      status: 'confirmed',
      razorpay_payment_id: razorpayPaymentId,
      items,
    };

    broadcastAdminEvent('purchase_completed', {
      id: notificationId,
      // id: Date.now(),
      orderId: order.id,
      message: `Paid order #${order.id} from ${order.customer_name} (₹${order.total_inr})`,
      createdAt: new Date().toISOString(),
      order: paidOrder,
    });

    let notifications = {
      customerEmailSent: false,
      ownerEmailSent: false,
      ownerWhatsappSent: false,
    };

    try {
      const settings = await getStoreSettings();
      const ownerEmail = (process.env.OWNER_EMAIL || settings.adminEmail || process.env.SMTP_USER || '').trim();
      const result = await sendOrderNotifications({
        order: paidOrder,
        items,
        ownerEmail,
        ownerWhatsapp: settings.adminWhatsapp,
      });
      notifications = {
        customerEmailSent: Boolean(result?.customerEmailSent),
        ownerEmailSent: Boolean(result?.ownerEmailSent),
        ownerWhatsappSent: Boolean(result?.ownerWhatsappSent),
      };
    } catch (notifyErr) {
      console.error('Order notification error:', notifyErr);
    }

    res.json({
      success: true,
      orderId: order.id,
      paymentId: razorpayPaymentId,
      notifications,
    });
  } catch (error) {
    await conn.rollback();
    const message = error instanceof Error ? error.message : 'Payment verification failed.';
    res.status(500).json({ success: false, error: message });
  } finally {
    conn.release();
  }
});

// Add to server.js (uses existing `requireAuth` and `pool`)
async function listPurchasesForUser(uid) {
  const [orders] = await pool.query(
    `SELECT
       o.id,
       o.firebase_uid,
       o.customer_name,
       o.customer_email,
       o.customer_mobile,
       o.shipping_address,
       o.total_inr,
       o.status,
       o.payment_status,
       o.razorpay_order_id,
       o.razorpay_payment_id,
       o.created_at
     FROM orders o
     WHERE o.firebase_uid = ?
     ORDER BY o.created_at DESC`,
    [uid]
  );

  if (!orders.length) return [];

  const orderIds = orders.map((o) => o.id);
  const placeholders = orderIds.map(() => '?').join(',');

  const [items] = await pool.query(
    `SELECT
       oi.id,
       oi.order_id,
       oi.product_id,
       oi.title_snapshot,
       oi.price_inr_snapshot,
       oi.quantity,
       p.image_url,
       p.category
     FROM order_items oi
     LEFT JOIN products p ON p.id = oi.product_id
     WHERE oi.order_id IN (${placeholders})
     ORDER BY oi.id ASC`,
    orderIds
  );

  const itemsByOrder = new Map();
  for (const item of items) {
    const bucket = itemsByOrder.get(item.order_id) ?? [];
    bucket.push({
      id: item.id,
      productId: item.product_id,
      title: item.title_snapshot,
      priceInr: Number(item.price_inr_snapshot),
      quantity: Number(item.quantity),
      imageUrl: item.image_url ?? null,
      category: item.category ?? null,
    });
    itemsByOrder.set(item.order_id, bucket);
  }

  return orders.map((o) => ({
    id: o.id,
    customerName: o.customer_name,
    customerEmail: o.customer_email,
    customerMobile: o.customer_mobile,
    shippingAddress: o.shipping_address,
    totalInr: Number(o.total_inr),
    status: o.status,
    paymentStatus: o.payment_status ?? (o.razorpay_payment_id ? 'paid' : 'confirmed'),
    razorpayOrderId: o.razorpay_order_id ?? null,
    razorpayPaymentId: o.razorpay_payment_id ?? null,
    createdAt: o.created_at,
    items: itemsByOrder.get(o.id) ?? [],
  }));
}

// Current user's purchases & transaction history
app.get('/api/me/purchases', requireAuth, async (req, res) => {
  try {
    const purchases = await listPurchasesForUser(req.user.uid);
    const totalSpentInr = purchases
      .filter((p) => p.paymentStatus === 'paid' || p.status === 'delivered')
      .reduce((sum, p) => sum + p.totalInr, 0);

    res.json({
      purchases,
      summary: {
        orderCount: purchases.length,
        totalSpentInr,
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to load purchases.';
    res.status(500).json({ error: message });
  }
});

// Single purchase receipt for the authenticated user (prevents IDOR)
app.get('/api/me/purchases/:orderId', requireAuth, async (req, res) => {
  try {
    const orderId = Number(req.params.orderId);
    if (!Number.isInteger(orderId) || orderId <= 0) {
      res.status(400).json({ error: 'Invalid order ID.' });
      return;
    }

    const purchases = await listPurchasesForUser(req.user.uid);
    const purchase = purchases.find((p) => p.id === orderId);
    if (!purchase) {
      res.status(404).json({ error: 'Purchase not found.' });
      return;
    }

    res.json({ purchase });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to load purchase.';
    res.status(500).json({ error: message });
  }
});

// Paste into server.js below signToken() / sanitizeUser_login() and above app.listen().
// Uses your existing: app, pool, jwt, bcrypt, JWT_SECRET, mobileRegex, pincodeRegex, sanitizeUser_login

// Verifies the token issued by /api/auth/register and /api/auth/login
function requireCustomer(req, res, next) {
  const [scheme, token] = String(req.headers.authorization || '').split(' ');
  if (scheme !== 'Bearer' || !token) return res.status(401).json({ error: 'Please sign in.' });
  try {
    req.userId = jwt.verify(token, JWT_SECRET).sub;
    next();
  } catch {
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
  }
}

async function findActiveUser(id) {
  const [rows] = await pool.query('SELECT * FROM users WHERE id = ? AND is_active = 1 LIMIT 1', [id]);
  return rows[0] ?? null;
}

app.get('/api/account/profile', requireCustomer, async (req, res) => {
  try {
    const row = await findActiveUser(req.userId);
    if (!row) return res.status(404).json({ error: 'Account not found.' });
    res.json({ user: sanitizeUser_login(row) });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Failed to load profile.' });
  }
});

app.put('/api/account/profile', requireCustomer, async (req, res) => {
  try {
    const clean = (key) => String(req.body?.[key] ?? '').trim();
    const fullName = clean('fullName');
    const mobileNumber = clean('mobileNumber');
    const addressLine1 = clean('addressLine1');
    const city = clean('city');
    const state = clean('state');
    const pincode = clean('pincode');

    if (fullName.length < 2 || fullName.length > 140) return res.status(400).json({ error: 'Full name must be 2–140 characters.' });
    if (!mobileRegex.test(mobileNumber)) return res.status(400).json({ error: 'Enter a valid 10-digit mobile number.' });
    if (addressLine1.length < 5 || addressLine1.length > 255) return res.status(400).json({ error: 'Street address must be 5–255 characters.' });
    if (city.length < 2 || city.length > 100) return res.status(400).json({ error: 'City is required.' });
    if (state.length < 2 || state.length > 100) return res.status(400).json({ error: 'State is required.' });
    if (!pincodeRegex.test(pincode)) return res.status(400).json({ error: 'Enter a valid 6-digit PIN code.' });

    if (!(await findActiveUser(req.userId))) return res.status(404).json({ error: 'Account not found.' });

    await pool.query(
      `UPDATE users SET full_name = ?, mobile_number = ?, address_line1 = ?, city = ?, state = ?, pincode = ?
       WHERE id = ?`,
      [fullName, mobileNumber, addressLine1, city, state, pincode, req.userId]
    );
    res.json({ user: sanitizeUser_login(await findActiveUser(req.userId)) });
  } catch (error) {
    if (error.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'Mobile number is already registered.' });
    console.error(error);
    res.status(500).json({ error: 'Failed to update profile.' });
  }
});

// Removes personal details and disables login, keeping the row so past records stay intact
app.delete('/api/account/profile', requireCustomer, async (req, res) => {
  try {
    const row = await findActiveUser(req.userId);
    if (!row) return res.status(404).json({ error: 'Account not found.' });
    if (row.role !== 'customer') return res.status(403).json({ error: 'This account cannot be deleted here.' });

    const matches = await bcrypt.compare(String(req.body?.password || ''), row.password_hash);
    if (!matches) return res.status(400).json({ error: 'Incorrect password.' });

    await pool.query(
      `UPDATE users SET full_name = 'Deleted user', email = ?, mobile_number = ?, password_hash = '',
         address_line1 = '', city = '', state = '', pincode = '', is_active = 0
       WHERE id = ?`,
      [`deleted_${row.id}@deleted.invalid`, `del${row.id}`, row.id]
    );
    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Failed to delete account.' });
  }
});

const adminSseClients = new Set();

function broadcastAdminEvent(eventName, payload) {
  const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of adminSseClients) {
    try {
      res.write(frame);
    } catch {
      adminSseClients.delete(res);
    }
  }
}

async function attachItemsToOrders(orders) {
  if (!Array.isArray(orders) || orders.length === 0) return [];

  const orderIds = orders.map((o) => o.id);
  const placeholders = orderIds.map(() => '?').join(',');

  const [itemRows] = await pool.query(
    `SELECT
       oi.id,
       oi.order_id,
       oi.product_id,
       oi.title_snapshot,
       oi.price_inr_snapshot,
       oi.quantity,
       p.image_url,
       p.category
     FROM order_items oi
     LEFT JOIN products p ON p.id = oi.product_id
     WHERE oi.order_id IN (${placeholders})
     ORDER BY oi.id ASC`,
    orderIds
  );

  const byOrderId = new Map();
  for (const row of itemRows) {
    const list = byOrderId.get(row.order_id) ?? [];
    const priceInr = Number(row.price_inr_snapshot ?? 0);
    const quantity = Number(row.quantity ?? 1);
    list.push({
      id: row.id,
      orderId: row.order_id,
      productId: row.product_id,
      title: row.title_snapshot,
      priceInr,
      quantity,
      lineTotalInr: priceInr * quantity,
      imageUrl: row.image_url ?? null,
      category: row.category ?? null,
    });
    byOrderId.set(row.order_id, list);
  }

  return orders.map((o) => ({
    ...o,
    total_inr: Number(o.total_inr ?? 0),
    items: byOrderId.get(o.id) ?? [],
  }));
}

app.get('/api/admin/notifications/stream', requireAdmin, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
  adminSseClients.add(res);

  const keepAlive = setInterval(() => {
    try {
      res.write(': ping\n\n');
    } catch {
      clearInterval(keepAlive);
      adminSseClients.delete(res);
    }
  }, 25_000);

  req.on('close', () => {
    clearInterval(keepAlive);
    adminSseClients.delete(res);
  });
});

// app.patch('/api/admin/notifications/read-all', requireAdmin, async (_req, res) => {
//   try {
//     await pool.query('UPDATE admin_notifications SET is_read = 1 WHERE is_read = 0');
//     res.json({ success: true });
//   } catch (error) {
//     const message = error instanceof Error ? error.message : 'Failed to mark notifications read.';
//     res.status(500).json({ error: message });
//   }
// });

app.patch('/api/admin/notifications/read-all', requireAdmin, async (_req, res) => {
  try {
    const [result] = await pool.query(
      `UPDATE admin_notifications
       SET is_read = 1, read_at = COALESCE(read_at, NOW())
       WHERE is_read = 0`
    );

    res.json({
      success: true,
      updatedCount: Number(result.affectedRows ?? 0),
      unreadCount: 0,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to mark notifications read.';
    res.status(500).json({ error: message });
  }
});

app.patch('/api/admin/notifications/:id/read', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: 'Invalid notification ID.' });
      return;
    }

    const [result] = await pool.query(
      `UPDATE admin_notifications
       SET is_read = 1, read_at = COALESCE(read_at, NOW())
       WHERE id = ?`,
      [id]
    );

    if (result.affectedRows === 0) {
      res.status(404).json({ error: 'Notification not found.' });
      return;
    }

    const [[unreadRow]] = await pool.query(
      'SELECT COUNT(*) AS unreadCount FROM admin_notifications WHERE is_read = 0'
    );

    res.json({
      success: true,
      id,
      is_read: 1,
      unreadCount: Number(unreadRow?.unreadCount ?? 0),
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to mark notification read.';
    res.status(500).json({ error: message });
  }
});

// app.get('/api/admin/dashboard', requireAdmin, async (_req, res) => {
//   try {
//     const [[inventory], [allOrders], [notifications], [inquiries], settings] = await Promise.all([
//       pool.query('SELECT * FROM products ORDER BY id DESC'),
//       pool.query('SELECT * FROM orders ORDER BY created_at DESC'),
//       pool.query('SELECT * FROM admin_notifications ORDER BY created_at DESC LIMIT 100'),
//       pool.query('SELECT * FROM contact_messages ORDER BY created_at DESC'),
//       getStoreSettings(),
//     ]);

//     const ordersWithItems = await attachItemsToOrders(allOrders);

//     res.json({
//       products: inventory,
//       orders: ordersWithItems,
//       notifications,
//       inquiries,
//       settings: {
//         adminEmail: settings.adminEmail,
//         adminWhatsapp: settings.adminWhatsapp,
//       },
//       channelStatus: {
//         smtpConfigured: isSmtpConfigured(),
//         whatsappApiConfigured: isWhatsappApiConfigured(),
//       },
//     });
//   } catch (error) {
//     const message = error instanceof Error ? error.message : 'Failed to load admin dashboard.';
//     res.status(500).json({ error: message });
//   }
// });

// 1. Define the helper at module scope (before routes that use it)
// async function attachItemsToOrdersDelivery(orders) {  
//   if (!Array.isArray(orders) || orders.length === 0) return [];

//   const orderIds = orders.map((o) => o.id).filter(Boolean);
//   console.log("orderIds", orderIds)
//   const itemsByOrderId = new Map();

//   if (orderIds.length > 0) {
//     // Adjust table/column names to match your schema if different
//     const [itemRows] = await pool.query(
//       `SELECT
//          oi.order_id,
//          oi.product_id AS productId,
//          COALESCE(oi.title, p.title, 'Item') AS title,
//          COALESCE(oi.price_inr, p.price_inr, 0) AS priceInr,
//          COALESCE(oi.quantity, 1) AS quantity
//        FROM order_items oi
//        LEFT JOIN products p ON p.id = oi.product_id
//        WHERE oi.order_id IN (?)`,
//       [orderIds]
//     );
//     console.log("itemRows", itemRows)
//     for (const row of itemRows) {
//       const list = itemsByOrderId.get(row.order_id) ?? [];
//       const priceInr = Number(row.priceInr) || 0;
//       const quantity = Number(row.quantity) || 1;
//       list.push({
//         productId: row.productId,
//         title: row.title,
//         priceInr,
//         quantity,
//         lineTotalInr: priceInr * quantity,
//       });
//       itemsByOrderId.set(row.order_id, list);
//     }
//   }

//   return orders.map((order) => {
//     let parsedItems = itemsByOrderId.get(order.id) ?? [];
//     if (parsedItems.length === 0 && order.items_json) {
//       try {
//         const raw = typeof order.items_json === 'string' ? JSON.parse(order.items_json) : order.items_json;
//         if (Array.isArray(raw)) parsedItems = raw;
//       } catch {
//         parsedItems = [];
//       }
//     }
//     return { ...order, items: parsedItems };
//   });
// }

async function attachItemsToOrdersDelivery(orders) {
  if (!Array.isArray(orders) || orders.length === 0) return [];

  const orderIds = orders
    .map((o) => Number(o.id))
    .filter((id) => Number.isInteger(id) && id > 0);
  const itemsByOrderId = new Map();

  if (orderIds.length > 0) {
    const placeholders = orderIds.map(() => '?').join(', ');
    const [itemRows] = await pool.query(
      `SELECT
         oi.order_id,
         oi.product_id AS productId,
         COALESCE(oi.title_snapshot, p.title, 'Item') AS title,
         COALESCE(oi.price_inr_snapshot, p.price_inr, 0) AS priceInr,
         COALESCE(oi.quantity, 1) AS quantity,
         COALESCE(oi.refunded_quantity, 0) AS refunded_quantity,
         p.image_url AS imageUrl,
         p.category
       FROM order_items oi
       LEFT JOIN products p ON p.id = oi.product_id
       WHERE oi.order_id IN (${placeholders})`,
      orderIds
    );

    for (const row of itemRows) {
      const list = itemsByOrderId.get(row.order_id) ?? [];
      const priceInr = Number(row.priceInr) || 0;
      const quantity = Number(row.quantity) || 1;
      list.push({
        id: row.id,
        productId: row.productId,
        title: row.title,
        priceInr,
        quantity,
        refunded_quantity: Number(row.refunded_quantity) || 0,
        lineTotalInr: priceInr * quantity,
        imageUrl: row.imageUrl ?? null,
        image_url: row.imageUrl ?? null,
        category: row.category ?? null,
      });
      itemsByOrderId.set(row.order_id, list);
    }
  }

  return orders.map((order) => {
    let parsedItems = itemsByOrderId.get(order.id) ?? [];
    if (parsedItems.length === 0 && order.items_json) {
      try {
        const raw =
          typeof order.items_json === 'string'
            ? JSON.parse(order.items_json)
            : order.items_json;
        // if (Array.isArray(raw)) parsedItems = raw;
        if (Array.isArray(raw)) {
          parsedItems = raw.map((item) => ({
            ...item,
            imageUrl: item?.imageUrl ?? item?.image_url ?? null,
            image_url: item?.image_url ?? item?.imageUrl ?? null,
          }));
        }
      } catch {
        parsedItems = [];
      }
    }
    return { ...order, items: parsedItems };
  });
}

// 2. Route handler (already calling attachItemsToOrders)
app.get('/api/admin/dashboard', requireAdmin, async (_req, res) => {
  try {
    const [[inventory], [allOrders], [notifications], [inquiries], settings] = await Promise.all([
      pool.query('SELECT * FROM products ORDER BY id DESC'),
      pool.query('SELECT * FROM orders ORDER BY created_at DESC'),
      pool.query('SELECT * FROM admin_notifications ORDER BY created_at DESC LIMIT 100'),
      pool.query('SELECT * FROM contact_messages ORDER BY created_at DESC'),
      getStoreSettings(),
    ]);

    const ordersWithItems = await attachItemsToOrdersDelivery(allOrders);

    res.json({
      products: inventory,
      orders: ordersWithItems,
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

// Helper: call Razorpay Refund API using your existing `razorpay` SDK instance
async function createRazorpayRefund(paymentId, amountInr, notes = {}) {
  const amountPaise = Math.round(Number(amountInr) * 100);
  if (!razorpay) {
    throw new Error('Razorpay is not configured on the server.');
  }
  if (!Number.isInteger(amountPaise) || amountPaise <= 0) {
    throw new Error('Invalid refund amount.');
  }

  // razorpay-node v2 supports payments.refund(paymentId, { amount, speed, notes })
  return razorpay.payments.refund(paymentId, {
    amount: amountPaise,
    speed: 'optimum',
    notes,
  });
}

// app.post('/api/admin/orders/:id/refund', requireAdmin, async (req, res) => {
//   const conn = await pool.getConnection();
//   try {
//     const orderId = Number(req.params.id);
//     if (!Number.isInteger(orderId) || orderId <= 0) {
//       res.status(400).json({ error: 'Invalid order ID.' });
//       return;
//     }

//     const reason = String(req.body?.reason || 'Refund requested').trim().slice(0, 255);
//     const requestedItems = Array.isArray(req.body?.items) ? req.body.items : null;

//     await conn.beginTransaction();

//     const [orderRows] = await conn.query(
//       'SELECT * FROM orders WHERE id = ? FOR UPDATE',
//       [orderId]
//     );
//     const order = orderRows[0];
//     if (!order) {
//       await conn.rollback();
//       res.status(404).json({ error: 'Order not found.' });
//       return;
//     }

//     if (!order.razorpay_payment_id || order.payment_status === 'pending' || order.payment_status === 'failed') {
//       await conn.rollback();
//       res.status(400).json({ error: 'Order does not have a refundable Razorpay payment.' });
//       return;
//     }

//     const [itemRows] = await conn.query(
//       `SELECT id, order_id, product_id, title_snapshot, price_inr_snapshot, quantity, refunded_quantity
//        FROM order_items
//        WHERE order_id = ?
//        FOR UPDATE`,
//       [orderId]
//     );

//     if (!itemRows.length) {
//       await conn.rollback();
//       res.status(400).json({ error: 'No order items found for this order.' });
//       return;
//     }

//     // Build map of quantities to refund per order_items.id
//     const refundPlan = [];
//     if (requestedItems && requestedItems.length > 0) {
//       const byId = new Map(itemRows.map((r) => [Number(r.id), r]));
//       for (const reqItem of requestedItems) {
//         const orderItemId = Number(reqItem?.orderItemId ?? reqItem?.id);
//         const qty = Number(reqItem?.quantity);
//         const row = byId.get(orderItemId);

//         if (!row || !Number.isInteger(qty) || qty <= 0) {
//           await conn.rollback();
//           res.status(400).json({ error: 'Invalid item or refund quantity.' });
//           return;
//         }

//         const remainingQty = Number(row.quantity) - Number(row.refunded_quantity ?? 0);
//         if (qty > remainingQty) {
//           await conn.rollback();
//           res.status(409).json({
//             error: `Cannot refund ${qty} of "${row.title_snapshot}" (only ${remainingQty} remaining).`,
//           });
//           return;
//         }

//         refundPlan.push({
//           orderItemId: row.id,
//           productId: Number(row.product_id),
//           title: String(row.title_snapshot),
//           unitPriceInr: Number(row.price_inr_snapshot),
//           refundQty: qty,
//         });
//       }
//     } else {
//       // Full remaining refund across all items
//       for (const row of itemRows) {
//         const remainingQty = Number(row.quantity) - Number(row.refunded_quantity ?? 0);
//         if (remainingQty > 0) {
//           refundPlan.push({
//             orderItemId: row.id,
//             productId: Number(row.product_id),
//             title: String(row.title_snapshot),
//             unitPriceInr: Number(row.price_inr_snapshot),
//             refundQty: remainingQty,
//           });
//         }
//       }
//     }

//     if (!refundPlan.length) {
//       await conn.rollback();
//       res.status(409).json({ error: 'All items in this order have already been refunded.' });
//       return;
//     }

//     const refundAmountInr = refundPlan.reduce(
//       (sum, p) => sum + p.unitPriceInr * p.refundQty,
//       0
//     );

//     const prevRefundedInr = Number(order.refunded_inr ?? 0);
//     const totalOrderInr = Number(order.total_inr ?? 0);
//     if (prevRefundedInr + refundAmountInr > totalOrderInr) {
//       await conn.rollback();
//       res.status(409).json({ error: 'Refund amount exceeds remaining order total.' });
//       return;
//     }

//     // 1. Trigger refund on Razorpay
//     const rzpRefund = await createRazorpayRefund(order.razorpay_payment_id, refundAmountInr, {
//       orderId: String(orderId),
//       reason,
//     });

//     // 2. Update order_items.refunded_quantity and restore products.stock_quantity
//     for (const p of refundPlan) {
//       await conn.query(
//         `UPDATE order_items
//          SET refunded_quantity = refunded_quantity + ?
//          WHERE id = ?`,
//         [p.refundQty, p.orderItemId]
//       );

//       await conn.query(
//         `UPDATE products
//          SET stock_quantity = stock_quantity + ?
//          WHERE id = ?`,
//         [p.refundQty, p.productId]
//       );
//     }

//     // 3. Record refund & update orders totals/status
//     const newRefundedInr = prevRefundedInr + refundAmountInr;
//     const isFullRefund = newRefundedInr >= totalOrderInr;
//     const nextPaymentStatus = isFullRefund ? 'refunded' : 'partially_refunded';
//     const nextOrderStatus = isFullRefund ? 'refunded' : order.status;

//     await conn.query(
//       `INSERT INTO refunds (order_id, razorpay_payment_id, razorpay_refund_id, amount_inr, reason, status)
//        VALUES (?, ?, ?, ?, ?, ?)`,
//       [
//         orderId,
//         order.razorpay_payment_id,
//         rzpRefund.id,
//         refundAmountInr,
//         reason,
//         String(rzpRefund.status || 'processed'),
//       ]
//     );

//     await conn.query(
//       `UPDATE orders
//        SET refunded_inr = ?,
//            payment_status = ?,
//            status = ?
//        WHERE id = ?`,
//       [newRefundedInr, nextPaymentStatus, nextOrderStatus, orderId]
//     );

//     await conn.query(
//       'INSERT INTO admin_notifications (order_id, message) VALUES (?, ?)',
//       [orderId, `Refunded ₹${refundAmountInr} for order #${orderId} (${rzpRefund.id})`]
//     );

//     await conn.commit();

//     const [updatedOrders] = await pool.query('SELECT * FROM orders WHERE id = ? LIMIT 1', [orderId]);
//     const [hydratedOrder] = await attachItemsToOrdersDelivery(updatedOrders);

//     broadcastAdminEvent('order_refunded', {
//       orderId,
//       refundId: rzpRefund.id,
//       amountInr: refundAmountInr,
//       order: hydratedOrder,
//     });

//     res.status(201).json({
//       success: true,
//       refund: {
//         razorpayRefundId: rzpRefund.id,
//         status: rzpRefund.status,
//         amountInr: refundAmountInr,
//         items: refundPlan,
//       },
//       order: hydratedOrder,
//     });
//   } catch (error) {
//     await conn.rollback();
//     const message = error instanceof Error ? error.message : 'Failed to process refund.';
//     res.status(500).json({ error: message });
//   } finally {
//     conn.release();
//   }
// });

app.post('/api/admin/orders/:id/refund', requireAdmin, async (req, res) => {
  const conn = await pool.getConnection();
  const orderId = Number(req.params.id);
  let committed = false;

  try {
    if (!Number.isInteger(orderId) || orderId <= 0) {
      res.status(400).json({ error: 'Invalid order ID.' });
      return;
    }

    const reason = String(req.body?.reason || 'Refund requested').trim().slice(0, 255);
    const requestedItems = Array.isArray(req.body?.items) ? req.body.items : null;

    await conn.beginTransaction();

    const [orderRows] = await conn.query(
      'SELECT * FROM orders WHERE id = ? FOR UPDATE',
      [orderId]
    );
    const order = orderRows[0];
    if (!order) {
      await conn.rollback();
      res.status(404).json({ error: 'Order not found.' });
      return;
    }

    if (!order.razorpay_payment_id || order.payment_status === 'pending' || order.payment_status === 'failed') {
      await conn.rollback();
      res.status(400).json({ error: 'Order does not have a refundable Razorpay payment.' });
      return;
    }

    const [itemRows] = await conn.query(
      `SELECT id, order_id, product_id, title_snapshot, price_inr_snapshot, quantity, refunded_quantity
       FROM order_items
       WHERE order_id = ?
       FOR UPDATE`,
      [orderId]
    );

    if (!itemRows.length) {
      await conn.rollback();
      res.status(400).json({ error: 'No order items found for this order.' });
      return;
    }

    // Build map of quantities to refund per order_items.id
    const refundPlan = [];
    if (requestedItems && requestedItems.length > 0) {
      const byId = new Map(itemRows.map((r) => [Number(r.id), r]));
      for (const reqItem of requestedItems) {
        const orderItemId = Number(reqItem?.orderItemId ?? reqItem?.id);
        const qty = Number(reqItem?.quantity);
        const row = byId.get(orderItemId);

        if (!row || !Number.isInteger(qty) || qty <= 0) {
          await conn.rollback();
          res.status(400).json({ error: 'Invalid item or refund quantity.' });
          return;
        }

        const remainingQty = Number(row.quantity) - Number(row.refunded_quantity ?? 0);
        if (qty > remainingQty) {
          await conn.rollback();
          res.status(409).json({
            error: `Cannot refund ${qty} of "${row.title_snapshot}" (only ${remainingQty} remaining).`,
          });
          return;
        }

        refundPlan.push({
          orderItemId: row.id,
          productId: Number(row.product_id),
          title: String(row.title_snapshot),
          unitPriceInr: Number(row.price_inr_snapshot),
          refundQty: qty,
        });
      }
    } else {
      // Full remaining refund across all items
      for (const row of itemRows) {
        const remainingQty = Number(row.quantity) - Number(row.refunded_quantity ?? 0);
        if (remainingQty > 0) {
          refundPlan.push({
            orderItemId: row.id,
            productId: Number(row.product_id),
            title: String(row.title_snapshot),
            unitPriceInr: Number(row.price_inr_snapshot),
            refundQty: remainingQty,
          });
        }
      }
    }

    if (!refundPlan.length) {
      await conn.rollback();
      res.status(409).json({ error: 'All items in this order have already been refunded.' });
      return;
    }

    const refundAmountInr = refundPlan.reduce(
      (sum, p) => sum + p.unitPriceInr * p.refundQty,
      0
    );

    const prevRefundedInr = Number(order.refunded_inr ?? 0);
    const totalOrderInr = Number(order.total_inr ?? 0);
    if (prevRefundedInr + refundAmountInr > totalOrderInr) {
      await conn.rollback();
      res.status(409).json({ error: 'Refund amount exceeds remaining order total.' });
      return;
    }

    // 1. Trigger refund on Razorpay
    const rzpRefund = await createRazorpayRefund(order.razorpay_payment_id, refundAmountInr, {
      orderId: String(orderId),
      reason,
    });

    // 2. Update order_items.refunded_quantity and restore products.stock_quantity
    for (const p of refundPlan) {
      await conn.query(
        `UPDATE order_items
         SET refunded_quantity = refunded_quantity + ?
         WHERE id = ?`,
        [p.refundQty, p.orderItemId]
      );

      await conn.query(
        `UPDATE products
         SET stock_quantity = stock_quantity + ?
         WHERE id = ?`,
        [p.refundQty, p.productId]
      );
    }

    // 3. Record refund & update orders totals/status
    const newRefundedInr = prevRefundedInr + refundAmountInr;
    const isFullRefund = newRefundedInr >= totalOrderInr;
    const nextPaymentStatus = isFullRefund ? 'refunded' : 'partially_refunded';
    const nextOrderStatus = isFullRefund ? 'refunded' : order.status;

    await conn.query(
      `INSERT INTO refunds (order_id, razorpay_payment_id, razorpay_refund_id, amount_inr, reason, status)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        orderId,
        order.razorpay_payment_id,
        rzpRefund.id,
        refundAmountInr,
        reason,
        String(rzpRefund.status || 'processed'),
      ]
    );

    await conn.query(
      `UPDATE orders
       SET refunded_inr = ?,
           payment_status = ?,
           status = ?
       WHERE id = ?`,
      [newRefundedInr, nextPaymentStatus, nextOrderStatus, orderId]
    );

    await conn.query(
      'INSERT INTO admin_notifications (order_id, message) VALUES (?, ?)',
      [orderId, `Refunded ₹${refundAmountInr} for order #${orderId} (${rzpRefund.id})`]
    );

    await conn.commit();
    committed = true;

    let hydratedOrder = null;
    try {
      const [updatedOrders] = await pool.query('SELECT * FROM orders WHERE id = ? LIMIT 1', [orderId]);
      [hydratedOrder] = await attachItemsToOrdersDelivery(updatedOrders);

      broadcastAdminEvent('order_refunded', {
        orderId,
        refundId: rzpRefund.id,
        amountInr: refundAmountInr,
        order: hydratedOrder,
      });
    } catch (postCommitError) {
      console.error('[POST /api/admin/orders/:id/refund] Post-commit side effect failed:', {
        orderId,
        refundId: rzpRefund.id,
        postCommitError,
      });
    }

    res.status(201).json({
      success: true,
      refund: {
        razorpayRefundId: rzpRefund.id,
        status: rzpRefund.status,
        amountInr: refundAmountInr,
        items: refundPlan,
      },
      order: hydratedOrder,
    });
  } catch (error) {
    if (!committed) {
      try {
        await conn.rollback();
      } catch (rollbackError) {
        console.error('[POST /api/admin/orders/:id/refund] Rollback failed:', rollbackError);
      }
    }

    console.error('[POST /api/admin/orders/:id/refund] Error:', {
      orderId,
      error,
      rzpError: error?.error,
      sqlMessage: error?.sqlMessage,
      code: error?.code,
    });

    const rzpDescription = error?.error?.description;
    const message =
      rzpDescription ||
      error?.sqlMessage ||
      (error instanceof Error ? error.message : null) ||
      'Failed to process refund.';

    const status =
      Number.isInteger(error?.statusCode) && error.statusCode >= 400 && error.statusCode < 600
        ? error.statusCode
        : 500;

    res.status(status).json({
      error: message,
      code: error?.error?.code || error?.code || undefined,
    });
  } finally {
    conn.release();
  }
});


app.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
});