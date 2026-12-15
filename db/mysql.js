import mysql from 'mysql2/promise';
import dotenv from 'dotenv';

dotenv.config();

export const pool = mysql.createPool({
  host: process.env['DB_HOST'] || '127.0.0.1',
  port: Number(process.env['DB_PORT'] || 3306),
  user: process.env['DB_USER'] || '',
  password: process.env['DB_PASSWORD'] || '',
  database: process.env['DB_NAME'] || '',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  charset: 'utf8mb4',
});

export async function initMySqlSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id INT AUTO_INCREMENT PRIMARY KEY,
      uid VARCHAR(128) NOT NULL UNIQUE,
      name VARCHAR(120) NOT NULL DEFAULT '',
      email VARCHAR(190) NOT NULL DEFAULT '',
      mobile_number VARCHAR(32) NOT NULL DEFAULT '',
      default_address VARCHAR(500) NOT NULL DEFAULT '',
      password_hash VARCHAR(255) DEFAULT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS products (
      id INT AUTO_INCREMENT PRIMARY KEY,
      title VARCHAR(140) NOT NULL,
      category VARCHAR(32) NOT NULL,
      product_type VARCHAR(80) NOT NULL DEFAULT '',
      material VARCHAR(120) NOT NULL DEFAULT '',
      description TEXT,
      price_inr INT NOT NULL DEFAULT 0,
      stock_quantity INT NOT NULL DEFAULT 0,
      image_url LONGTEXT,
      is_active TINYINT(1) NOT NULL DEFAULT 1,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id INT AUTO_INCREMENT PRIMARY KEY,
      firebase_uid VARCHAR(128) NOT NULL,
      firebase_email VARCHAR(190) NOT NULL DEFAULT '',
      customer_name VARCHAR(120) NOT NULL,
      customer_email VARCHAR(190) NOT NULL,
      customer_mobile VARCHAR(32) NOT NULL,
      shipping_address VARCHAR(500) NOT NULL,
      total_inr INT NOT NULL DEFAULT 0,
      status VARCHAR(32) NOT NULL DEFAULT 'confirmed',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS order_items (
      id INT AUTO_INCREMENT PRIMARY KEY,
      order_id INT NOT NULL,
      product_id INT NOT NULL,
      title_snapshot VARCHAR(140) NOT NULL,
      price_inr_snapshot INT NOT NULL,
      quantity INT NOT NULL,
      FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS contact_messages (
      id INT AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(120) NOT NULL,
      email VARCHAR(190) NOT NULL,
      mobile VARCHAR(32) NOT NULL,
      subject VARCHAR(200) NOT NULL,
      message TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admin_notifications (
      id INT AUTO_INCREMENT PRIMARY KEY,
      order_id INT DEFAULT NULL,
      message VARCHAR(500) NOT NULL,
      is_read TINYINT(1) NOT NULL DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS store_settings (
      id INT PRIMARY KEY,
      admin_email VARCHAR(190) NOT NULL DEFAULT '',
      admin_whatsapp VARCHAR(64) NOT NULL DEFAULT '',
      admin_login_email VARCHAR(190) DEFAULT NULL,
      admin_password_hash VARCHAR(255) DEFAULT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);

  await pool.query(`
    INSERT IGNORE INTO store_settings (id, admin_email, admin_whatsapp)
    VALUES (1, '', '');
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id INT AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(190) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
  `);
}