import nodemailer from 'nodemailer';

// export function isSmtpConfigured() {
//   return Boolean(process.env['SMTP_HOST'] && process.env['SMTP_USER']);
// }

// export function isWhatsappApiConfigured() {
//   return Boolean(process.env['WHATSAPP_API_TOKEN'] && process.env['WHATSAPP_PHONE_NUMBER_ID']);
// }



function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function isSmtpConfigured() {
  return Boolean(
    process.env.SMTP_HOST &&
      process.env.SMTP_USER &&
      process.env.SMTP_PASS
  );
}

export function isWhatsappApiConfigured() {
  return Boolean(
    process.env.WHATSAPP_API_URL &&
      process.env.WHATSAPP_API_TOKEN
  );
}

function createSmtpTransporter() {
  const port = Number(process.env.SMTP_PORT || 465);
  return nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port,
    secure: port === 465,
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASS,
    },
  });
}

function formatItemsTableHtml(items) {
  const rows = items
    .map((item) => {
      const qty = Number(item.quantity || 1);
      const unitPrice = Number(item.priceInr || 0);
      const lineTotal = qty * unitPrice;
      return `
        <tr>
          <td style="padding:8px;border:1px solid #e5e7eb;">${escapeHtml(item.title)}</td>
          <td style="padding:8px;border:1px solid #e5e7eb;text-align:center;">${qty}</td>
          <td style="padding:8px;border:1px solid #e5e7eb;text-align:right;">₹${unitPrice}</td>
          <td style="padding:8px;border:1px solid #e5e7eb;text-align:right;">₹${lineTotal}</td>
        </tr>
      `;
    })
    .join('');

  return `
    <table style="border-collapse:collapse;width:100%;max-width:600px;font-family:Arial,sans-serif;font-size:14px;">
      <thead>
        <tr style="background:#f9fafb;">
          <th style="padding:8px;border:1px solid #e5e7eb;text-align:left;">Item</th>
          <th style="padding:8px;border:1px solid #e5e7eb;text-align:center;">Qty</th>
          <th style="padding:8px;border:1px solid #e5e7eb;text-align:right;">Unit</th>
          <th style="padding:8px;border:1px solid #e5e7eb;text-align:right;">Total</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

function formatItemsText(items) {
  return items
    .map((item) => {
      const qty = Number(item.quantity || 1);
      const unitPrice = Number(item.priceInr || 0);
      return `- ${item.title} x ${qty} @ ₹${unitPrice} = ₹${qty * unitPrice}`;
    })
    .join('\n');
}

export async function sendOrderNotifications({
  order,
  items,
  ownerEmail,
  ownerWhatsapp,
}) {
  const result = {
    customerEmailSent: false,
    ownerEmailSent: false,
    ownerWhatsappSent: false,
    errors: [],
  };

  const normalizedItems = Array.isArray(items) ? items : [];
  const itemsHtml = formatItemsTableHtml(normalizedItems);
  const itemsText = formatItemsText(normalizedItems);
  const targetOwnerEmail = String(ownerEmail || process.env.OWNER_EMAIL || '').trim();
  const targetOwnerWhatsapp = String(ownerWhatsapp || process.env.OWNER_WHATSAPP_NUMBER || '').replace(/[^\d]/g, '');

  if (isSmtpConfigured()) {
    const transporter = createSmtpTransporter();
    const fromAddress = `"CR Fashion Club Embroidery" <${process.env.SMTP_USER}>`;

    if (order.customer_email) {
      try {
        await transporter.sendMail({
          from: fromAddress,
          to: order.customer_email,
          subject: `Order Confirmed #${order.id} — CR Fashion Club Embroidery`,
          text: [
            `Hi ${order.customer_name},`,
            `Your payment is confirmed for Order #${order.id} (Payment ID: ${order.razorpay_payment_id}).`,
            '',
            'Items:',
            itemsText,
            '',
            `Total Paid: ₹${order.total_inr}`,
            `Shipping Address: ${order.shipping_address}`,
          ].join('\n'),
          html: `
            <p>Hi ${escapeHtml(order.customer_name)},</p>
            <p>Your payment is confirmed for <strong>Order #${escapeHtml(order.id)}</strong> (Payment ID: <code>${escapeHtml(order.razorpay_payment_id)}</code>).</p>
            ${itemsHtml}
            <p><strong>Total Paid:</strong> ₹${escapeHtml(order.total_inr)}</p>
            <p><strong>Shipping Address:</strong><br/>${escapeHtml(order.shipping_address)}</p>
          `,
        });
        result.customerEmailSent = true;
      } catch (err) {
        result.errors.push({
          channel: 'customer_email',
          code: err?.code,
          message: err?.message || 'Failed to send customer email',
        });
      }
    }

    if (targetOwnerEmail) {
      try {
        await transporter.sendMail({
          from: fromAddress,
          to: targetOwnerEmail,
          subject: `Paid Order #${order.id} — ${order.customer_name} (₹${order.total_inr})`,
          text: [
            `${order.customer_name} completed payment for Order #${order.id}.`,
            `Customer Email: ${order.customer_email}`,
            `Customer Mobile: ${order.customer_mobile}`,
            `Razorpay Payment ID: ${order.razorpay_payment_id}`,
            `Total Paid: ₹${order.total_inr}`,
            '',
            'Purchased Items:',
            itemsText,
            '',
            `Shipping Address: ${order.shipping_address}`,
          ].join('\n'),
          html: `
            <h3>Paid Order #${escapeHtml(order.id)}</h3>
            <p><strong>${escapeHtml(order.customer_name)}</strong> completed payment for the following items:</p>
            ${itemsHtml}
            <p><strong>Total Paid:</strong> ₹${escapeHtml(order.total_inr)}</p>
            <p>
              <strong>Customer Email:</strong> ${escapeHtml(order.customer_email)}<br/>
              <strong>Customer Mobile:</strong> ${escapeHtml(order.customer_mobile)}<br/>
              <strong>Razorpay Payment ID:</strong> <code>${escapeHtml(order.razorpay_payment_id)}</code><br/>
              <strong>Shipping Address:</strong> ${escapeHtml(order.shipping_address)}
            </p>
          `,
        });
        result.ownerEmailSent = true;
      } catch (err) {
        result.errors.push({
          channel: 'owner_email',
          code: err?.code,
          message: err?.message || 'Failed to send owner email',
        });
      }
    }
  } else {
    result.errors.push({
      channel: 'smtp',
      message: 'SMTP_HOST, SMTP_USER, or SMTP_PASS is missing.',
    });
  }

  if (isWhatsappApiConfigured() && targetOwnerWhatsapp) {
    try {
      const response = await fetch(process.env.WHATSAPP_API_URL, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${process.env.WHATSAPP_API_TOKEN}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          messaging_product: 'whatsapp',
          to: targetOwnerWhatsapp,
          type: 'text',
          text: {
            body: [
              `Paid Order #${order.id}`,
              `Customer: ${order.customer_name} (${order.customer_mobile})`,
              `Total: ₹${order.total_inr}`,
              itemsText,
              `Address: ${order.shipping_address}`,
            ].join('\n'),
          },
        }),
      });

      if (response.ok) {
        result.ownerWhatsappSent = true;
      } else {
        result.errors.push({
          channel: 'owner_whatsapp',
          status: response.status,
          message: await response.text(),
        });
      }
    } catch (err) {
      result.errors.push({
        channel: 'owner_whatsapp',
        message: err?.message || 'Failed to send WhatsApp notification',
      });
    }
  }

  return result;
}