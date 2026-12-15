export function isSmtpConfigured() {
  return Boolean(process.env['SMTP_HOST'] && process.env['SMTP_USER']);
}

export function isWhatsappApiConfigured() {
  return Boolean(process.env['WHATSAPP_API_TOKEN'] && process.env['WHATSAPP_PHONE_NUMBER_ID']);
}