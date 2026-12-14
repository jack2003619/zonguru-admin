'use strict';

const crypto = require('crypto');

module.exports = function registerMainAdminSecurity(app, deps) {
  const { mongoose, auth, isSuperAdmin, JWT_SECRET, audit } = deps;

  const securitySchema = new mongoose.Schema({
    key: { type: String, unique: true, default: 'main' },
    enabled: { type: Boolean, default: false },
    secretEncrypted: { type: String, default: '' },
    pendingSecretEncrypted: { type: String, default: '' },
    updatedAt: { type: Date, default: Date.now }
  }, { collection: 'main_admin_security', strict: false });

  const loginHistorySchema = new mongoose.Schema({
    username: { type: String, default: 'Main Admin' },
    ip: { type: String, default: '' },
    userAgent: { type: String, default: '' },
    createdAt: { type: Date, default: Date.now }
  }, { collection: 'main_admin_login_history', strict: false });

  const Security = mongoose.models.MainAdminSecurity ||
    mongoose.model('MainAdminSecurity', securitySchema);
  const LoginHistory = mongoose.models.MainAdminLoginHistory ||
    mongoose.model('MainAdminLoginHistory', loginHistorySchema);

  function requireMain(req, res, next) {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    return next();
  }

  function encryptionKey() {
    const source = String(JWT_SECRET || '');
    if (source.length < 32 || source === 'CHANGE_THIS_JWT_SECRET') {
      const error = new Error('Configure a strong JWT_SECRET (at least 32 characters) before enabling Main Admin 2FA.');
      error.code = 'WEAK_JWT_SECRET';
      throw error;
    }
    return crypto.createHash('sha256').update('sweet-main-admin-2fa:' + source).digest();
  }

  function encryptSecret(value) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(), iv);
    const encrypted = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
    return [iv.toString('hex'), cipher.getAuthTag().toString('hex'), encrypted.toString('hex')].join(':');
  }

  function decryptSecret(value) {
    const parts = String(value || '').split(':');
    if (parts.length !== 3) throw new Error('Stored 2FA secret is invalid');
    const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey(), Buffer.from(parts[0], 'hex'));
    decipher.setAuthTag(Buffer.from(parts[1], 'hex'));
    return Buffer.concat([decipher.update(Buffer.from(parts[2], 'hex')), decipher.final()]).toString('utf8');
  }

  const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  function base32Encode(buffer) {
    let bits = 0, value = 0, output = '';
    for (const byte of buffer) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        output += BASE32[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) output += BASE32[(value << (5 - bits)) & 31];
    return output;
  }

  function base32Decode(input) {
    let bits = 0, value = 0;
    const output = [];
    for (const char of String(input || '').toUpperCase().replace(/=+$/g, '').replace(/[\s-]/g, '')) {
      const index = BASE32.indexOf(char);
      if (index < 0) throw new Error('Invalid authenticator secret');
      value = (value << 5) | index;
      bits += 5;
      if (bits >= 8) {
        output.push((value >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    return Buffer.from(output);
  }

  function totp(secret, timestamp) {
    const counter = Math.floor((timestamp || Date.now()) / 30000);
    const message = Buffer.alloc(8);
    message.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
    message.writeUInt32BE(counter >>> 0, 4);
    const digest = crypto.createHmac('sha1', base32Decode(secret)).update(message).digest();
    const offset = digest[digest.length - 1] & 15;
    const binary = ((digest[offset] & 127) << 24) |
      ((digest[offset + 1] & 255) << 16) |
      ((digest[offset + 2] & 255) << 8) |
      (digest[offset + 3] & 255);
    return String(binary % 1000000).padStart(6, '0');
  }

  function verifyTotp(secret, code) {
    const supplied = String(code || '').replace(/\s/g, '');
    if (!/^\d{6}$/.test(supplied)) return false;
    const now = Date.now();
    for (const offset of [-30000, 0, 30000]) {
      const expected = totp(secret, now + offset);
      if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(supplied))) return true;
    }
    return false;
  }

  async function currentSettings() {
    return Security.findOne({ key: 'main' }).lean();
  }

  async function isEnabled() {
    const row = await currentSettings();
    return Boolean(row && row.enabled && row.secretEncrypted);
  }

  async function verify(code) {
    const row = await currentSettings();
    if (!row || !row.enabled || !row.secretEncrypted) return false;
    return verifyTotp(decryptSecret(row.secretEncrypted), code);
  }

  async function recordLogin(req, username) {
    try {
      const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
      const ip = (forwarded || req.ip || req.socket?.remoteAddress || '').slice(0, 80);
      const userAgent = String(req.headers['user-agent'] || '').slice(0, 300);
      await LoginHistory.create({ username: String(username || 'Main Admin').slice(0, 80), ip, userAgent, createdAt: new Date() });
    } catch (error) {
      console.error('Main Admin login history:', error.message);
    }
  }

  app.get('/api/main-admin/control-center/security/2fa', auth, requireMain, async (req, res) => {
    try {
      const row = await currentSettings();
      res.set('Cache-Control', 'no-store');
      return res.json({ success: true, enabled: Boolean(row?.enabled), setupPending: Boolean(row?.pendingSecretEncrypted) });
    } catch (error) {
      console.error('Main Admin 2FA status:', error.message);
      return res.status(500).json({ success: false, message: 'Unable to load 2FA status' });
    }
  });

  app.post('/api/main-admin/control-center/security/2fa/setup', auth, requireMain, async (req, res) => {
    try {
      encryptionKey();
      const row = await currentSettings();
      if (row?.enabled) return res.status(409).json({ success: false, message: 'Two-factor authentication is already enabled' });
      const secret = base32Encode(crypto.randomBytes(20));
      await Security.findOneAndUpdate(
        { key: 'main' },
        { $set: { pendingSecretEncrypted: encryptSecret(secret), updatedAt: new Date() }, $setOnInsert: { key: 'main', enabled: false } },
        { upsert: true, new: true }
      );
      const label = encodeURIComponent('Sweet Main Admin');
      const issuer = encodeURIComponent('Sweet Platform');
      const otpauthUrl = 'otpauth://totp/' + issuer + ':' + label + '?secret=' + secret + '&issuer=' + issuer + '&algorithm=SHA1&digits=6&period=30';
      res.set('Cache-Control', 'no-store');
      return res.json({ success: true, secret, otpauthUrl, message: 'Add this secret to an authenticator app, then verify a code to enable 2FA.' });
    } catch (error) {
      const status = error.code === 'WEAK_JWT_SECRET' ? 503 : 500;
      console.error('Main Admin 2FA setup:', error.message);
      return res.status(status).json({ success: false, message: error.message || 'Unable to start 2FA setup' });
    }
  });

  app.post('/api/main-admin/control-center/security/2fa/enable', auth, requireMain, async (req, res) => {
    try {
      const row = await currentSettings();
      if (!row?.pendingSecretEncrypted) return res.status(409).json({ success: false, message: 'Start 2FA setup first' });
      const secret = decryptSecret(row.pendingSecretEncrypted);
      if (!verifyTotp(secret, req.body?.code)) return res.status(400).json({ success: false, message: 'Invalid authenticator code' });
      await Security.updateOne({ key: 'main' }, { $set: { enabled: true, secretEncrypted: row.pendingSecretEncrypted, pendingSecretEncrypted: '', updatedAt: new Date() } });
      await audit(req.admin, 'MAIN_ADMIN_2FA_ENABLED', 'Enabled Main Admin two-factor authentication');
      return res.json({ success: true, enabled: true, message: 'Two-factor authentication enabled' });
    } catch (error) {
      console.error('Enable Main Admin 2FA:', error.message);
      return res.status(500).json({ success: false, message: 'Unable to enable 2FA' });
    }
  });

  app.post('/api/main-admin/control-center/security/2fa/disable', auth, requireMain, async (req, res) => {
    try {
      const row = await currentSettings();
      if (!row?.enabled || !row.secretEncrypted) return res.status(409).json({ success: false, message: 'Two-factor authentication is not enabled' });
      if (!verifyTotp(decryptSecret(row.secretEncrypted), req.body?.code))
        return res.status(400).json({ success: false, message: 'Invalid authenticator code' });
      await Security.updateOne({ key: 'main' }, { $set: { enabled: false, secretEncrypted: '', pendingSecretEncrypted: '', updatedAt: new Date() } });
      await audit(req.admin, 'MAIN_ADMIN_2FA_DISABLED', 'Disabled Main Admin two-factor authentication');
      return res.json({ success: true, enabled: false, message: 'Two-factor authentication disabled' });
    } catch (error) {
      console.error('Disable Main Admin 2FA:', error.message);
      return res.status(500).json({ success: false, message: 'Unable to disable 2FA' });
    }
  });

  app.get('/api/main-admin/control-center/login-history', auth, requireMain, async (req, res) => {
    try {
      const limit = Math.min(100, Math.max(1, Number.parseInt(req.query.limit, 10) || 50));
      const rows = await LoginHistory.find({}).sort({ createdAt: -1 }).limit(limit).lean();
      res.set('Cache-Control', 'no-store');
      return res.json({ success: true, logins: rows.map(row => ({
        id: String(row._id), username: String(row.username || 'Main Admin'),
        ip: String(row.ip || 'Not recorded'), userAgent: String(row.userAgent || 'Not recorded'),
        createdAt: row.createdAt || null
      })) });
    } catch (error) {
      console.error('Main Admin login history list:', error.message);
      return res.status(500).json({ success: false, message: 'Unable to load Main Admin login history' });
    }
  });

  return { isEnabled, verify, recordLogin };
};
