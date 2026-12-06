const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');
const crypto = require('crypto');

const app = express();

app.use(cors({ origin: true }));
app.use(express.json({ limit: '14mb' }));
app.use(express.static('public', { setHeaders: (res) => { res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate'); res.setHeader('Pragma', 'no-cache'); res.setHeader('Expires', '0'); } }));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'CHANGE_THIS_JWT_SECRET';
const MONGO_URL = process.env.MONGO_URL;
const ADMIN_USERNAME = String(process.env.ADMIN_USERNAME || 'admin').trim();
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '');

if (!MONGO_URL) {
  console.error('ERROR: MONGO_URL is not set.');
  process.exit(1);
}
if (!ADMIN_PASSWORD) {
  console.error('ERROR: ADMIN_PASSWORD is not set.');
  process.exit(1);
}

function cleanUser(user) {
  if (!user) return null;
  const data = user.toObject ? user.toObject() : { ...user };
  delete data.passwordHash;
  delete data.vipChannelPinHash;
  return data;
}

const userSchema = new mongoose.Schema({
  username: String,
  email: { type: String, default: '' },
  phone: { type: String, default: '' },
  passwordHash: String,
  role: String,
  balance: { type: Number, default: 0 },
  frozenAmount: { type: Number, default: 0 },
  creditPoints: { type: Number, default: 0 },
  creditScore: { type: Number, default: 100 },
  vipLevel: { type: Number, default: 0, min: 0, max: 3 },
  currency: { type: String, default: 'USDT' },
  totalProfit: { type: Number, default: 0 },
  vipChannelProfitRate: { type: Number, default: null, min: 0, max: 100 },
  referralCode: String,
  referredBy: String,
  avatarUrl: { type: String, default: '' },
  createdAt: { type: Date, default: Date.now }
}, { collection: 'users', strict: false });

const productSchema = new mongoose.Schema({
  name: String,
  category: String,
  price: Number,
  profitRate: Number,
  requiredVip: { type: Number, default: 0 },
  balanceGuardEnabled: { type: Boolean, default: false },
  specialTask: { type: Boolean, default: false },
  specialTaskNumber: { type: Number, default: 0 },
  specialRequiredAmount: { type: Number, default: 0 },
  specialCommissionMultiplier: { type: Number, default: 1 },
  active: { type: Boolean, default: true }
}, { collection: 'products', strict: false });

const txSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  type: String,
  amount: Number,
  status: String,
  note: String,
  createdAt: { type: Date, default: Date.now }
}, { collection: 'transactions', strict: false });

const msgSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  subject: { type: String, default: 'Customer Service' },
  sender: String,
  text: String,
  image: { type: String, default: '' },
  read: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
}, { collection: 'messages', strict: false });

const auditSchema = new mongoose.Schema({
  adminId: mongoose.Schema.Types.ObjectId,
  action: String,
  targetUserId: mongoose.Schema.Types.ObjectId,
  targetTransactionId: mongoose.Schema.Types.ObjectId,
  details: String,
  createdAt: { type: Date, default: Date.now }
}, { collection: 'admin_audits', strict: false });

const User = mongoose.model('AdminUser', userSchema);
const Product = mongoose.model('AdminProduct', productSchema);
const Transaction = mongoose.model('AdminTransaction', txSchema);
const Message = mongoose.model('AdminMessage', msgSchema, 'messages');
const Audit = mongoose.model('AdminAudit', auditSchema);
const AdminActivity = mongoose.model('AdminActivity', new mongoose.Schema({
  eventType:String,userId:mongoose.Schema.Types.ObjectId,username:String,email:String,phone:String,
  ip:String,device:String,ownerAdminId:String,createdAt:Date
},{collection:'admin_activity',strict:false}));
const adminAccountSchema = new mongoose.Schema({
  username: { type: String, unique: true, index: true, trim: true },
  passwordHash: { type: String, required: true },
  role: { type: String, default: 'admin' },
  adminType: { type: String, enum: ['second_admin'], default: 'second_admin' },
  active: { type: Boolean, default: true },
  createdAt: { type: Date, default: Date.now }
}, { collection: 'admin_accounts', strict: false });

const adminInviteCodeSchema = new mongoose.Schema({
  code: { type: String, unique: true, index: true, trim: true },
  ownerAdminId: { type: String, index: true },
  ownerAdminUsername: { type: String, default: '' },
  active: { type: Boolean, default: true },
  usedBy: { type: mongoose.Schema.Types.ObjectId, default: null },
  usedAt: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now }
}, { collection: 'invite_codes', strict: false });

const platformSettingSchema = new mongoose.Schema({
  key: { type: String, unique: true, index: true },
  value: { type: mongoose.Schema.Types.Mixed, default: null },
  updatedAt: { type: Date, default: Date.now }
}, { collection: 'platform_settings', strict: false });
const PlatformSetting = mongoose.model('AdminPlatformSetting', platformSettingSchema);
const vipChannelMediaSchema = new mongoose.Schema({
  type: { type: String, enum: ['banner','entry','gallery','hot','video'], required: true, index: true },
  title: { type: String, default: '', maxlength: 120 },
  caption: { type: String, default: '', maxlength: 240 },
  image: { type: String, default: '' },
  videoUrl: { type: String, default: '' },
  sortOrder: { type: Number, default: 0, min: 0, max: 9999 },
  active: { type: Boolean, default: true, index: true },
  ownerVipAdminId: { type: String, default: null, index: true },
  ownerVipAdminUsername: { type: String, default: '' },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
}, { collection: 'vip_channel_media', strict: false });
const VipChannelMedia = mongoose.model('AdminVipChannelMedia', vipChannelMediaSchema);

const AdminAccount = mongoose.model('AdminAccount', adminAccountSchema);
const AdminInviteCode = mongoose.model('AdminInviteCode', adminInviteCodeSchema);

const vipChannelAdminSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, index: true, trim: true },
  passwordHash: { type: String, required: true, select: false },
  active: { type: Boolean, default: true, index: true },
  profitRate: { type: Number, default: 3, enum: [3, 6, 9, 12, 25] },
  minActivationUSDT: { type: Number, default: 1, min: 0.01 },
  maxActivationUSDT: { type: Number, default: 100000, min: 0.01 },
  supportTelegramUrl: { type: String, default: '' },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
}, { collection: 'vip_channel_admins', strict: false });
const VipChannelAdmin = mongoose.model('AdminVipChannelAdmin', vipChannelAdminSchema);

const vipChannelInviteCodeSchema = new mongoose.Schema({
  code: { type: String, required: true, unique: true, index: true, trim: true, uppercase: true },
  ownerVipAdminId: { type: String, required: true, index: true },
  ownerVipAdminUsername: { type: String, default: '' },
  active: { type: Boolean, default: true, index: true },
  useCount: { type: Number, default: 0, min: 0 },
  createdAt: { type: Date, default: Date.now },
  revokedAt: { type: Date, default: null }
}, { collection: 'vip_channel_invite_codes', strict: false });
const VipChannelInviteCode = mongoose.model('AdminVipChannelInviteCode', vipChannelInviteCodeSchema);

const vipChannelActivationSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  orderNumber: String,
  amountUSDT: Number,
  profitUSDT: Number,
  profitRate: Number,
  status: String,
  startedAt: Date,
  completesAt: Date,
  completedAt: Date
}, { collection: 'vip_channel_activations', strict: false });
const VipChannelActivation = mongoose.model('AdminVipChannelActivation', vipChannelActivationSchema);


const taskProgressSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, unique: true },
  productIds: [mongoose.Schema.Types.ObjectId],
  completedIds: [mongoose.Schema.Types.ObjectId],
  startedAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
}, { collection: 'taskprogresses', strict: false });
const TaskProgress = mongoose.model('AdminTaskProgress', taskProgressSchema);

function tokenFor(admin) {
  return jwt.sign(
    {
      id: String(admin.id),
      username: admin.username,
      role: 'admin',
      adminType: admin.adminType || 'superadmin'
    },
    JWT_SECRET,
    { expiresIn: '12h' }
  );
}

function hashPassword(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString('hex');
    crypto.scrypt(String(password), salt, 64, (err, derivedKey) => {
      if (err) return reject(err);
      resolve(`scrypt$${salt}$${derivedKey.toString('hex')}`);
    });
  });
}

function verifyPassword(password, stored) {
  return new Promise((resolve, reject) => {
    const parts = String(stored || '').split('
function isSuperAdmin(req) {
  return req.admin?.adminType === 'superadmin';
}

function scopedUserFilter(req) {
  if (isSuperAdmin(req)) return { role: 'user' };
  return { role: 'user', ownerAdminId: String(req.admin.id) };
}

async function findScopedUser(req, id) {
  if (!mongoose.isValidObjectId(id)) return null;
  return User.findOne({ ...scopedUserFilter(req), _id: id });
}

async function getScopedUserIds(req) {
  if (isSuperAdmin(req)) return null;
  const ids = await User.find(scopedUserFilter(req)).select('_id').lean();
  return ids.map(x => x._id);
}

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'Admin login required' });
  }
  try {
    req.admin = jwt.verify(header.slice(7), JWT_SECRET);
    if (req.admin.role !== 'admin') throw new Error('Admin access required');
    if (!req.admin.adminType) {
      req.admin.adminType = req.admin.id === '000000000000000000000000' ? 'superadmin' : 'second_admin';
    }
    next();
  } catch {
    return res.status(401).json({ success: false, message: 'Invalid or expired admin token' });
  }
}

async function vipChannelAdminAuth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) return res.status(401).json({ success: false, message: 'VIP Channel Admin login required' });
    const payload = jwt.verify(header.slice(7), JWT_SECRET);
    if (payload.role !== 'vip_channel_admin' || payload.adminType !== 'vip_channel_admin') throw new Error('Invalid VIP admin token');
    const account = await VipChannelAdmin.findOne({ _id: payload.id, active: true }).select('+passwordHash').lean();
    if (!account) return res.status(403).json({ success: false, message: 'VIP Channel Admin account is inactive' });
    req.vipChannelAdmin = { id: String(account._id), username: account.username, profitRate: account.profitRate, minActivationUSDT: account.minActivationUSDT, maxActivationUSDT: account.maxActivationUSDT, supportTelegramUrl: account.supportTelegramUrl || '' };
    next();
  } catch {
    return res.status(401).json({ success: false, message: 'Invalid or expired VIP Channel Admin session' });
  }
}


function normalizeTelegramSupportUrl(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  if (/^@[A-Za-z0-9_]{5,32}$/.test(raw)) return 'https://t.me/' + raw.slice(1);
  let parsed;
  try { parsed = new URL(/^https?:\/\//i.test(raw) ? raw : 'https://' + raw); }
  catch { throw new Error('Enter a valid Telegram username or https://t.me link'); }
  if (!['t.me', 'www.t.me', 'telegram.me', 'www.telegram.me'].includes(parsed.hostname.toLowerCase()) ||
      parsed.protocol !== 'https:' || parsed.username || parsed.password ||
      !/^\/(?:\+)?[A-Za-z0-9_.-]{5,100}\/?$/.test(parsed.pathname) ||
      parsed.search || parsed.hash) {
    throw new Error('Use a Telegram username (@name) or a public https://t.me/name link');
  }
  return 'https://t.me/' + parsed.pathname.replace(/^\/+|\/+$/g, '');
}

function makeVipChannelInviteCode() {
  return 'VIP-' + crypto.randomBytes(6).toString('hex').toUpperCase();
}

async function audit(admin, action, details, extra = {}) {
  try {
    await Audit.create({
      adminId: mongoose.isValidObjectId(admin.id) ? admin.id : undefined,
      action,
      details,
      targetUserId: extra.targetUserId,
      targetTransactionId: extra.targetTransactionId
    });
  } catch (error) {
    console.error('Audit error:', error.message);
  }
}


const announcementSchema = new mongoose.Schema({
  title: { type: String, default: '' },
  text: { type: String, default: '' },
  image: { type: String, default: '' },
  audience: { type: String, enum: ['all', 'selected'], default: 'all' },
  recipientIds: [{ type: mongoose.Schema.Types.ObjectId }],
  dismissedBy: [{ type: mongoose.Schema.Types.ObjectId }],
  active: { type: Boolean, default: true },
  createdBy: { type: String, default: '' },
  createdAt: { type: Date, default: Date.now }
}, { collection: 'announcements', strict: false });
const Announcement = mongoose.model('AdminAnnouncement', announcementSchema);

app.get('/api/admin/announcements', auth, async (req, res) => {
  try {
    const filter = {};
    if (!isSuperAdmin(req)) {
      const ids = await getScopedUserIds(req);
      filter.$or = [
        { audience: 'all', createdBy: req.admin.username },
        { audience: 'selected', recipientIds: { $in: ids || [] } }
      ];
    }
    const announcements = await Announcement.find(filter).sort({ createdAt: -1 }).limit(300).lean();
    res.json({ success: true, announcements });
  } catch (error) {
    console.error('List announcements:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Failed to load announcements' });
  }
});

app.post('/api/admin/announcements', auth, async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const text = String(req.body?.text || '').trim();
    const image = String(req.body?.image || '').trim();
    const requestedAudience = String(req.body?.audience || 'all').toLowerCase();
    const suppliedIds = Array.isArray(req.body?.recipientIds) ? req.body.recipientIds.map(String) : [];
    if (!title && !text && !image)
      return res.status(400).json({ success: false, message: 'Add announcement text or an image' });
    if (title.length > 120 || text.length > 5000)
      return res.status(400).json({ success: false, message: 'Announcement text is too long' });
    if (image && (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(image) || image.length > 14000000))
      return res.status(400).json({ success: false, message: 'Image must be PNG, JPG, WEBP or GIF and no larger than 10 MB' });
    if (!['all', 'selected'].includes(requestedAudience))
      return res.status(400).json({ success: false, message: 'Invalid announcement audience' });

    let audience = requestedAudience;
    let recipientIds = [];
    if (isSuperAdmin(req)) {
      if (audience === 'selected') {
        if (!suppliedIds.length) return res.status(400).json({ success: false, message: 'Select at least one user' });
        const validUsers = await User.find({ role: 'user', _id: { $in: suppliedIds.filter(mongoose.isValidObjectId) } }).select('_id').lean();
        recipientIds = validUsers.map(user => user._id);
        if (recipientIds.length !== new Set(suppliedIds).size)
          return res.status(400).json({ success: false, message: 'One or more selected users are invalid' });
      }
    } else {
      const scopedIds = await getScopedUserIds(req) || [];
      const scopeSet = new Set(scopedIds.map(id => String(id)));
      if (audience === 'all') {
        audience = 'selected';
        recipientIds = scopedIds;
        if (!recipientIds.length) return res.status(400).json({ success: false, message: 'No users are assigned to this admin' });
      } else {
        if (!suppliedIds.length || suppliedIds.some(id => !mongoose.isValidObjectId(id) || !scopeSet.has(id)))
          return res.status(403).json({ success: false, message: 'Selected users must belong to your invite-code user list' });
        recipientIds = suppliedIds;
      }
    }

    const announcement = await Announcement.create({
      title, text, image, audience, recipientIds,
      active: true, createdBy: String(req.admin.username || req.admin.id)
    });
    await audit(req.admin, 'ANNOUNCEMENT_CREATE',
      'Created announcement for ' + (audience === 'all' ? 'all users' : recipientIds.length + ' selected users'));
    res.status(201).json({ success: true, announcement });
  } catch (error) {
    console.error('Create announcement:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Failed to send announcement' });
  }
});

app.patch('/api/admin/announcements/:id/status', auth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid announcement id' });
    if (typeof req.body?.active !== 'boolean') return res.status(400).json({ success: false, message: 'Active status must be true or false' });
    const announcement = await Announcement.findById(req.params.id);
    if (!announcement) return res.status(404).json({ success: false, message: 'Announcement not found' });
    if (!isSuperAdmin(req)) {
      const ids = await getScopedUserIds(req) || [];
      const allowed = announcement.createdBy === req.admin.username ||
        (announcement.audience === 'selected' && announcement.recipientIds.some(id => ids.some(own => String(own) === String(id))));
      if (!allowed) return res.status(403).json({ success: false, message: 'You cannot change this announcement' });
    }
    announcement.active = req.body.active;
    await announcement.save();
    await audit(req.admin, req.body.active ? 'ANNOUNCEMENT_ENABLE' : 'ANNOUNCEMENT_DISABLE', (req.body.active ? 'Enabled' : 'Disabled') + ' announcement ' + String(announcement._id));
    res.json({ success: true, announcement });
  } catch (error) {
    console.error('Update announcement status:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Failed to update announcement status' });
  }
});

app.delete('/api/admin/announcements/:id', auth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({ success: false, message: 'Invalid announcement id' });
    const announcement = await Announcement.findById(req.params.id);
    if (!announcement) return res.status(404).json({ success: false, message: 'Announcement not found' });
    if (!isSuperAdmin(req)) {
      const ids = await getScopedUserIds(req) || [];
      const allowed = announcement.createdBy === req.admin.username ||
        (announcement.audience === 'selected' && announcement.recipientIds.some(id => ids.some(own => String(own) === String(id))));
      if (!allowed) return res.status(403).json({ success: false, message: 'You cannot delete this announcement' });
    }
    await Announcement.deleteOne({ _id: announcement._id });
    await audit(req.admin, 'ANNOUNCEMENT_DELETE', 'Deleted announcement ' + String(announcement._id));
    res.json({ success: true, message: 'Announcement deleted' });
  } catch (error) {
    console.error('Delete announcement:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Failed to delete announcement' });
  }
});

app.get('/health', (req, res) => {
  res.status(200).json({ success: true, status: 'ok' });
});

app.get('/', (req, res) => {
  res.json({ success: true, service: 'Sweet Admin Server', status: 'online' });
});

app.post('/api/vip-channel-admin/login', async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    if (!username || !password) return res.status(400).json({ success: false, message: 'Username and password are required' });
    const account = await VipChannelAdmin.findOne({ username, active: true }).select('+passwordHash');
    if (!account || !(await verifyPassword(password, account.passwordHash)))
      return res.status(401).json({ success: false, message: 'Invalid VIP Channel Admin username or password' });
    const token = jwt.sign({ id: String(account._id), username: account.username, role: 'vip_channel_admin', adminType: 'vip_channel_admin' }, JWT_SECRET, { expiresIn: '12h' });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, token, admin: { id: String(account._id), username: account.username, adminType: 'vip_channel_admin' } });
  } catch (error) {
    console.error('VIP Channel Admin login:', error.message);
    return res.status(500).json({ success: false, message: 'VIP Channel Admin login failed' });
  }
});

app.get('/api/vip-channel-admin/me', vipChannelAdminAuth, async (req, res) => {
  try {
    const invite = await VipChannelInviteCode.findOne({ ownerVipAdminId: req.vipChannelAdmin.id, active: true }).sort({ createdAt: -1 }).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, admin: req.vipChannelAdmin, inviteCode: invite?.code || '', supportTelegramUrl: req.vipChannelAdmin.supportTelegramUrl || '' });
  } catch (error) {
    console.error('VIP Admin profile:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel Admin profile' });
  }
});


app.patch('/api/vip-channel-admin/profile', vipChannelAdminAuth, async (req, res) => {
  try {
    const supportTelegramUrl = normalizeTelegramSupportUrl(req.body?.supportTelegramUrl);
    const account = await VipChannelAdmin.findOneAndUpdate(
      { _id: req.vipChannelAdmin.id, active: true },
      { $set: { supportTelegramUrl, updatedAt: new Date() } },
      { new: true }
    ).select('username supportTelegramUrl profitRate minActivationUSDT maxActivationUSDT');
    if (!account) return res.status(404).json({ success: false, message: 'VIP Channel Admin account not found' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_SUPPORT_UPDATE', 'Updated VIP Channel customer service Telegram contact');
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, supportTelegramUrl: account.supportTelegramUrl || '', message: 'Customer service contact saved' });
  } catch (error) {
    res.status(400).json({ success: false, message: error.message || 'Unable to save customer service contact' });
  }
});


app.get('/api/vip-channel-admin/deposit-addresses', vipChannelAdminAuth, async (req,res)=>{
  try{const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
    const bridge=String(process.env.BACKEND_BRIDGE_SECRET||'');if(bridge)headers['x-deposit-settings-key']=bridge;
    const r=await fetch(BACKEND_URL+'/api/public/vip-channel/deposit-addresses',{headers});const d=await r.json().catch(()=>({}));
    if(!r.ok)return res.status(r.status).json(d);res.set('Cache-Control','no-store');res.json(d);
  }catch(e){res.status(502).json({success:false,message:'VIP backend unavailable'});}
});
app.put('/api/vip-channel-admin/deposit-addresses', vipChannelAdminAuth, async (req,res)=>{
  try{const addresses={};for(const k of ['USDT-TRC20','USDT-ERC20','ETH-ERC20','BTC-BTC']){const v=String(req.body?.[k]||'').trim();if(!v||v.length>180)return res.status(400).json({success:false,message:'Enter all four valid deposit addresses.'});addresses[k]=v;}
    const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
    const bridge=String(process.env.BACKEND_BRIDGE_SECRET||'');if(bridge)headers['x-deposit-settings-key']=bridge;
    const r=await fetch(BACKEND_URL+'/api/internal/vip-channel/deposit-addresses',{method:'PUT',headers,body:JSON.stringify(addresses)});const d=await r.json().catch(()=>({}));
    if(!r.ok)return res.status(r.status).json(d);await audit({id:req.vipChannelAdmin.id,username:req.vipChannelAdmin.username},'VIP_CHANNEL_DEPOSIT_ADDRESSES_UPDATE','Updated VIP Channel crypto deposit addresses');
    res.set('Cache-Control','no-store');res.json(d);
  }catch(e){console.error('VIP deposit addresses save:',e.message);res.status(502).json({success:false,message:'Unable to save VIP Channel deposit addresses'});}
});
app.patch('/api/vip-channel-admin/users/:id/bank-accounts', vipChannelAdminAuth, async(req,res)=>{
  try{if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:'Invalid user id'});
    const bankName=String(req.body?.bankName||'').trim(),accountName=String(req.body?.accountName||'').trim(),accountNumber=String(req.body?.accountNumber||'').trim(),additionalDetails=String(req.body?.additionalDetails||'').trim();
    if(!bankName||!accountName||!accountNumber)return res.status(400).json({success:false,message:'Bank name, account name and account number are required'});
    if(bankName.length>100||accountName.length>120||accountNumber.length>80||additionalDetails.length>500)return res.status(400).json({success:false,message:'Bank information is too long'});
    const user=await User.findOne({_id:req.params.id,role:'user',vipChannelOwnerAdminId:req.vipChannelAdmin.id});
    if(!user)return res.status(404).json({success:false,message:'User not found in your VIP Channel account'});
    user.bankAccounts=Array.isArray(user.bankAccounts)?user.bankAccounts:[];const accountId=String(req.body?.accountId||''),account=accountId?user.bankAccounts.find(a=>String(a._id||a.id)===accountId):null;
    if(accountId&&!account)return res.status(404).json({success:false,message:'Bank account not found'});
    if(account){account.bankName=bankName;account.accountName=accountName;account.accountNumber=accountNumber;account.additionalDetails=additionalDetails;}
    else user.bankAccounts.push({_id:new mongoose.Types.ObjectId(),bankName,accountName,accountNumber,additionalDetails,createdAt:new Date()});
    user.markModified('bankAccounts');await user.save();const bankAccounts=user.bankAccounts.map(a=>({id:a._id||a.id,bankName:a.bankName,accountName:a.accountName,accountNumber:a.accountNumber,additionalDetails:a.additionalDetails||'',createdAt:a.createdAt}));
    await audit({id:req.vipChannelAdmin.id,username:req.vipChannelAdmin.username},'VIP_CHANNEL_USER_BANK_UPDATE','Updated bank information for VIP user '+user.username,{targetUserId:user._id});
    res.set('Cache-Control','no-store');res.json({success:true,bankAccounts});
  }catch(e){console.error('VIP user bank update:',e.message);res.status(500).json({success:false,message:'Unable to update VIP user bank information'});}
});

app.post('/api/vip-channel-admin/users/:id/password', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const newPassword = String(req.body?.newPassword || '');
    if (newPassword.length < 6 || newPassword.length > 128) return res.status(400).json({ success: false, message: 'Login password must be 6 to 128 characters' });
    const filter = { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
    const target = await User.findOne(filter).select('_id username');
    if (!target) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const passwordHash = hashPlatformUserPassword(newPassword);
    const result = await User.updateOne(filter, { $set: { passwordHash } });
    if (!result.modifiedCount) return res.status(409).json({ success: false, message: 'Login password was not changed. Please retry.' });
    const saved = await User.findOne(filter).select('passwordHash');
    if (!saved || !verifyPlatformUserPassword(newPassword, saved.passwordHash)) return res.status(500).json({ success: false, message: 'New login password could not be verified in the database' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_USER_LOGIN_PASSWORD_RESET', 'Changed login password for VIP user ' + target.username, { targetUserId: target._id });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, passwordChanged: true, message: 'VIP user login password changed successfully' });
  } catch (error) {
    console.error('VIP user login password change:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to change VIP user login password' });
  }
});

app.post('/api/vip-channel-admin/users/:id/withdrawal-password', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const newPassword = String(req.body?.newPassword || '');
    if (newPassword.length < 6 || newPassword.length > 128) return res.status(400).json({ success: false, message: 'Withdrawal password must be 6 to 128 characters' });
    const filter = { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
    const target = await User.findOne(filter).select('_id username');
    if (!target) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const withdrawalPasswordHash = hashPlatformUserPassword(newPassword);
    const result = await User.updateOne(filter, { $set: { withdrawalPasswordHash } });
    if (!result.modifiedCount) return res.status(409).json({ success: false, message: 'Withdrawal password was not changed. Please retry.' });
    const saved = await User.findOne(filter).select('withdrawalPasswordHash');
    if (!saved || !verifyPlatformUserPassword(newPassword, saved.withdrawalPasswordHash)) return res.status(500).json({ success: false, message: 'New withdrawal password could not be verified in the database' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_USER_WITHDRAWAL_PASSWORD_RESET', 'Changed withdrawal password for VIP user ' + target.username, { targetUserId: target._id });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, passwordChanged: true, message: 'VIP user withdrawal password changed successfully' });
  } catch (error) {
    console.error('VIP user withdrawal password change:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to change VIP user withdrawal password' });
  }
});

app.get('/api/vip-channel-admin/users', vipChannelAdminAuth, async (req, res) => {
  try {
    const users = await User.find({ role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id })
       .select('username email phone currency balances balance frozenAmount totalProfit creditPoints vipLevel vipChannelProfitRate vipChannelSuspended bankAccounts createdAt')
      .sort({ createdAt: -1 }).limit(1000).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, users });
  } catch (error) {
    console.error('VIP Admin users:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load your VIP Channel users' });
  }
});

app.get('/api/vip-channel-admin/chat/:userId', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.userId))
      return res.status(400).json({ success: false, message: 'Invalid user id' });
    const user = await User.findOne({
      _id: req.params.userId,
      role: 'user',
      vipChannelOwnerAdminId: req.vipChannelAdmin.id
    }).select('_id username email phone').lean();
    if (!user) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const messages = await Message.find({
      userId: user._id,
      $or: [{ subject: 'Customer Service' }, { sender: 'admin' }, { sender: 'user' }]
    }).sort({ createdAt: 1 }).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, user, messages });
  } catch (error) {
    console.error('VIP Channel chat load:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load customer service chat' });
  }
});

app.post('/api/vip-channel-admin/chat/:userId/reply', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.userId))
      return res.status(400).json({ success: false, message: 'Invalid user id' });
    const text = String(req.body?.text || '').trim();
    if (!text) return res.status(400).json({ success: false, message: 'Reply is required' });
    if (text.length > 2000) return res.status(400).json({ success: false, message: 'Reply is too long' });
    const user = await User.findOne({
      _id: req.params.userId,
      role: 'user',
      vipChannelOwnerAdminId: req.vipChannelAdmin.id
    }).select('_id username').lean();
    if (!user) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const message = await Message.create({
      userId: user._id,
      subject: 'Customer Service',
      sender: 'admin',
      text,
      read: false,
      createdAt: new Date()
    });
    await audit(
      { id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username },
      'VIP_CHANNEL_CHAT_REPLY',
      'Customer Service reply sent to ' + String(user.username || user._id),
      { targetUserId: user._id }
    );
    res.status(201).json({ success: true, message });
  } catch (error) {
    console.error('VIP Channel chat reply:', error.message);
    res.status(500).json({ success: false, message: 'Unable to send customer service reply' });
  }
});

app.get('/api/vip-channel-admin/activations', vipChannelAdminAuth, async (req, res) => {
  try {
    const users = await User.find({ role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id }).select('_id username').lean();
    const ids = users.map(user => user._id);
    const activations = ids.length ? await VipChannelActivation.find({ userId: { $in: ids } }).sort({ startedAt: -1 }).limit(2000).lean() : [];
    const names = new Map(users.map(user => [String(user._id), user.username]));
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, activations: activations.map(item => ({ ...item, username: names.get(String(item.userId)) || '' })) });
  } catch (error) {
    console.error('VIP Admin activations:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel activation records' });
  }
});

app.get('/api/vip-channel-admin/media', vipChannelAdminAuth, async (req, res) => {
  try {
    const items = await VipChannelMedia.find({ ownerVipAdminId: req.vipChannelAdmin.id }).sort({ type: 1, sortOrder: 1, createdAt: -1 }).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, items });
  } catch (error) {
    console.error('VIP Admin media list:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load your VIP Channel content' });
  }
});

app.post('/api/vip-channel-admin/media', vipChannelAdminAuth, async (req, res) => {
  try {
    const type = String(req.body?.type || '');
    const title = String(req.body?.title || '').trim();
    const caption = String(req.body?.caption || '').trim();
    const image = String(req.body?.image || '').trim();
    let videoUrl = String(req.body?.videoUrl || '').trim();
    const iframeSrc = videoUrl.match(/<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/i);
    if (iframeSrc) videoUrl = iframeSrc[1].trim();
    const sortOrder = Number(req.body?.sortOrder || 0);
    if (!['banner', 'entry', 'gallery', 'hot', 'video'].includes(type)) return res.status(400).json({ success: false, message: 'Choose a valid content type' });
    if (title.length > 120 || caption.length > 240) return res.status(400).json({ success: false, message: 'Title or caption is too long' });
    if (type === 'video') {
      let parsedVideoUrl;
      try { parsedVideoUrl = new URL(videoUrl); } catch { return res.status(400).json({ success: false, message: 'Enter a valid HTTPS video URL or iframe embed code' }); }
      if (parsedVideoUrl.protocol !== 'https:' || !parsedVideoUrl.hostname || parsedVideoUrl.username || parsedVideoUrl.password || videoUrl.length > 2048)
        return res.status(400).json({ success: false, message: 'Enter a public HTTPS video URL or iframe embed code' });
      videoUrl = parsedVideoUrl.href;
    }
    if (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(image) || image.length > 12 * 1024 * 1024) return res.status(400).json({ success: false, message: 'Upload a cover image (PNG, JPG, WEBP or GIF) up to 9 MB' });
    if (!Number.isInteger(sortOrder) || sortOrder < 0 || sortOrder > 9999) return res.status(400).json({ success: false, message: 'Sort order must be between 0 and 9999' });
    const item = await VipChannelMedia.create({ type, title, caption, image, videoUrl: type === 'video' ? videoUrl : '', sortOrder, active: true, ownerVipAdminId: req.vipChannelAdmin.id, ownerVipAdminUsername: req.vipChannelAdmin.username });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_ADMIN_MEDIA_CREATE', 'Added VIP Channel ' + type + ' content: ' + title);
    res.status(201).json({ success: true, item });
  } catch (error) {
    console.error('VIP Admin media create:', error.message);
    res.status(500).json({ success: false, message: 'Unable to save VIP Channel content' });
  }
});

app.put('/api/vip-channel-admin/media/:id', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid content id' });
    const update = {};
    if (req.body?.type !== undefined) {
      const type = String(req.body.type);
      if (!['banner', 'entry', 'gallery', 'hot', 'video'].includes(type)) return res.status(400).json({ success: false, message: 'Choose a valid content type' });
      update.type = type;
    }
    if (req.body?.title !== undefined) {
      update.title = String(req.body.title || '').trim();
      if (update.title.length > 120) return res.status(400).json({ success: false, message: 'Title is too long' });
    }
    if (req.body?.caption !== undefined) {
      update.caption = String(req.body.caption || '').trim();
      if (update.caption.length > 240) return res.status(400).json({ success: false, message: 'Caption is too long' });
    }
    if (req.body?.videoUrl !== undefined) { const videoUrl = String(req.body.videoUrl || '').trim(); if (videoUrl && !/^https:\/\//i.test(videoUrl)) return res.status(400).json({ success: false, message: 'Video URL must use HTTPS' }); update.videoUrl = videoUrl; }
    if (req.body?.image !== undefined) {
      const image = String(req.body.image || '').trim();
      if (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(image) || image.length > 12 * 1024 * 1024)
        return res.status(400).json({ success: false, message: 'Upload a PNG, JPG, WEBP or GIF image up to 9 MB' });
      update.image = image;
    }
    if (req.body?.sortOrder !== undefined) {
      const sortOrder = Number(req.body.sortOrder);
      if (!Number.isInteger(sortOrder) || sortOrder < 0 || sortOrder > 9999) return res.status(400).json({ success: false, message: 'Sort order must be between 0 and 9999' });
      update.sortOrder = sortOrder;
    }
    if (req.body?.active !== undefined) update.active = req.body.active === true || String(req.body.active).toLowerCase() === 'true';
    update.updatedAt = new Date();
    const item = await VipChannelMedia.findOneAndUpdate({ _id: req.params.id, ownerVipAdminId: req.vipChannelAdmin.id }, { $set: update }, { new: true, runValidators: true });
    if (!item) return res.status(404).json({ success: false, message: 'VIP Channel content not found in your account' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_ADMIN_MEDIA_UPDATE', 'Updated VIP Channel content: ' + (item.title || String(item._id)));
    res.json({ success: true, item });
  } catch (error) {
    console.error('VIP Admin media update:', error.message);
    res.status(500).json({ success: false, message: 'Unable to update VIP Channel content' });
  }
});

app.delete('/api/vip-channel-admin/media/:id', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid content id' });
    const item = await VipChannelMedia.findOneAndDelete({ _id: req.params.id, ownerVipAdminId: req.vipChannelAdmin.id });
    if (!item) return res.status(404).json({ success: false, message: 'VIP Channel content not found in your account' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_ADMIN_MEDIA_DELETE', 'Deleted VIP Channel content: ' + (item.title || String(item._id)));
    res.json({ success: true, deleted: true });
  } catch (error) {
    console.error('VIP Admin media delete:', error.message);
    res.status(500).json({ success: false, message: 'Unable to delete VIP Channel content' });
  }
});

app.post('/api/main-admin/vip-channel/admins', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const profitRate = Number(req.body?.profitRate ?? 3);
    const minActivationUSDT = Number(req.body?.minActivationUSDT ?? 1);
    const maxActivationUSDT = Number(req.body?.maxActivationUSDT ?? 100000);
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) return res.status(400).json({ success: false, message: 'Username must be 3–32 characters and use letters, numbers, dot, dash or underscore' });
    if (password.length < 8 || password.length > 128) return res.status(400).json({ success: false, message: 'Password must be 8–128 characters' });
    if (![3, 6, 9, 12, 25].includes(profitRate)) return res.status(400).json({ success: false, message: 'Invalid activation profit rate' });
    if (!Number.isFinite(minActivationUSDT) || !Number.isFinite(maxActivationUSDT) || minActivationUSDT <= 0 || maxActivationUSDT < minActivationUSDT || maxActivationUSDT > 100000000)
      return res.status(400).json({ success: false, message: 'Invalid activation amount limits' });
    if (await VipChannelAdmin.exists({ username })) return res.status(409).json({ success: false, message: 'VIP Channel Admin username already exists' });
    const account = await VipChannelAdmin.create({ username, passwordHash: await hashPassword(password), active: true, profitRate, minActivationUSDT, maxActivationUSDT });
    let code = makeVipChannelInviteCode();
    while (await VipChannelInviteCode.exists({ code })) code = makeVipChannelInviteCode();
    const invite = await VipChannelInviteCode.create({ code, ownerVipAdminId: String(account._id), ownerVipAdminUsername: username, active: true });
    await audit(req.admin, 'VIP_CHANNEL_ADMIN_CREATE', 'Created VIP Channel Admin ' + username);
    res.status(201).json({ success: true, admin: { id: String(account._id), username, active: true, profitRate, minActivationUSDT, maxActivationUSDT, createdAt: account.createdAt }, inviteCode: invite.code });
  } catch (error) {
    console.error('Create VIP Channel Admin:', error.message);
    res.status(500).json({ success: false, message: 'Unable to create VIP Channel Admin' });
  }
});

app.get('/api/main-admin/vip-channel/admins', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    const [admins, codes, counts] = await Promise.all([
      VipChannelAdmin.find().select('username active profitRate minActivationUSDT maxActivationUSDT supportTelegramUrl createdAt').sort({ createdAt: -1 }).lean(),
      VipChannelInviteCode.find().sort({ createdAt: 1 }).lean(),
      User.aggregate([{ $match: { role: 'user', vipChannelOwnerAdminId: { $ne: null } } }, { $group: { _id: '$vipChannelOwnerAdminId', count: { $sum: 1 } } }])
    ]);
    const codeMap = new Map(codes.map(code => [String(code.ownerVipAdminId), code]));
    const countMap = new Map(counts.map(row => [String(row._id), row.count]));
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, admins: admins.map(item => ({ id: String(item._id), username: item.username, active: item.active !== false, profitRate: item.profitRate, minActivationUSDT: item.minActivationUSDT, maxActivationUSDT: item.maxActivationUSDT, supportTelegramUrl: item.supportTelegramUrl || '', userCount: countMap.get(String(item._id)) || 0, inviteCode: codeMap.get(String(item._id))?.code || '', inviteActive: codeMap.get(String(item._id))?.active === true, createdAt: item.createdAt })) });
  } catch (error) {
    console.error('List VIP Channel Admins:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel Admins' });
  }
});

app.patch('/api/main-admin/vip-channel/admins/:id', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid VIP Channel Admin id' });
    const account = await VipChannelAdmin.findById(req.params.id);
    if (!account) return res.status(404).json({ success: false, message: 'VIP Channel Admin not found' });
    if (typeof req.body?.active === 'boolean') account.active = req.body.active;
    if (req.body?.supportTelegramUrl !== undefined) account.supportTelegramUrl = normalizeTelegramSupportUrl(req.body.supportTelegramUrl);
    if (req.body?.password !== undefined) {
      const password = String(req.body.password);
      if (password.length < 8 || password.length > 128) return res.status(400).json({ success: false, message: 'Password must be 8–128 characters' });
      account.passwordHash = await hashPassword(password);
    }
    if (req.body?.profitRate !== undefined) {
      const rate = Number(req.body.profitRate);
      if (![3, 6, 9, 12, 25].includes(rate)) return res.status(400).json({ success: false, message: 'Invalid activation profit rate' });
      account.profitRate = rate;
    }
    if (req.body?.minActivationUSDT !== undefined) account.minActivationUSDT = Number(req.body.minActivationUSDT);
    if (req.body?.maxActivationUSDT !== undefined) account.maxActivationUSDT = Number(req.body.maxActivationUSDT);
    if (!Number.isFinite(account.minActivationUSDT) || !Number.isFinite(account.maxActivationUSDT) || account.minActivationUSDT <= 0 || account.maxActivationUSDT < account.minActivationUSDT || account.maxActivationUSDT > 100000000)
      return res.status(400).json({ success: false, message: 'Invalid activation amount limits' });
    account.updatedAt = new Date();
    await account.save();
    let inviteCode = '';
    if (req.body?.rotateInviteCode === true) {
      await VipChannelInviteCode.updateMany({ ownerVipAdminId: String(account._id), active: true }, { $set: { active: false, revokedAt: new Date() } });
      inviteCode = makeVipChannelInviteCode();
      while (await VipChannelInviteCode.exists({ code: inviteCode })) inviteCode = makeVipChannelInviteCode();
      await VipChannelInviteCode.create({ code: inviteCode, ownerVipAdminId: String(account._id), ownerVipAdminUsername: account.username, active: true });
    }
    await audit(req.admin, 'VIP_CHANNEL_ADMIN_UPDATE', 'Updated VIP Channel Admin ' + account.username);
    res.json({ success: true, admin: { id: String(account._id), username: account.username, active: account.active, profitRate: account.profitRate, minActivationUSDT: account.minActivationUSDT, maxActivationUSDT: account.maxActivationUSDT }, inviteCode });
  } catch (error) {
    console.error('Update VIP Channel Admin:', error.message);
    res.status(500).json({ success: false, message: 'Unable to update VIP Channel Admin' });
  }
});

app.get('/api/main-admin/vip-channel/users', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    const users = await User.find({ role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] }).select('username email phone currency balances balance totalProfit vipLevel vipChannelProfitRate vipChannelOwnerAdminId vipChannelOwnerAdminUsername vipChannelJoinedAt vipChannelSuspended createdAt').sort({ createdAt: -1 }).limit(5000).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, users });
  } catch (error) {
    console.error('Main Admin VIP Channel users:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel users' });
  }
});


async function applyVipChannelBalanceChange(req, res, targetUser, delta, actor) {
  try {
    const backendToken = jwt.sign(
      { id: String(actor.id), username: String(actor.username || 'VIP Admin'), role: 'admin', adminType: actor.adminType || 'vip_channel_admin', platformScope: 'vip-channel' },
      JWT_SECRET,
      { expiresIn: '2m' }
    );
    const adjustmentId = crypto.randomUUID();
    const requestStartedAt = new Date();
    const remote = await fetch(BACKEND_URL + '/api/admin/users/' + encodeURIComponent(String(targetUser._id)) + '/balance', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + backendToken },
      body: JSON.stringify({ amount: delta, currency: 'USDT', adjustmentId })
    });
    const raw = await remote.text();
    let result;
    try { result = JSON.parse(raw); } catch { result = { success: false, message: 'Platform backend returned an invalid response' }; }
    if (!remote.ok || result.success !== true) {
      return res.status(remote.status || 502).json({ success: false, message: result.message || 'Platform backend did not confirm the balance update' });
    }
    const amount = Number(result.amount ?? delta);
    const balance = Number(result.newBalance ?? result.balances?.USDT ?? result.user?.balances?.USDT ?? result.user?.balance ?? 0);
    let transactionId = result.transactionId || result.transaction?._id || null;
    if (!transactionId) {
      try {
        const existingLedger = await Transaction.findOne({
          userId: targetUser._id,
          type: amount > 0 ? 'admin_balance_add' : 'admin_balance_subtract',
          'details.adminId': String(actor.id || ''),
          'details.signedAmountUSDT': amount,
          createdAt: { $gte: requestStartedAt }
        }).sort({ createdAt: -1 }).lean();
        if (existingLedger) transactionId = String(existingLedger._id);
        if (!transactionId) {
          const ledger = await Transaction.create({
          userId: targetUser._id,
          type: amount > 0 ? 'admin_balance_add' : 'admin_balance_subtract',
          amount: Number(Math.abs(amount).toFixed(2)),
          currency: 'USDT',
          convertedAmountUSDT: Number(Math.abs(amount).toFixed(2)),
          status: 'approved',
          note: 'VIP Channel Admin balance ' + (amount > 0 ? 'add' : 'subtract') + ' by ' + String(actor.username || 'Admin'),
          details: {
            adminId: String(actor.id || ''),
            adminUsername: String(actor.username || 'Admin'),
            source: 'vip-channel-admin-balance-proxy',
            adjustmentId,
            signedAmountUSDT: amount,
            previousBalanceUSDT: Number(result.previousBalance ?? NaN),
            newBalanceUSDT: balance
          },
          reviewedAt: new Date(),
          createdAt: new Date()
        });
          transactionId = String(ledger._id);
        }
      } catch (ledgerError) {
        console.error('VIP Channel balance ledger write failed after confirmed balance update:', ledgerError.message);
      }
    }
    await audit({ id: actor.id, username: actor.username }, amount > 0 ? 'VIP_CHANNEL_BALANCE_ADD' : 'VIP_CHANNEL_BALANCE_SUBTRACT',
      (amount > 0 ? '+' : '') + amount.toFixed(2) + ' USDT for VIP Channel user ' + targetUser.username + '; new balance ' + balance.toFixed(2) + ' USDT',
      { targetUserId: targetUser._id });
    const message = transactionId ? 'User balance updated successfully' : 'Balance updated, but its transaction record could not be saved. Do not repeat the adjustment; contact support.';
    return res.json({ ...result, success: true, transactionId, message });
  } catch (error) {
    console.error('VIP Channel balance proxy:', error.message);
    return res.status(502).json({ success: false, message: 'Platform backend unavailable. Balance was not confirmed; check the account before retrying.' });
  }
}

app.post('/api/vip-channel-admin/users/:id/balance', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const amount = Number(req.body?.amount);
    if (!Number.isFinite(amount) || amount === 0 || Math.abs(amount) > 100000000) return res.status(400).json({ success: false, message: 'Enter a non-zero amount within the allowed limit' });
    const target = await User.findOne({ _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id }).select('_id username vipChannelOwnerAdminId').lean();
    if (!target) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    return applyVipChannelBalanceChange(req, res, target, Number(amount.toFixed(2)), req.vipChannelAdmin);
  } catch (error) {
    console.error('VIP Admin balance adjustment:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to update VIP Channel user balance' });
  }
});

app.post('/api/vip-channel-admin/users/:id/credit-points', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const amount = Number(req.body?.amount);
    if (!Number.isSafeInteger(amount) || amount === 0 || Math.abs(amount) > 1000000000)
      return res.status(400).json({ success: false, message: 'Enter a non-zero whole-number credit points amount' });
    const ownerFilter = { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
    const target = await User.findOne(ownerFilter).select('_id username').lean();
    if (!target) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const updated = await User.findOneAndUpdate(
      { ...ownerFilter, $expr: { $gte: [{ $add: [{ $ifNull: ['$creditPoints', 0] }, amount] }, 0] } },
      [{ $set: { creditPoints: { $add: [{ $ifNull: ['$creditPoints', 0] }, amount] } } }],
      { new: true, projection: { username: 1, creditPoints: 1 } }
    ).lean();
    if (!updated) return res.status(400).json({ success: false, message: 'Insufficient credit points. The balance cannot go below zero.' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username },
      amount > 0 ? 'VIP_CHANNEL_CREDIT_POINTS_ADD' : 'VIP_CHANNEL_CREDIT_POINTS_SUBTRACT',
      (amount > 0 ? 'Added ' : 'Subtracted ') + Math.abs(amount) + ' credit points for VIP user ' + updated.username + '. New total: ' + Number(updated.creditPoints || 0),
      { targetUserId: req.params.id });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, username: updated.username, creditPoints: Number(updated.creditPoints || 0), adjustedBy: amount });
  } catch (error) {
    console.error('VIP Admin credit points adjustment:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to update VIP Channel user credit points' });
  }
});

app.post('/api/vip-channel-admin/users/:id/frozen-amount', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const frozenAmount = Number(req.body?.frozenAmount);
    if (!Number.isFinite(frozenAmount) || frozenAmount < 0 || frozenAmount > 1000000000)
      return res.status(400).json({ success: false, message: 'Frozen amount must be between 0 and 1,000,000,000 USDT' });
    const user = await User.findOneAndUpdate(
      { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id },
      { $set: { frozenAmount: Number(frozenAmount.toFixed(2)) } },
      { new: true, runValidators: true }
    ).select('_id username frozenAmount');
    if (!user) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username },
      'VIP_CHANNEL_FROZEN_AMOUNT_UPDATE',
      'Updated frozen amount for VIP user ' + user.username + ' to ' + Number(user.frozenAmount || 0).toFixed(2) + ' USDT',
      { targetUserId: user._id });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, username: user.username, frozenAmount: Number(user.frozenAmount || 0) });
  } catch (error) {
    console.error('VIP Admin frozen amount update:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to update VIP Channel user frozen amount' });
  }
});

app.post('/api/main-admin/vip-channel/users/:id/balance', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const amount = Number(req.body?.amount);
    if (!Number.isFinite(amount) || amount === 0 || Math.abs(amount) > 100000000) return res.status(400).json({ success: false, message: 'Enter a non-zero amount within the allowed limit' });
    const target = await User.findOne({ _id: req.params.id, role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] }).select('_id username vipChannelOwnerAdminId').lean();
    if (!target) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    return applyVipChannelBalanceChange(req, res, target, Number(amount.toFixed(2)), req.admin);
  } catch (error) {
    console.error('Main Admin VIP balance adjustment:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to update VIP Channel user balance' });
  }
});

app.patch('/api/vip-channel-admin/users/:id/status', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    if (typeof req.body?.suspended !== 'boolean') return res.status(400).json({ success: false, message: 'Suspended status is required' });
    const user = await User.findOneAndUpdate(
      { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id },
      { $set: { vipChannelSuspended: req.body.suspended, vipChannelSuspendedAt: req.body.suspended ? new Date() : null } },
      { new: true }
    ).select('username vipChannelSuspended');
    if (!user) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_USER_STATUS', (req.body.suspended ? 'Suspended ' : 'Reactivated ') + 'VIP Channel user ' + user.username);
    res.json({ success: true, user: { username: user.username, suspended: user.vipChannelSuspended === true } });
  } catch (error) {
    console.error('VIP Admin user status:', error.message);
    res.status(500).json({ success: false, message: 'Unable to update VIP Channel user status' });
  }
});

app.patch('/api/main-admin/vip-channel/users/:id/status', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    if (typeof req.body?.suspended !== 'boolean') return res.status(400).json({ success: false, message: 'Suspended status is required' });
    const user = await User.findOneAndUpdate(
      { _id: req.params.id, role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] },
      { $set: { vipChannelSuspended: req.body.suspended, vipChannelSuspendedAt: req.body.suspended ? new Date() : null } },
      { new: true }
    ).select('username vipChannelSuspended');
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    await audit(req.admin, 'VIP_CHANNEL_USER_STATUS', (req.body.suspended ? 'Suspended ' : 'Reactivated ') + 'VIP Channel user ' + user.username, { targetUserId: user._id });
    res.json({ success: true, user: { username: user.username, suspended: user.vipChannelSuspended === true } });
  } catch (error) {
    console.error('Main Admin VIP user status:', error.message);
    res.status(500).json({ success: false, message: 'Unable to update VIP Channel user status' });
  }
});

app.get('/api/main-admin/vip-channel/activations', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    const users = await User.find({ role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] }).select('_id username vipChannelOwnerAdminUsername').lean();
    const ids = users.map(user => user._id);
    const activations = ids.length ? await VipChannelActivation.find({ userId: { $in: ids } }).sort({ startedAt: -1 }).limit(5000).lean() : [];
    const userMap = new Map(users.map(user => [String(user._id), user]));
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, activations: activations.map(item => ({ ...item, username: userMap.get(String(item.userId))?.username || '', vipAdmin: userMap.get(String(item.userId))?.vipChannelOwnerAdminUsername || '' })) });
  } catch (error) {
    console.error('Main Admin VIP Channel activations:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel activation records' });
  }
});

app.patch('/api/main-admin/vip-channel/users/:id/assignment', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const targetAdminId = String(req.body?.vipAdminId || '');
    const targetAdmin = await VipChannelAdmin.findOne({ _id: targetAdminId, active: true }).lean();
    if (!targetAdmin) return res.status(400).json({ success: false, message: 'Select an active VIP Channel Admin' });
    const user = await User.findOneAndUpdate({ _id: req.params.id, role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] }, { $set: { vipChannelOwnerAdminId: String(targetAdmin._id), vipChannelOwnerAdminUsername: targetAdmin.username } }, { new: true });
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    await audit(req.admin, 'VIP_CHANNEL_USER_REASSIGN', 'Reassigned VIP Channel user ' + user.username + ' to ' + targetAdmin.username, { targetUserId: user._id });
    res.json({ success: true, user: { id: String(user._id), username: user.username, vipAdmin: targetAdmin.username } });
  } catch (error) {
    console.error('Reassign VIP Channel user:', error.message);
    res.status(500).json({ success: false, message: 'Unable to reassign VIP Channel user' });
  }
});

app.post('/api/admin/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');

    if (username === ADMIN_USERNAME && password === ADMIN_PASSWORD) {
      const admin = {
        id: '000000000000000000000000',
        username: ADMIN_USERNAME,
        role: 'admin',
        adminType: 'superadmin'
      };
      return res.json({ success: true, token: tokenFor(admin), admin });
    }

    const account = await AdminAccount.findOne({ username, active: true });
    if (!account || !(await verifyPassword(password, account.passwordHash))) {
      return res.status(401).json({ success: false, message: 'Invalid admin username or password' });
    }

    const admin = {
      id: String(account._id),
      username: account.username,
      role: 'admin',
      adminType: 'second_admin'
    };
    res.json({ success: true, token: tokenFor(admin), admin });
  } catch (error) {
    console.error('Admin login error:', error.message);
    res.status(500).json({ success: false, message: 'Admin login failed' });
  }
});

app.get('/api/admin/me', auth, async (req, res) => {
  const adminType = req.admin.adminType || 'superadmin';
  const isMainAdmin = adminType === 'superadmin';
  res.json({
    success: true,
    admin: {
      id: req.admin.id,
      username: req.admin.username,
      role: req.admin.role,
      adminType,
      roleLabel: isMainAdmin ? 'Main Admin' : 'Second Admin',
      displayName: isMainAdmin ? 'Owner' : String(req.admin.username || 'Second Admin')
    }
  });
});

/* Main admin only: create/list second admins and manage invite codes. */
app.post('/api/admin/second-admins', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    if (!/^[A-Za-z0-9_.-]{3,40}$/.test(username))
      return res.status(400).json({ success: false, message: 'Username must be 3-40 characters and use letters, numbers, _, . or -' });
    if (password.length < 6)
      return res.status(400).json({ success: false, message: 'Password must be at least 6 characters' });
    if (username === ADMIN_USERNAME)
      return res.status(400).json({ success: false, message: 'That username is reserved for the main admin' });
    if (await AdminAccount.findOne({ username }))
      return res.status(409).json({ success: false, message: 'Admin username already exists' });

    const account = await AdminAccount.create({
      username,
      passwordHash: await hashPassword(password),
      role: 'admin',
      adminType: 'second_admin',
      active: true
    });
    await audit(req.admin, 'SECOND_ADMIN_CREATE', `Created second admin ${username}`);
    res.status(201).json({
      success: true,
      admin: { id: account._id, username: account.username, adminType: account.adminType, active: account.active, createdAt: account.createdAt }
    });
  } catch (error) {
    console.error('Create second admin:', error.message);
    res.status(500).json({ success: false, message: 'Failed to create second admin' });
  }
});

app.post('/api/admin/second-admins/:id/status', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({ success: false, message: 'Invalid admin id' });
    const active = req.body.active === true || String(req.body.active).toLowerCase() === 'true';
    const account = await AdminAccount.findByIdAndUpdate(
      req.params.id, { $set: { active } }, { new: true }
    ).select('-passwordHash');
    if (!account) return res.status(404).json({ success: false, message: 'Second admin not found' });
    if (!active) {
      await AdminInviteCode.updateMany({ ownerAdminId: String(account._id), active: true }, { $set: { active: false } });
    }
    await audit(req.admin, active ? 'SECOND_ADMIN_ENABLE' : 'SECOND_ADMIN_DISABLE', `${account.username}`);
    res.json({ success: true, admin: account });
  } catch (error) {
    console.error('Second admin status:', error.message);
    res.status(500).json({ success: false, message: 'Failed to update second admin status' });
  }
});

app.get('/api/admin/second-admins', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const admins = await AdminAccount.find().select('-passwordHash').sort({ createdAt: -1 }).lean();
    const counts = await Promise.all(admins.map(async a => ({
      ...a,
      userCount: await User.countDocuments({ role: 'user', ownerAdminId: String(a._id) })
    })));
    res.json({ success: true, admins: counts });
  } catch (error) {
    console.error('List second admins:', error.message);
    res.status(500).json({ success: false, message: 'Failed to load second admins' });
  }
});

app.put('/api/admin/second-admins/:id/password', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({ success: false, message: 'Invalid admin id' });

    const password = String(req.body?.password ?? '');
    if (password.length < 6 || password.length > 128)
      return res.status(400).json({ success: false, message: 'Password must be 6-128 characters' });

    const account = await AdminAccount.findById(req.params.id);
    if (!account) return res.status(404).json({ success: false, message: 'Second admin not found' });
    if ((account.adminType || 'second_admin') !== 'second_admin')
      return res.status(403).json({ success: false, message: 'Only Second Admin passwords can be changed here' });

    account.passwordHash = await hashPassword(password);
    await account.save();
    await audit(req.admin, 'SECOND_ADMIN_PASSWORD_RESET', 'Reset login password for Second Admin ' + account.username);

    res.json({
      success: true,
      message: 'Second Admin password updated successfully',
      admin: { id: String(account._id), username: account.username }
    });
  } catch (error) {
    console.error('Second admin password reset:', error.message);
    res.status(500).json({ success: false, message: 'Failed to change Second Admin password' });
  }
});

app.post('/api/admin/invite-codes', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const ownerId = String(req.body.ownerAdminId || '');
    if (!mongoose.isValidObjectId(ownerId))
      return res.status(400).json({ success: false, message: 'Valid second admin is required' });
    const owner = await AdminAccount.findOne({ _id: ownerId, active: true });
    if (!owner) return res.status(404).json({ success: false, message: 'Second admin not found or inactive' });

    let code = '';
    for (let i = 0; i < 10; i++) {
      code = crypto.randomBytes(5).toString('hex').toUpperCase();
      if (!(await AdminInviteCode.findOne({ code }))) break;
    }
    const invite = await AdminInviteCode.create({
      code,
      ownerAdminId: String(owner._id),
      ownerAdminUsername: owner.username,
      active: true
    });
    await audit(req.admin, 'INVITE_CODE_CREATE', `Invite ${code} for ${owner.username}`);
    res.status(201).json({ success: true, invite });
  } catch (error) {
    console.error('Create invite code:', error.message);
    res.status(500).json({ success: false, message: 'Failed to create invite code' });
  }
});

app.get('/api/admin/invite-codes', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const invites = await AdminInviteCode.find().sort({ createdAt: -1 }).lean();
    res.json({ success: true, invites });
  } catch (error) {
    console.error('List invite codes:', error.message);
    res.status(500).json({ success: false, message: 'Failed to load invite codes' });
  }
});

app.post('/api/admin/invite-codes/:id/revoke', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({ success: false, message: 'Invalid invite code id' });
    const invite = await AdminInviteCode.findByIdAndUpdate(
      req.params.id, { $set: { active: false } }, { new: true }
    );
    if (!invite) return res.status(404).json({ success: false, message: 'Invite code not found' });
    await audit(req.admin, 'INVITE_CODE_REVOKE', `Invite ${invite.code} revoked`);
    res.json({ success: true, invite });
  } catch (error) {
    console.error('Revoke invite code:', error.message);
    res.status(500).json({ success: false, message: 'Failed to revoke invite code' });
  }
});

const DEFAULT_TELEGRAM_SUPPORT_URL='https://t.me/Zonguru_support';
function normalizeTelegramSupportUrl(input){
  let value=String(input||'').trim();
  if(!value)value=DEFAULT_TELEGRAM_SUPPORT_URL;
  if(/^@?[A-Za-z0-9_]{5,32}$/.test(value)) value='https://t.me/'+value.replace(/^@/,'');
  if(!/^https?:\/\//i.test(value)) value='https://'+value;
  let parsed;try{parsed=new URL(value)}catch{return null}
  if(parsed.protocol!=='https:' || !['t.me','www.t.me'].includes(parsed.hostname.toLowerCase()) || !/^\/[A-Za-z0-9_]{5,32}\/?$/.test(parsed.pathname) || parsed.search || parsed.hash)return null;
  return 'https://t.me/'+parsed.pathname.split('/').filter(Boolean)[0];
}
app.get('/api/public/telegram-support',async(req,res)=>{
  try{
    const s=await PlatformSetting.findOne({key:'telegram_support_url'}).lean();
    res.set('Cache-Control','no-store');
    res.json({success:true,url:normalizeTelegramSupportUrl(s?.value?.url)||DEFAULT_TELEGRAM_SUPPORT_URL});
  }catch(e){res.json({success:true,url:DEFAULT_TELEGRAM_SUPPORT_URL});}
});
app.get('/api/admin/events',auth,async(req,res)=>{try{const r=await fetch(BACKEND_URL+'/api/public/events',{headers:{'Cache-Control':'no-store'}});const data=await r.json().catch(()=>({}));if(!r.ok||data.success!==true)return res.status(r.status||502).json({success:false,message:data.message||'Unable to load Events content'});res.json(data)}catch(e){res.status(502).json({success:false,message:'Platform backend unavailable'})}});
app.put('/api/admin/events',auth,async(req,res)=>{try{const bridge=String(process.env.BACKEND_BRIDGE_SECRET||'');if(!bridge)return res.status(503).json({success:false,message:'Backend bridge secret is not configured'});const r=await fetch(BACKEND_URL+'/api/internal/events',{method:'PUT',headers:{'Content-Type':'application/json','x-deposit-settings-key':bridge},body:JSON.stringify(req.body||{})});const data=await r.json().catch(()=>({}));if(!r.ok||data.success!==true)return res.status(r.status||502).json({success:false,message:data.message||'Unable to save Events content'});await audit(req.admin,'EVENTS_CONTENT_UPDATE','Updated Events page content');res.json(data)}catch(e){res.status(502).json({success:false,message:'Platform backend unavailable'})}});


function cleanVipChannelAdminItem(item){
  return {id:String(item._id),type:item.type,title:item.title||'',caption:item.caption||'',image:item.image||'',sortOrder:Number(item.sortOrder||0),active:item.active!==false,createdAt:item.createdAt||null,updatedAt:item.updatedAt||null};
}
function validVipChannelAdminImage(image){
  return typeof image==='string'&&/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/i.test(image)&&image.length<=500000;
}
app.get('/api/admin/vip-channel',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    const items=await VipChannelMedia.find().sort({type:1,sortOrder:1,createdAt:-1}).lean();
    res.set('Cache-Control','no-store');res.json({success:true,items:items.map(cleanVipChannelAdminItem)});
  }catch(e){console.error('Load VIP Channel images:',e.message);res.status(500).json({success:false,message:'Unable to load VIP Channel images'});}
});
app.post('/api/admin/vip-channel/items',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    const type=String(req.body?.type||'gallery'),title=String(req.body?.title||'').trim(),caption=String(req.body?.caption||'').trim(),image=String(req.body?.image||''),sortOrder=Number(req.body?.sortOrder||0),active=req.body?.active!==false;
    if(!['banner','entry','gallery'].includes(type))return res.status(400).json({success:false,message:'Choose a valid content type'});
    if(!title||title.length>120||caption.length>240)return res.status(400).json({success:false,message:'Title is required and text must be within the allowed length'});
    if(!validVipChannelAdminImage(image))return res.status(400).json({success:false,message:'Image must be PNG, JPG or WEBP and no larger than 500 KB after compression'});
    if(!Number.isInteger(sortOrder)||sortOrder<0||sortOrder>9999)return res.status(400).json({success:false,message:'Sort order must be between 0 and 9999'});
    if(await VipChannelMedia.countDocuments()>=24)return res.status(400).json({success:false,message:'VIP Channel supports up to 24 images'});
    const item=await VipChannelMedia.create({type,title,caption,image,sortOrder,active,updatedAt:new Date()});
    await audit(req.admin,'VIP_CHANNEL_CONTENT_UPDATE','Added VIP Channel image: '+title);
    res.json({success:true,item:cleanVipChannelAdminItem(item.toObject()),message:'VIP Channel image saved'});
  }catch(e){console.error('Create VIP Channel image:',e.message);res.status(500).json({success:false,message:'Unable to save VIP Channel image'});}
});
app.put('/api/admin/vip-channel/items/:id',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:'Invalid image id'});
    const update={updatedAt:new Date()};
    if(req.body?.type!==undefined){const type=String(req.body.type);if(!['banner','entry','gallery'].includes(type))return res.status(400).json({success:false,message:'Choose a valid content type'});update.type=type;}
    if(req.body?.title!==undefined){const title=String(req.body.title||'').trim();if(!title||title.length>120)return res.status(400).json({success:false,message:'Title is required and must be 120 characters or fewer'});update.title=title;}
    if(req.body?.caption!==undefined){const caption=String(req.body.caption||'').trim();if(caption.length>240)return res.status(400).json({success:false,message:'Caption must be 240 characters or fewer'});update.caption=caption;}
    if(req.body?.image!==undefined){const image=String(req.body.image||'');if(!validVipChannelAdminImage(image))return res.status(400).json({success:false,message:'Image must be PNG, JPG or WEBP and no larger than 500 KB after compression'});update.image=image;}
    if(req.body?.sortOrder!==undefined){const sortOrder=Number(req.body.sortOrder);if(!Number.isInteger(sortOrder)||sortOrder<0||sortOrder>9999)return res.status(400).json({success:false,message:'Sort order must be between 0 and 9999'});update.sortOrder=sortOrder;}
    if(req.body?.active!==undefined)update.active=req.body.active===true||String(req.body.active).toLowerCase()==='true';
    const item=await VipChannelMedia.findByIdAndUpdate(req.params.id,{$set:update},{new:true,runValidators:true});
    if(!item)return res.status(404).json({success:false,message:'VIP Channel image not found'});
    await audit(req.admin,'VIP_CHANNEL_CONTENT_UPDATE','Updated VIP Channel image: '+(item.title||String(item._id)));
    res.json({success:true,item:cleanVipChannelAdminItem(item.toObject()),message:'VIP Channel image updated'});
  }catch(e){console.error('Update VIP Channel image:',e.message);res.status(500).json({success:false,message:'Unable to update VIP Channel image'});}
});
app.delete('/api/admin/vip-channel/items/:id',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:'Invalid image id'});
    const item=await VipChannelMedia.findByIdAndDelete(req.params.id);
    if(!item)return res.status(404).json({success:false,message:'VIP Channel image not found'});
    await audit(req.admin,'VIP_CHANNEL_CONTENT_UPDATE','Deleted VIP Channel image: '+(item.title||String(item._id)));
    res.json({success:true,deleted:true});
  }catch(e){console.error('Delete VIP Channel image:',e.message);res.status(500).json({success:false,message:'Unable to delete VIP Channel image'});}
});

app.get('/api/admin/telegram-support',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{const s=await PlatformSetting.findOne({key:'telegram_support_url'}).lean();res.json({success:true,url:normalizeTelegramSupportUrl(s?.value?.url)||DEFAULT_TELEGRAM_SUPPORT_URL})}
  catch(e){res.status(500).json({success:false,message:'Failed to load Telegram CS account'})}
});
app.put('/api/admin/telegram-support',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  const url=normalizeTelegramSupportUrl(req.body?.url);
  if(!url)return res.status(400).json({success:false,message:'Enter a valid Telegram t.me username link, e.g. https://t.me/Zonguru_support'});
  try{
    await PlatformSetting.findOneAndUpdate({key:'telegram_support_url'},{$set:{value:{url},updatedAt:new Date()}},{upsert:true,new:true,setDefaultsOnInsert:true});
    await audit(req.admin,'TELEGRAM_SUPPORT_UPDATE','Updated Telegram Customer Service link to '+url);
    res.json({success:true,url,message:'Telegram CS account saved'});
  }catch(e){res.status(500).json({success:false,message:'Failed to save Telegram CS account'})}
});


const DEFAULT_PLATFORM_BRANDING={name:'Sweet',logoDataUrl:''};
const MAX_PLATFORM_LOGO_BYTES=2*1024*1024;
function cleanPlatformBranding(value){
  const stored=value&&typeof value==='object'?value:{};
  const rawName=String(stored.name||DEFAULT_PLATFORM_BRANDING.name).trim();
  const name=(/^zonguru$/i.test(rawName)||/^vip channel$/i.test(rawName)?DEFAULT_PLATFORM_BRANDING.name:rawName).slice(0,40)||DEFAULT_PLATFORM_BRANDING.name;
  const logoDataUrl=typeof stored.logoDataUrl==='string'&&/^data:image\/(png|jpeg|webp|gif);base64,/i.test(stored.logoDataUrl)?stored.logoDataUrl:'';
  return {name,logoDataUrl};
}
app.get('/api/public/branding',async(req,res)=>{
  res.set('Cache-Control','no-store, no-cache, must-revalidate');
  try{
    const setting=await PlatformSetting.findOne({key:'platform_branding'}).lean();
    res.json({success:true,branding:cleanPlatformBranding(setting?.value)});
  }catch(error){
    console.error('Public platform branding:',error.message);
    res.json({success:true,branding:DEFAULT_PLATFORM_BRANDING});
  }
});
app.get('/api/admin/branding',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    const setting=await PlatformSetting.findOne({key:'platform_branding'}).lean();
    res.set('Cache-Control','no-store');
    res.json({success:true,branding:cleanPlatformBranding(setting?.value)});
  }catch(error){
    console.error('Load platform branding:',error.message);
    res.status(500).json({success:false,message:'Failed to load platform branding'});
  }
});
app.put('/api/admin/branding',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    const body=req.body&&typeof req.body==='object'?req.body:{};
    const name=String(body.name||'').trim();
    if(name.length<2||name.length>40)
      return res.status(400).json({success:false,message:'Platform name must be 2 to 40 characters'});
    const current=await PlatformSetting.findOne({key:'platform_branding'}).lean();
    let logoDataUrl=typeof body.logoDataUrl==='string'?body.logoDataUrl.trim():String(current?.value?.logoDataUrl||'');
    if(logoDataUrl){
      const match=logoDataUrl.match(/^data:image\/(png|jpeg|webp|gif);base64,([A-Za-z0-9+/]+={0,2})$/i);
      if(!match)return res.status(400).json({success:false,message:'Logo must be PNG, JPG, WEBP or GIF'});
      const bytes=Buffer.from(match[2],'base64');
      if(!bytes.length||bytes.length>MAX_PLATFORM_LOGO_BYTES)
        return res.status(400).json({success:false,message:'Logo image must be no larger than 2 MB'});
    }
    const branding={name,logoDataUrl};
    await PlatformSetting.findOneAndUpdate(
      {key:'platform_branding'},
      {$set:{value:branding,updatedAt:new Date()}},
      {upsert:true,new:true,setDefaultsOnInsert:true}
    );
    await audit(req.admin,'PLATFORM_BRANDING_UPDATE','Updated platform name and logo');
    res.set('Cache-Control','no-store');
    res.json({success:true,branding,message:'Platform branding saved'});
  }catch(error){
    console.error('Save platform branding:',error.stack||error.message);
    res.status(500).json({success:false,message:'Failed to save platform branding'});
  }
});

const DEPOSIT_ADDRESS_DEFAULTS={'USDT-TRC20':'TS3fFhpyCECAtEnV7gurRyojgKVznieun5','USDT-ERC20':'0x84a872810ab213eacb8ac8e9e962faf34cd9a72b','ETH-ERC20':'0x84a872810ab213eacb8ac8e9e962faf34cd9a72b','BTC-BTC':'176xzWWVLW5KsHoikVPatuinJJ6vMrvifW'};
app.get('/api/admin/deposit-addresses', auth, async (req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});const s=await PlatformSetting.findOne({key:'deposit_addresses'}).lean();res.json({success:true,addresses:{...DEPOSIT_ADDRESS_DEFAULTS,...(s?.value||{})}})}catch(e){console.error('Load deposit addresses:',e.message);res.status(500).json({success:false,message:'Failed to load deposit addresses'})}});
app.put('/api/admin/deposit-addresses', auth, async (req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});const body=req.body||{};const addresses={};for(const k of Object.keys(DEPOSIT_ADDRESS_DEFAULTS)){const v=String(body[k]??'').trim();if(!v)return res.status(400).json({success:false,message:'All deposit addresses are required.'});addresses[k]=v}const s=await PlatformSetting.findOneAndUpdate({key:'deposit_addresses'},{$set:{value:addresses,updatedAt:new Date()}},{upsert:true,new:true,setDefaultsOnInsert:true});await audit(req.admin,'DEPOSIT_ADDRESSES_UPDATE','Updated all deposit addresses');res.json({success:true,addresses:s.value})}catch(e){console.error('Save deposit addresses:',e.stack||e.message);res.status(500).json({success:false,message:'Failed to save deposit addresses'})}});


/* Admin data is handled directly against the same Zonguru MongoDB used by the platform backend.
   Keep these routes local so admin actions do not depend on a missing /api/internal bridge. */
/* Core platform data is authoritative in the deployed Zonguru backend database. */
const BACKEND_URL=String(process.env.BACKEND_URL||'https://zonguru-vip-staging-backend.onrender.com').replace(/\/$/,'');
async function proxyBackend(req,res,targetPath){
  try{
    const headers={'Content-Type':'application/json'};
    if(req.headers.authorization) headers.Authorization=req.headers.authorization;
    const bridge=String(process.env.BACKEND_BRIDGE_SECRET||'');
    if(bridge) headers['x-deposit-settings-key']=bridge;
    const opts={method:req.method,headers};
    if(!['GET','HEAD'].includes(req.method)) opts.body=JSON.stringify(req.body||{});
    const r=await fetch(BACKEND_URL+targetPath,opts);
    const text=await r.text();
    let data;try{data=JSON.parse(text)}catch{data={success:false,message:'Backend returned non-JSON response'}}
    return res.status(r.status).json(data);
  }catch(e){console.error('Backend proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable'});}
}
app.use('/api/admin', auth, async (req,res,next)=>{
  const p=req.path;
  // Activation profit settings live in the authoritative platform backend.
  if(p==='/vip-channel/activation-settings' && ['GET','PUT'].includes(req.method)){
    if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
    return proxyBackend(req,res,'/api/admin'+p);
  }
  // VIP Channel gallery management is stored in the platform backend.
  if((p==='/vip-channel' && req.method==='GET') || (p==='/vip-channel/items' && req.method==='POST') || (p.startsWith('/vip-channel/items/') && ['PUT','DELETE'].includes(req.method))){
    if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
    const result=await proxyBackend(req,res,'/api/admin'+p);
    if(req.method!=='GET')await audit(req.admin,'VIP_CHANNEL_MEDIA_CHANGE','Changed VIP Channel gallery media',{});
    return result;
  }
  // Route VIP Channel PIN changes through the platform backend and enforce
  // the same user ownership boundary used by other sensitive account changes.
  const vipPinResetMatch=p.match(/^\/users\/([^/]+)\/reset-vip-channel-pin$/);
  if(vipPinResetMatch && req.method==='POST'){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization)headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const raw=await listResponse.text();let listData={};try{listData=JSON.parse(raw)}catch{}
      if(!listResponse.ok||listData.success!==true||!Array.isArray(listData.users))
        return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(vipPinResetMatch[1])&&u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req)&&String(target.ownerAdminId||'')!==String(req.admin.id))
        return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){console.error('VIP Channel PIN reset proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; PIN was not confirmed changed'});}
  }
  const txPath=p==='/transactions' || p.startsWith('/transactions/');
  const productPath=p.startsWith('/products');
  // User and Customer Service routes are handled locally below against the
  // shared admin MongoDB. Do not proxy them to the platform backend, because
  // the platform backend does not expose the admin chat/user-control routes.
  // Transactions must stay on this server so second-admin ownership
  // checks are applied to lists and approve/reject actions. Only proof-image
  // reads are proxied to the platform backend.
  const isCore=(txPath&&(req.method==='GET'||req.method==='POST'))
    ||((req.method==='GET'||req.method==='POST')&&productPath)
    ||((req.method==='GET'||req.method==='PUT'||req.method==='PATCH'||req.method==='DELETE')&&p==='/deposit-addresses');
  const ruleMatch=p.match(/^\/users\/([^/]+)\/insufficient-balance$/);
  if(ruleMatch && (req.method==='GET' || req.method==='POST')){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok || listData.success!==true || !Array.isArray(listData.users))
        return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(ruleMatch[1]) && u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req) && String(target.ownerAdminId||'')!==String(req.admin.id))
        return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){console.error('Insufficient-balance proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; insufficient-balance rule was not changed'});}
  }
  const spinTicketMatch=p.match(/^\/users\/([^/]+)\/lucky-spin\/tickets$/);
  if(spinTicketMatch && (req.method==='POST')){
    try{
      const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok||listData.success!==true||!Array.isArray(listData.users))return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(spinTicketMatch[1])&&u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req)&&String(target.ownerAdminId||'')!==String(req.admin.id))return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      const result=await fetch(BACKEND_URL+'/api/admin/users/'+encodeURIComponent(spinTicketMatch[1])+'/lucky-spin/tickets',{method:'POST',headers,body:JSON.stringify(req.body||{})});
      const raw=await result.text();let data;try{data=JSON.parse(raw)}catch{data={success:false,message:'Backend returned non-JSON response'}};
      if(result.ok&&data.success===true)await audit(req.admin,'LUCKY_SPIN_TICKETS_UPDATE','Adjusted Lucky Spin tickets for '+target.username,{targetUserId:spinTicketMatch[1],delta:Number(req.body?.delta||0),freeTickets:data.freeTickets});
      return res.status(result.status).json(data);
    }catch(e){console.error('Lucky Spin ticket proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; tickets were not changed'});}
  }
  const wheelSettingMatch=p.match(/^\/users\/([^/]+)\/lucky-spin\/setting$/);
  if(wheelSettingMatch && req.method==='POST'){
    try{
      const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok||listData.success!==true||!Array.isArray(listData.users))return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(wheelSettingMatch[1])&&u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req)&&String(target.ownerAdminId||'')!==String(req.admin.id))return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      const result=await fetch(BACKEND_URL+'/api/admin/users/'+encodeURIComponent(wheelSettingMatch[1])+'/lucky-spin/setting',{method:'POST',headers,body:JSON.stringify(req.body||{})});
      const raw=await result.text();let data;try{data=JSON.parse(raw)}catch{data={success:false,message:'Backend returned non-JSON response'}};
      if(result.ok&&data.success===true)await audit(req.admin,'LUCKY_SPIN_SETTING_UPDATE','Updated Lucky Spin wheel setting for '+target.username,{targetUserId:wheelSettingMatch[1],mode:data.mode});
      return res.status(result.status).json(data);
    }catch(e){console.error('Lucky Spin setting proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; wheel setting was not changed'});}
  }
  const passwordResetMatch=p.match(/^\/users\/([^/]+)\/reset-password$/);
  if(passwordResetMatch && req.method==='POST'){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok || listData.success!==true || !Array.isArray(listData.users))
        return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(passwordResetMatch[1]) && u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req) && String(target.ownerAdminId||'')!==String(req.admin.id))
        return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      await audit(req.admin,'USER_PASSWORD_RESET_REQUEST',`Requested platform login password reset for user ${target.username}`,{targetUserId:passwordResetMatch[1]});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){console.error('User password-reset proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; password was not confirmed changed'});}
  }
  if(p.startsWith('/users/') && p.endsWith('/bank-accounts') && req.method==='PUT'){
    try{
      const userId=p.split('/')[2];
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok || listData.success!==true || !Array.isArray(listData.users))
        return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(userId) && u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req) && String(target.ownerAdminId||'')!==String(req.admin.id))
        return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      await audit(req.admin,'USER_BANK_ACCOUNTS_UPDATE_REQUEST','Requested bank information update for '+target.username,{targetUserId:userId});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){
      console.error('User bank-accounts proxy:',e.stack||e.message);
      return res.status(502).json({success:false,message:'Main backend unavailable; bank information was not confirmed saved'});
    }
  }
  if(!isCore) return next();
  if(p==='/deposit-addresses'){
    if(req.method==='GET') return proxyBackend(req,res,'/api/public/deposit-addresses');
    return proxyBackend(req,res,'/api/internal/deposit-addresses');
  }
  // Read legacy transaction/chat records from both the Admin DB and the
  // deployed platform backend. This preserves older records if they were
  // written before the two services were separated.
  if(req.method==='GET' && p==='/chat-users'){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const r=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const text=await r.text(); let remote={}; try{remote=JSON.parse(text)}catch{}
      const remoteUsers=Array.isArray(remote.users)?remote.users:[];
      const localUsers=await User.find(scopedUserFilter(req)).select('-passwordHash').sort({createdAt:-1}).lean();
      const merged=[...remoteUsers,...localUsers],seen=new Set();
      const users=merged.filter(u=>{const id=String(u._id||u.id||'');if(!id||seen.has(id))return false;seen.add(id);return true;});
      return res.json({success:true,users});
    }catch(e){
      const users=await User.find(scopedUserFilter(req)).select('-passwordHash').sort({createdAt:-1}).lean();
      return res.json({success:true,users});
    }
  }
  if(req.method==='POST' && p.startsWith('/users/') && p.endsWith('/task-reset')){
    try{
      const id=p.split('/')[2];
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const list=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const body=await list.text(); let data={}; try{data=JSON.parse(body)}catch{}
      const user=(Array.isArray(data.users)?data.users:[]).find(u=>String(u._id||u.id)===String(id));
      if(!user)return res.status(404).json({success:false,message:'User not found'});
      const r=await fetch(BACKEND_URL+'/api/admin/users/'+id+'/vip',{method:'POST',headers,body:JSON.stringify({vipLevel:Number(user.vipLevel||0)})});
      const text=await r.text(); let out; try{out=JSON.parse(text)}catch{out={success:false,message:'Backend returned non-JSON response'}}
      return res.status(r.status).json(r.ok?{...out,taskReset:true,message:'Task reset to 0. Previous orders and profits were preserved.'}:out);
    }catch(e){return res.status(502).json({success:false,message:'Main backend unavailable'});}
  }
  if(req.method==='GET' && p==='/transactions'){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const [r,userResponse]=await Promise.all([
        fetch(BACKEND_URL+'/api/admin/transactions',{method:'GET',headers}),
        fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers})
      ]);
      const [txText,userText]=await Promise.all([r.text(),userResponse.text()]);
      let remote={},userData={};try{remote=JSON.parse(txText)}catch{}try{userData=JSON.parse(userText)}catch{}
      if(!r.ok||remote.success!==true||!Array.isArray(remote.transactions))
        return res.status(r.status||502).json({success:false,message:remote.message||'Unable to load transactions from platform backend'});
      if(!userResponse.ok||userData.success!==true||!Array.isArray(userData.users))
        return res.status(userResponse.status||502).json({success:false,message:userData.message||'Unable to verify transaction ownership'});
      const visibleUsers=userData.users.filter(u=>u.role==='user'&&(isSuperAdmin(req)||String(u.ownerAdminId||'')===String(req.admin.id)));
      const visibleIds=new Set(visibleUsers.map(u=>String(u._id||u.id)));
      const remoteRows=remote.transactions.filter(t=>isSuperAdmin(req)||visibleIds.has(String(t.userId?._id||t.userId||'')));
      const local=await Transaction.find(isSuperAdmin(req)?{}:{userId:{$in:[...visibleIds]}}).sort({createdAt:-1}).limit(500).lean();

      // The Admin service may still contain legacy copies of transactions that
      // are now served by the platform backend. Their Mongo IDs can differ even
      // when they represent the same user submission. Keep the platform copy
      // and suppress only matching cross-database legacy copies; never collapse
      // two rows that both came from the same source.
      const transactionType=t=>{
        const type=String(t?.type||'').trim().toLowerCase();
        return type==='withdraw'?'withdrawal':type;
      };
      const canonicalValue=value=>{
        if(Array.isArray(value))return value.map(canonicalValue);
        if(value&&typeof value==='object'){
          return Object.keys(value).sort().reduce((out,key)=>{out[key]=canonicalValue(value[key]);return out;},{});
        }
        return value;
      };
      const stableDetails=t=>{
        const value=t?.details;
        if(!value||typeof value!=='object')return '';
        return JSON.stringify(canonicalValue(value));
      };
      const isLegacyCopyOfRemote=(legacy,current)=>{
        const legacyId=String(legacy?._id||legacy?.id||'');
        const currentId=String(current?._id||current?.id||'');
        if(legacyId&&currentId&&legacyId===currentId)return true;

        const legacyUser=String(legacy?.userId?._id||legacy?.userId||'');
        const currentUser=String(current?.userId?._id||current?.userId||'');
        if(!legacyUser||legacyUser!==currentUser)return false;
        if(transactionType(legacy)!==transactionType(current))return false;

        const legacyAmount=Number(legacy?.amount),currentAmount=Number(current?.amount);
        if(!Number.isFinite(legacyAmount)||!Number.isFinite(currentAmount)||
           Math.round(legacyAmount*100)!==Math.round(currentAmount*100))return false;
        const legacyCurrency=String(legacy?.currency||'USDT').trim().toUpperCase();
        const currentCurrency=String(current?.currency||'USDT').trim().toUpperCase();
        if(legacyCurrency!==currentCurrency)return false;

        const legacyTime=new Date(legacy?.createdAt||0).getTime();
        const currentTime=new Date(current?.createdAt||0).getTime();
        if(!Number.isFinite(legacyTime)||!Number.isFinite(currentTime)||!legacyTime||!currentTime||
           Math.abs(legacyTime-currentTime)>15000)return false;

        const legacyMethod=String(legacy?.method||'').trim().toLowerCase();
        const currentMethod=String(current?.method||'').trim().toLowerCase();
        if(legacyMethod&&currentMethod&&legacyMethod!==currentMethod)return false;

        const legacyDetails=stableDetails(legacy),currentDetails=stableDetails(current);
        if(legacyDetails&&currentDetails&&legacyDetails!==currentDetails)return false;

        const legacyProof=String(legacy?.proofImage||legacy?.details?.proofImage||legacy?.details?.screenshot||'');
        const currentProof=String(current?.proofImage||current?.details?.proofImage||current?.details?.screenshot||'');
        if(legacyProof&&currentProof&&legacyProof!==currentProof)return false;

        const legacyDebit=Number(legacy?.debitedAmount||0),currentDebit=Number(current?.debitedAmount||0);
        if(legacyDebit>0&&currentDebit>0&&Math.round(legacyDebit*100)!==Math.round(currentDebit*100))return false;
        const legacyDebitCurrency=String(legacy?.debitedCurrency||'').trim().toUpperCase();
        const currentDebitCurrency=String(current?.debitedCurrency||'').trim().toUpperCase();
        if(legacyDebitCurrency&&currentDebitCurrency&&legacyDebitCurrency!==currentDebitCurrency)return false;

        return true;
      };
      const legacyOnly=local.filter(legacy=>!remoteRows.some(current=>isLegacyCopyOfRemote(legacy,current)));
      const transactions=[...remoteRows,...legacyOnly]
        .sort((a,b)=>new Date(b.createdAt||0)-new Date(a.createdAt||0)).slice(0,500);
      return res.json({success:true,transactions});
    }catch(e){
      console.error('Load transactions from platform backend:',e.message);
      return res.status(502).json({success:false,message:'Unable to load current platform transactions'});
    }
  }
if(txPath&&req.method==='POST'&&(p.endsWith('/approve')||p.endsWith('/reject'))){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization)headers.Authorization=req.headers.authorization;
      const id=p.split('/')[2];
      const [r,userResponse]=await Promise.all([
        fetch(BACKEND_URL+'/api/admin/transactions',{method:'GET',headers}),
        fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers})
      ]);
      const [txText,userText]=await Promise.all([r.text(),userResponse.text()]);
      let remote={},userData={};try{remote=JSON.parse(txText)}catch{}try{userData=JSON.parse(userText)}catch{}
      if(!r.ok||!Array.isArray(remote.transactions)||!userResponse.ok||!Array.isArray(userData.users))
        return res.status(502).json({success:false,message:'Unable to verify this transaction with the platform backend'});
      const transaction=remote.transactions.find(t=>String(t._id||t.id)===id);
      if(!transaction)return res.status(404).json({success:false,message:'Transaction not found in platform backend'});
      const user=userData.users.find(u=>String(u._id||u.id)===String(transaction.userId?._id||transaction.userId||''));
      if(!user||user.role!=='user'||(!isSuperAdmin(req)&&String(user.ownerAdminId||'')!==String(req.admin.id)))
        return res.status(403).json({success:false,message:'This transaction is outside your admin scope'});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){
      console.error('Review platform transaction:',e.message);
      return res.status(502).json({success:false,message:'Unable to review transaction with the platform backend'});
    }
  }
  if(req.method==='GET' && p.startsWith('/chat/')){
    try{
      const userId=p.split('/')[2];
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const r=await fetch(BACKEND_URL+p,{method:'GET',headers});
      const text=await r.text(); let remote={}; try{remote=JSON.parse(text)}catch{}
      const local=await Message.find({userId}).sort({createdAt:1}).lean();
      const merged=[...(Array.isArray(remote.messages)?remote.messages:[]),...local];
      const seen=new Set();
      const messages=merged.filter(m=>{
        const key=String(m._id||'')+'|'+String(m.userId||'')+'|'+String(m.createdAt||'')+'|'+String(m.sender||'')+'|'+String(m.text||'');
        if(seen.has(key))return false; seen.add(key); return true;
      }).sort((a,b)=>new Date(a.createdAt||0)-new Date(b.createdAt||0));
      return res.status(r.ok?200:r.status).json({success:r.ok||messages.length>0,messages});
    }catch(e){
      const messages=await Message.find({userId:p.split('/')[2]}).sort({createdAt:1});
      return res.json({success:true,messages});
    }
  }
  return proxyBackend(req,res,'/api/admin'+p);
});



app.post('/api/admin/notifications',auth,async(req,res)=>{
  try{
    const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
    const response=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
    const raw=await response.text();let data={};try{data=JSON.parse(raw)}catch{}
    if(!response.ok||data.success!==true||!Array.isArray(data.users))return res.status(response.status||502).json({success:false,message:data.message||'Unable to verify notification recipients'});
    let allowed=data.users.filter(u=>u.role==='user');if(!isSuperAdmin(req))allowed=allowed.filter(u=>String(u.ownerAdminId||'')===String(req.admin.id));
    const requested=String(req.body?.target||'all'),ids=requested==='all'?allowed.map(u=>String(u._id||u.id)):Array.isArray(req.body?.userIds)?req.body.userIds.map(String):[];
    const valid=ids.filter(id=>allowed.some(u=>String(u._id||u.id)===id));
    if(!valid.length)return res.status(400).json({success:false,message:'No eligible users selected for this admin scope'});
    const body={...(req.body||{}),target:'selected',userIds:valid};
    const r=await fetch(BACKEND_URL+'/api/admin/notifications',{method:'POST',headers,body:JSON.stringify(body)});
    const rawResult=await r.text();let result={};try{result=JSON.parse(rawResult)}catch{}
    return res.status(r.status).json(result);
  }catch(e){console.error('Admin notification proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; notification was not sent'});}
});

app.get('/api/admin/bonuses',auth,async(req,res)=>{
  return proxyBackend(req,res,'/api/admin/bonuses');
});
app.post('/api/admin/bonuses',auth,async(req,res)=>{
  try{
    const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
    const response=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
    const raw=await response.text();let data={};try{data=JSON.parse(raw)}catch{}
    if(!response.ok||data.success!==true||!Array.isArray(data.users))return res.status(response.status||502).json({success:false,message:data.message||'Unable to verify bonus recipients'});
    let allowed=data.users.filter(u=>u.role==='user');
    if(!isSuperAdmin(req))allowed=allowed.filter(u=>String(u.ownerAdminId||'')===String(req.admin.id));
    const requested=String(req.body?.target||'all');
    const ids=requested==='all'?allowed.map(u=>String(u._id||u.id)):Array.isArray(req.body?.userIds)?req.body.userIds.map(String):[];
    const valid=ids.filter(id=>allowed.some(u=>String(u._id||u.id)===id));
    if(!valid.length)return res.status(400).json({success:false,message:'No eligible users selected for this admin scope'});
    const body={...(req.body||{}),target:'selected',userIds:valid};
    const r=await fetch(BACKEND_URL+'/api/admin/bonuses',{method:'POST',headers,body:JSON.stringify(body)});
    const rawResult=await r.text();let result={};try{result=JSON.parse(rawResult)}catch{}
    return res.status(r.status).json(result);
  }catch(e){console.error('Bonus admin proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; bonus was not sent'});}
});

app.get('/api/admin/users', auth, async (req, res) => {
  try {
    // User accounts and their balances are authoritative in the platform backend.
    // Never display the admin server's potentially stale local copy as the balance source.
    const headers = { 'Content-Type': 'application/json' };
    if (req.headers.authorization) headers.Authorization = req.headers.authorization;
    const remote = await fetch(BACKEND_URL + '/api/admin/users', { method: 'GET', headers });
    const rawText = await remote.text();
    let result;
    try { result = JSON.parse(rawText); }
    catch { result = { success: false, message: 'Backend returned non-JSON response' }; }
    if (!remote.ok || result.success !== true || !Array.isArray(result.users)) {
      return res.status(remote.status || 502).json({
        success: false,
        message: result.message || 'Unable to load authoritative users from platform backend'
      });
    }
    let users = result.users.filter(user =>
      user.role === 'user' &&
      (isSuperAdmin(req) || String(user.ownerAdminId || '') === String(req.admin.id))
    );
    // Only Main Admin receives the originating Second Admin name.
    if (isSuperAdmin(req)) {
      const ownerIds = [...new Set(users.map(u => String(u.ownerAdminId || '')).filter(Boolean))];
      const owners = ownerIds.length
        ? await AdminAccount.find({ _id: { $in: ownerIds } }).select('username').lean()
        : [];
      const ownerNames = new Map(owners.map(a => [String(a._id), a.username]));
      users = users.map(user => ({
        ...user,
        secondAdminName: ownerNames.get(String(user.ownerAdminId || '')) || user.ownerAdminUsername || ''
      }));
    }
    return res.json({ success: true, users, source: 'platform-backend' });
  } catch (error) {
    console.error('Load users from platform backend:', error.message);
    return res.status(502).json({ success: false, message: 'Main backend unavailable; user balances were not loaded from a stale copy' });
  }
});

const ADMIN_CURRENCY_RATES={USDT:1,USD:1,MXN:18.5,EUR:0.86,GBP:0.75,CAD:1.38,AUD:1.51,JPY:148,CNY:7.1,SGD:1.28,THB:32.5,MYR:4.25,BRL:5.35,INR:88,EGP:51.75};
function adminCurrency(v){const c=String(v||'USDT').trim().toUpperCase();return Object.prototype.hasOwnProperty.call(ADMIN_CURRENCY_RATES,c)?c:'USDT'}
function toUSDT(amount,currency){const c=adminCurrency(currency);return Number(amount||0)/(ADMIN_CURRENCY_RATES[c]||1)}
async function adjustBalance(req, res) {
  try {
    const rawDelta = Number(req.body.amount ?? req.body.delta);
    if (!Number.isFinite(rawDelta) || rawDelta === 0) {
      return res.status(400).json({ success: false, message: 'Enter a non-zero balance change' });
    }
    const inputCurrency = adminCurrency(req.body.currency || 'USDT');
    const headers = { 'Content-Type': 'application/json' };
    if (req.headers.authorization) headers.Authorization = req.headers.authorization;

    // Confirm the selected account exists in the authoritative backend and
    // enforce the second-admin ownership boundary before changing its balance.
    const listResponse = await fetch(BACKEND_URL + '/api/admin/users', { method: 'GET', headers });
    const listText = await listResponse.text();
    let listResult;
    try { listResult = JSON.parse(listText); }
    catch { listResult = { success: false, message: 'Backend returned non-JSON response' }; }
    if (!listResponse.ok || listResult.success !== true || !Array.isArray(listResult.users)) {
      return res.status(listResponse.status || 502).json({
        success: false,
        message: listResult.message || 'Unable to verify user in platform backend; balance was not changed'
      });
    }
    const target = listResult.users.find(user => String(user._id || user.id) === String(req.params.id) && user.role === 'user');
    if (!target) return res.status(404).json({ success: false, message: 'User not found in platform backend' });
    if (!isSuperAdmin(req) && String(target.ownerAdminId || '') !== String(req.admin.id)) {
      return res.status(403).json({ success: false, message: 'This user is outside your invite-code scope' });
    }

    const remote = await fetch(BACKEND_URL + '/api/admin/users/' + encodeURIComponent(req.params.id) + '/balance', {
      method: 'POST',
      headers,
      body: JSON.stringify({ amount: rawDelta, currency: inputCurrency })
    });
    const rawText = await remote.text();
    let result;
    try { result = JSON.parse(rawText); }
    catch { result = { success: false, message: 'Backend returned non-JSON response' }; }

    if (!remote.ok || result.success !== true) {
      return res.status(remote.status || 502).json({
        success: false,
        message: result.message || 'The platform backend did not confirm the balance update. No balance was changed by the admin server.'
      });
    }

    const usdtDelta = Number(result.amount ?? result.conversion?.usdtAmount ?? toUSDT(rawDelta, inputCurrency));
    const newBalance = Number(result.newBalance ?? result.balances?.USDT ?? result.user?.balances?.USDT ?? result.user?.balance ?? 0);
    const targetId = result.user?.id || result.user?._id || target._id;
    await audit(req.admin, usdtDelta > 0 ? 'BALANCE_ADD' : 'BALANCE_SUBTRACT',
      `${usdtDelta > 0 ? '+' : ''}${usdtDelta.toFixed(2)} USDT primary balance; input ${rawDelta.toFixed(2)} ${inputCurrency}; backend-confirmed balance ${newBalance.toFixed(2)} USDT`,
      { targetUserId: targetId });

    return res.json({
      ...result,
      success: true,
      conversion: { inputAmount: rawDelta, inputCurrency, usdtAmount: usdtDelta },
      source: 'platform-backend'
    });
  } catch (error) {
    console.error('Balance update proxy:', error.message);
    return res.status(502).json({
      success: false,
      message: 'Main backend unavailable. The balance was not changed by the admin server; check the user account before retrying.'
    });
  }
}
app.post('/api/admin/users/:id/balance-adjust', auth, adjustBalance);
app.post('/api/admin/users/:id/balance', auth, adjustBalance);

app.get('/api/admin/users/:id/insufficient-balance', auth, async (req, res) => {
  try {
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    res.json({ success: true, rule: { enabled: Boolean(user.insufficientBalanceEnabled), taskNumber: Number(user.insufficientBalanceTaskNumber || 0), requiredAmount: Number(user.insufficientBalanceRequiredAmount || 0), commissionMultiplier: Number(user.insufficientBalanceCommissionMultiplier || 1) } });
  } catch (error) {
    console.error('Read user insufficient-balance rule:', error.message);
    res.status(500).json({ success: false, message: 'Failed to load user insufficient-balance rule' });
  }
});

app.post('/api/admin/users/:id/insufficient-balance', auth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const enabled = req.body.enabled === true || String(req.body.enabled).toLowerCase() === 'true';
    const taskNumber = Number(req.body.taskNumber || 0);
    const requiredAmount = Number(req.body.requiredAmount || 0);
    const commissionMultiplier = Number(req.body.commissionMultiplier || 1);
    if (enabled && (!Number.isInteger(taskNumber) || taskNumber < 1 || taskNumber > 5)) return res.status(400).json({ success: false, message: 'Task number must be between 1 and 5' });
    if (enabled && (!Number.isFinite(requiredAmount) || requiredAmount <= 0)) return res.status(400).json({ success: false, message: 'Required amount must be greater than 0' });
    if (enabled && (!Number.isFinite(commissionMultiplier) || commissionMultiplier < 1 || commissionMultiplier > 20)) return res.status(400).json({ success: false, message: 'Commission multiplier must be between 1 and 20x' });
    const set = { insufficientBalanceEnabled: enabled, insufficientBalanceTaskNumber: enabled ? taskNumber : 0, insufficientBalanceRequiredAmount: enabled ? Number(requiredAmount.toFixed(2)) : 0, insufficientBalanceCommissionMultiplier: enabled ? Number(commissionMultiplier) : 1 };
    const user = await User.findOneAndUpdate({ ...scopedUserFilter(req), _id: req.params.id }, { $set: set }, { new: true, runValidators: true });
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    await audit(req.admin, 'USER_INSUFFICIENT_BALANCE_RULE', enabled ? `user=${user.username}; task=${taskNumber}; required=${requiredAmount}; commission=${commissionMultiplier}x` : `user=${user.username}; disabled`, { targetUserId: user._id });
    res.json({ success: true, message: enabled ? `Insufficient-balance rule enabled for ${user.username} — Task ${taskNumber}` : 'Insufficient-balance rule disabled for this user', user: cleanUser(user) });
  } catch (error) {
    console.error('User insufficient-balance rule:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'User insufficient-balance rule update failed' });
  }
});

app.post('/api/admin/users/:id/financial-settings', auth, async (req, res) => {
  try {
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    const frozenAmount = Number(req.body.frozenAmount);
    const creditScore = Number(req.body.creditScore);
    if (!Number.isFinite(frozenAmount) || frozenAmount < 0)
      return res.status(400).json({ success: false, message: 'Frozen amount must be 0 or greater' });
    if (!Number.isFinite(creditScore) || creditScore < 0 || creditScore > 100)
      return res.status(400).json({ success: false, message: 'Credit score must be between 0 and 100' });
    user.frozenAmount = Number(frozenAmount.toFixed(2));
    user.creditScore = Number(creditScore.toFixed(0));
    await user.save();
    await audit(req.admin, 'FINANCIAL_SETTINGS_UPDATE',
      `Frozen Amount=${user.frozenAmount}; Credit Score=${user.creditScore}`, { targetUserId: user._id });
    res.json({ success: true, message: 'Financial settings updated', user: cleanUser(user) });
  } catch (error) {
    console.error('Financial settings:', error.message);
    res.status(500).json({ success: false, message: 'Financial settings update failed' });
  }
});

app.post('/api/admin/users/:id/currency', auth, async (req, res) => {
  try {
    const currency = String(req.body?.currency || 'USDT').trim().toUpperCase();
    if (!['USDT','BTC','ETH'].includes(currency))
      return res.status(400).json({ success:false, message:'Currency must be USDT, BTC or ETH' });
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success:false, message:'User not found' });
    user.currency = currency;
    await user.save();
    await audit(req.admin, 'USER_CURRENCY_UPDATE', 'Currency changed to ' + currency, { targetUserId:user._id });
    res.json({ success:true, user:cleanUser(user) });
  } catch (error) {
    console.error('Currency update:', error.message);
    res.status(500).json({ success:false, message:'Currency update failed' });
  }
});

app.post('/api/admin/users/:id/vip', auth, async (req, res) => {
  try {
    const level = Number(req.body.vipLevel);
    if (!Number.isInteger(level) || level < 0 || level > 3)
      return res.status(400).json({ success: false, message: 'VIP level must be 0, 1, 2 or 3' });
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    user.vipLevel = level;
    await user.save();
    await TaskProgress.deleteOne({ userId: user._id });
    await audit(req.admin, 'VIP_UPDATE', `VIP level changed to ${level}; task reset to 0`, { targetUserId: user._id });
    res.json({ success: true, user: cleanUser(user) });
  } catch (error) {
    console.error('VIP update:', error.message);
    res.status(500).json({ success: false, message: 'VIP update failed' });
  }
});

app.post('/api/admin/users/:id/task-reset', auth, async (req, res) => {
  try {
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    await TaskProgress.deleteOne({ userId: user._id });
    await audit(req.admin, 'TASK_RESET', 'Task progress reset to 0; previous orders, balance and profits preserved.', { targetUserId: user._id });
    res.json({ success: true, message: 'Task reset to 0. Previous orders and profits were preserved.' });
  } catch (error) {
    console.error('Task reset:', error.message);
    res.status(500).json({ success: false, message: 'Task reset failed' });
  }
});

app.get('/api/admin/users/:id/history', auth, async (req,res)=>{
 try{
  const user=await findScopedUser(req,req.params.id);
  if(!user)return res.status(404).json({success:false,message:'User not found'});
  const [txs,audits,activity]=await Promise.all([
   Transaction.find({userId:user._id}).sort({createdAt:-1}).limit(500).lean(),
   Audit.find({targetUserId:user._id}).sort({createdAt:-1}).limit(500).lean(),
   AdminActivity.find({userId:user._id,eventType:{$in:['register','login']}}).sort({createdAt:-1}).limit(500).lean()
  ]);
  const history=[...txs.map(t=>({createdAt:t.createdAt,type:t.type,amount:t.amount,status:t.status,note:t.note||''})),...audits.map(x=>({createdAt:x.createdAt,type:x.action,amount:0,status:'audit',details:x.details||''}))].sort((x,y)=>new Date(y.createdAt)-new Date(x.createdAt));
  const registrations=activity.filter(x=>x.eventType==='register').sort((x,y)=>new Date(x.createdAt)-new Date(y.createdAt));
  const logins=activity.filter(x=>x.eventType==='login');
  const latestLogin=logins[0]||null;
  const registration=registrations[0]||null;
  res.set('Cache-Control','no-store');
  res.json({success:true,user:{id:user._id,username:user.username,balance:Number(user.balance||0)},history,
   accessInfo:{register:{date:registration?.createdAt||null,ip:registration?.ip||null,device:registration?.device||null},
    latestLogin:latestLogin?{date:latestLogin.createdAt,ip:latestLogin.ip||null,device:latestLogin.device||null}:null,
    loginHistory:logins.map(x=>({date:x.createdAt,ip:x.ip||null,device:x.device||null}))}});
 }catch(e){console.error('User history:',e.message);res.status(500).json({success:false,message:'Failed to load user history'})}
});

app.get('/api/admin/dashboard/income', auth, async (req, res) => {
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (req.headers.authorization) headers.Authorization = req.headers.authorization;
    const remote = await fetch(BACKEND_URL + '/api/admin/dashboard/income', { method: 'GET', headers });
    const rawText = await remote.text();
    let result;
    try { result = JSON.parse(rawText); }
    catch { result = { success: false, message: 'Backend returned non-JSON response' }; }
    if (!remote.ok || result.success !== true) {
      return res.status(remote.status || 502).json({
        success: false,
        message: result.message || 'Unable to load dashboard summary from platform backend'
      });
    }
    const scopedIds = await getScopedUserIds(req);
    const allowed = scopedIds ? new Set(scopedIds.map(id => String(id))) : null;
    const scopedRows = rows => (Array.isArray(rows) ? rows : []).filter(row =>
      !allowed || allowed.has(String(row.userId || ''))
    );
    const sumRows = (rows, predicate = () => true) => scopedRows(rows).reduce((sum, row) => {
      if (!predicate(row)) return sum;
      const amount = Number(row.amountUSDT || 0);
      return sum + (Number.isFinite(amount) && amount > 0 ? amount : 0);
    }, 0);
    const allTime = scopedRows(result.allTimeTransactionsByUser);
    const monthly = scopedRows(result.monthlyTransactionsByUser);
    const dailyMap = new Map();
    for (const row of scopedRows(result.dailyDepositsByUser)) {
      const amount = Number(row.amountUSDT || 0);
      if (Number.isFinite(amount) && amount > 0) dailyMap.set(row.day, (dailyMap.get(row.day) || 0) + amount);
    }
    const typeIs = (row, type) => String(row.type || '').toLowerCase() === type;
    res.set('Cache-Control', 'no-store');
    return res.json({
      success: true,
      currentMonthIncomeUSDT: Number(sumRows(result.currentMonthByUser).toFixed(2)),
      previousMonthIncomeUSDT: Number(sumRows(result.previousMonthByUser).toFixed(2)),
      totalDepositUSDT: Number(sumRows(allTime, row => typeIs(row, 'deposit')).toFixed(2)),
      totalWithdrawalUSDT: Number(sumRows(allTime, row => ['withdrawal', 'withdraw'].some(type => typeIs(row, type))).toFixed(2)),
      currentMonthDepositUSDT: Number(sumRows(monthly, row => typeIs(row, 'deposit') && row.period === 'current').toFixed(2)),
      previousMonthDepositUSDT: Number(sumRows(monthly, row => typeIs(row, 'deposit') && row.period === 'previous').toFixed(2)),
      currentMonthWithdrawalUSDT: Number(sumRows(monthly, row => ['withdrawal', 'withdraw'].some(type => typeIs(row, type)) && row.period === 'current').toFixed(2)),
      previousMonthWithdrawalUSDT: Number(sumRows(monthly, row => ['withdrawal', 'withdraw'].some(type => typeIs(row, type)) && row.period === 'previous').toFixed(2)),
      dailyDeposits: [...dailyMap.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([day, amountUSDT]) => ({ day, amountUSDT: Number(amountUSDT.toFixed(2)) })),
      estimatedLegacyOrders: isSuperAdmin(req) ? Number(result.estimatedLegacyOrders || 0) : null,
      currentMonthStart: result.currentMonthStart || null,
      previousMonthStart: result.previousMonthStart || null
    });
  } catch (error) {
    console.error('Dashboard financial summary proxy:', error.message);
    return res.status(502).json({ success: false, message: 'Unable to load dashboard financial summary' });
  }
});

app.get('/api/admin/transactions', auth, async (req, res) => {
  try {
    const userIds = await getScopedUserIds(req);
    const filter = userIds ? { userId: { $in: userIds } } : {};
    const transactions = await Transaction.find(filter).sort({ createdAt: -1 }).limit(500);
    res.json({ success: true, transactions });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to load transactions' });
  }
});

app.post('/api/admin/transactions/:id/approve', auth, async (req, res) => {
  try {
    const transaction = await Transaction.findById(req.params.id);
    if (!transaction || transaction.status !== 'pending')
      return res.status(400).json({ success: false, message: 'Transaction is not pending' });
    const user = await findScopedUser(req, transaction.userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found or not assigned to this admin' });

    const amount = Number(transaction.amount || 0);
    const currency = adminCurrency(transaction.currency || 'USDT');
    const type = String(transaction.type || '').toLowerCase();
    if (!Number.isFinite(amount) || amount <= 0)
      return res.status(400).json({ success: false, message: 'Invalid transaction amount' });

    if (!user.balances || typeof user.balances !== 'object' || Array.isArray(user.balances)) user.balances = {};

    if (type === 'deposit') {
      const current = Number(user.balances[currency] || 0);
      user.balances[currency] = Number((current + amount).toFixed(2));
    } else if (type === 'withdraw' || type === 'withdrawal') {
      // New withdrawals are already reserved/debited when the user submits.
      // Approve must NOT deduct again.
      if (!transaction.reserved) {
        const debitCurrency = adminCurrency(transaction.debitedCurrency || currency);
        const debitAmount = Number(transaction.debitedAmount || amount);
        const current = Number(user.balances[debitCurrency] || 0);
        if (current < debitAmount)
          return res.status(400).json({ success: false, message: 'User balance is insufficient', currency: debitCurrency });
        user.balances[debitCurrency] = Number((current - debitAmount).toFixed(2));
      }
    } else {
      return res.status(400).json({ success: false, message: 'Unsupported transaction type' });
    }

    if (type === 'deposit') {
      // Keep the primary legacy field synchronized only for USDT deposits.
      if (currency === 'USDT') user.balance = Number(user.balances.USDT || 0);
    } else if ((transaction.debitedCurrency || currency) === 'USDT') {
      user.balance = Number(user.balances.USDT || 0);
    }

    transaction.status = 'approved';
    transaction.reviewedAt = new Date();
    await user.save();
    await transaction.save();

    const label = amount.toFixed(2) + ' ' + currency;
    await Message.create({
      userId: user._id, subject: 'Customer Service', sender: 'admin',
      text: type === 'deposit'
        ? 'Deposit request approved: ' + label + ' was added to your balance.'
        : 'Withdrawal request approved: ' + label + ' was processed.',
      read: false
    });
    await audit(req.admin, 'TRANSACTION_APPROVE',
      type + ' ' + label + (transaction.reserved ? ' (withdrawal already reserved)' : ''),
      { targetUserId: user._id, targetTransactionId: transaction._id });
    res.json({ success: true, message: 'Transaction approved', currency, amount });
  } catch (error) {
    console.error('Approve transaction:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Transaction approval failed' });
  }
});

app.post('/api/admin/transactions/:id/reject', auth, async (req, res) => {
  try {
    const transaction = await Transaction.findById(req.params.id);
    if (!transaction || transaction.status !== 'pending')
      return res.status(400).json({ success: false, message: 'Transaction is not pending' });
    const user = await findScopedUser(req, transaction.userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found or not assigned to this admin' });

    const reason = String(req.body.reason ?? req.body.note ?? '').trim();
    if (!reason) return res.status(400).json({ success: false, message: 'Rejection reason is required' });

    const type = String(transaction.type || '').toLowerCase();
    const currency = adminCurrency(transaction.currency || 'USDT');
    const amount = Number(transaction.amount || 0);

    if (!user.balances || typeof user.balances !== 'object' || Array.isArray(user.balances)) user.balances = {};

    if ((type === 'withdraw' || type === 'withdrawal') && transaction.reserved) {
      const refundCurrency = adminCurrency(transaction.debitedCurrency || currency);
      const refundAmount = Number(transaction.debitedAmount || amount);
      user.balances[refundCurrency] = Number((Number(user.balances[refundCurrency] || 0) + refundAmount).toFixed(2));
      if (refundCurrency === 'USDT') user.balance = Number(user.balances.USDT || 0);
    }

    transaction.status = 'rejected';
    transaction.rejectionReason = reason;
    transaction.note = reason;
    transaction.reviewedAt = new Date();
    await user.save();
    await transaction.save();

    const refundText = (type === 'withdraw' || type === 'withdrawal') && transaction.reserved
      ? ' Your submitted amount was returned to your ' + adminCurrency(transaction.debitedCurrency || currency) + ' balance.'
      : '';
    await Message.create({
      userId: user._id, subject: 'Customer Service', sender: 'admin',
      text: (type === 'deposit' ? 'Deposit request rejected.' : 'Withdrawal request rejected.') +
        ' Reason: ' + reason + refundText,
      read: false
    });
    await audit(req.admin, 'TRANSACTION_REJECT',
      type + ' ' + amount.toFixed(2) + ' ' + currency + ' - ' + reason,
      { targetUserId: user._id, targetTransactionId: transaction._id });
    res.json({ success: true, message: 'Transaction rejected', reason, refunded: type === 'withdraw' || type === 'withdrawal' ? Boolean(transaction.reserved) : false });
  } catch (error) {
    console.error('Reject transaction:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Transaction rejection failed' });
  }
});

app.get('/api/admin/products', auth, async (req, res) => {
  try {
    const products = await Product.find().sort({ price: 1 });
    res.json({ success: true, products });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to load products' });
  }
});

app.post('/api/admin/products', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const name = String(req.body.name || '').trim();
    const category = String(req.body.category || 'General').trim();
    const price = Number(req.body.price);
    const profitRate = Number(req.body.profitRate);
    if (!name || !Number.isFinite(price) || price <= 0 || !Number.isFinite(profitRate) || profitRate < 0)
      return res.status(400).json({ success: false, message: 'Invalid product data' });
    const product = await Product.create({
      name, category, price, profitRate,
      requiredVip: Number(req.body.requiredVip || 0),
      balanceGuardEnabled: Boolean(req.body.balanceGuardEnabled),
      active: true
    });
    await audit(req.admin, 'PRODUCT_CREATE', name);
    res.status(201).json({ success: true, product });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Product creation failed' });
  }
});

async function updateProduct(req, res) {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const update = {};
    if (req.body.name !== undefined) update.name = String(req.body.name).trim();
    if (req.body.category !== undefined) update.category = String(req.body.category).trim();
    if (req.body.price !== undefined) update.price = Number(req.body.price);
    if (req.body.profitRate !== undefined) update.profitRate = Number(req.body.profitRate);
    if (req.body.requiredVip !== undefined) update.requiredVip = Number(req.body.requiredVip);
    if (req.body.balanceGuardEnabled !== undefined) update.balanceGuardEnabled = Boolean(req.body.balanceGuardEnabled);
    if (req.body.active !== undefined) update.active = Boolean(req.body.active);
    const product = await Product.findByIdAndUpdate(req.params.id, update, { new: true });
    if (!product) return res.status(404).json({ success: false, message: 'Product not found' });
    await audit(req.admin, 'PRODUCT_UPDATE', product.name);
    res.json({ success: true, product });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Product update failed' });
  }
}
app.patch('/api/admin/products/:id', auth, updateProduct);
app.put('/api/admin/products/:id', auth, updateProduct);

/* Insufficient-balance rule: safe block, never create a negative balance. */
async function saveInsufficientBalanceRule(req, res) {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ success: false, message: 'Product not found' });

    const enabled = Boolean(req.body.enabled);
    const taskNumber = Number(req.body.taskNumber || 0);
    const requiredAmount = Number(req.body.requiredAmount || 0);
    const multiplier = Number(req.body.commissionMultiplier || 1);

    if (enabled && (!Number.isInteger(taskNumber) || taskNumber < 1 || taskNumber > 5))
      return res.status(400).json({ success: false, message: 'Task number must be 1-5' });
    if (enabled && (!Number.isFinite(requiredAmount) || requiredAmount <= 0))
      return res.status(400).json({ success: false, message: 'Required amount must be greater than 0' });
    if (!Number.isFinite(multiplier) || multiplier < 1 || multiplier > 20)
      return res.status(400).json({ success: false, message: 'Commission multiplier must be between 1 and 20x' });

    product.specialTask = enabled;
    product.specialTaskNumber = enabled ? taskNumber : 0;
    product.specialRequiredAmount = enabled ? Number(requiredAmount.toFixed(2)) : 0;
    product.specialCommissionMultiplier = enabled ? multiplier : 1;
    await product.save();

    await audit(req.admin, 'INSUFFICIENT_BALANCE_RULE_UPDATE',
      `enabled=${enabled}; task=${taskNumber}; required=${requiredAmount}; commission=${multiplier}x`,
      { details: product.name });

    res.json({
      success: true,
      message: enabled
        ? `Task ${taskNumber} insufficient-balance rule saved`
        : 'Insufficient-balance rule disabled',
      product
    });
  } catch (error) {
    console.error('Insufficient-balance rule:', error.message);
    res.status(500).json({ success: false, message: 'Insufficient-balance rule update failed' });
  }
}

app.post('/api/admin/products/:id/special-task', auth, saveInsufficientBalanceRule);
app.post('/api/admin/products/:id/insufficient-balance', auth, saveInsufficientBalanceRule);

app.delete('/api/admin/products/:id', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const product = await Product.findByIdAndDelete(req.params.id);
    if (!product) return res.status(404).json({ success: false, message: 'Product not found' });
    await audit(req.admin, 'PRODUCT_DELETE', product.name);
    res.json({ success: true, message: 'Product deleted' });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Product deletion failed' });
  }
});

app.post('/api/admin/messages', auth, async (req, res) => {
  try {
    const userId = String(req.body.userId || '');
    const text = String(req.body.text || '').trim();
    if (!mongoose.isValidObjectId(userId) || !text)
      return res.status(400).json({ success: false, message: 'User and message are required' });
    if (text.length > 2000)
      return res.status(400).json({ success: false, message: 'Message is too long' });
    const user = await findScopedUser(req, userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    const message = await Message.create({ userId, subject: 'Customer Service', sender: 'admin', text, read: false });
    await audit(req.admin, 'MESSAGE_SEND', text, { targetUserId: user._id });
    res.status(201).json({ success: true, message });
  } catch (error) {
    console.error('Admin message:', error.message);
    res.status(500).json({ success: false, message: 'Message sending failed' });
  }
});

app.get('/api/admin/chat/:userId', auth, async (req, res) => {
  try {
    const user = await findScopedUser(req, req.params.userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    const messages = await Message.find({
      userId: req.params.userId,
      $or: [{ subject: 'Customer Service' }, { sender: 'admin' }, { sender: 'user' }]
    }).sort({ createdAt: 1 });
    res.json({
      success: true,
      user: {
        id: user._id, username: user.username, email: user.email || '', phone: user.phone || '',
        balance: Number(user.balance || 0), frozenAmount: Number(user.frozenAmount || 0),
        creditScore: Number(user.creditScore ?? 100), creditPoints: Number(user.creditPoints || 0),
        currency: user.currency || 'USDT'
      },
      messages
    });
  } catch (error) {
    console.error('Load chat:', error.message);
    res.status(500).json({ success: false, message: 'Failed to load chat' });
  }
});

app.post('/api/admin/chat/:userId/reply', auth, async (req, res) => {
  try {
    const text = String(req.body?.text || '').trim();
    if (!text) return res.status(400).json({ success: false, message: 'Reply is required' });
    if (text.length > 2000) return res.status(400).json({ success: false, message: 'Reply is too long' });
    const user = await findScopedUser(req, req.params.userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    const message = await Message.create({
      userId: user._id, subject: 'Customer Service', sender: 'admin', text, read: false
    });
    await audit(req.admin, 'CHAT_REPLY', text, { targetUserId: user._id });
    res.status(201).json({ success: true, message });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Reply sending failed' });
  }
});

app.get('/api/admin/config', auth, async (req, res) => {
  res.json({
    success: true,
    controls: {
      balanceAdjustment: true,
      vipLevels: [0, 1, 2, 3],
      creditScoreRange: [0, 100],
      frozenAmountMin: 0,
      taskResetPreservesHistory: true,
      insufficientBalanceRule: 'safe-block',
      negativeBalances: false,
      insufficientBalanceEndpoint: '/api/admin/products/:id/insufficient-balance'
    }
  });
});

app.get('/api/admin/audits', auth, async (req, res) => {
  try {
    const userIds = await getScopedUserIds(req);
    const filter = userIds ? { $or: [{ targetUserId: { $in: userIds } }, { targetUserId: { $exists: false } }] } : {};
    const audits = await Audit.find(filter).sort({ createdAt: -1 }).limit(500);
    res.json({ success: true, audits });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to load audit logs' });
  }
});


const liveActivityItemSchema = new mongoose.Schema({
  phone: { type: String, required: true, trim: true, maxlength: 40 },
  message: { type: String, required: true, trim: true, maxlength: 180 },
  amountText: { type: String, required: true, trim: true, maxlength: 50 },
  active: { type: Boolean, default: true, index: true },
  createdAt: { type: Date, default: Date.now }
}, { collection: 'live_activity_items', strict: false });
const AdminLiveActivityItem = mongoose.model('AdminLiveActivityItem', liveActivityItemSchema);
const liveActivitySettingsSchema = new mongoose.Schema({
  key: { type: String, default: 'global', unique: true },
  enabled: { type: Boolean, default: true },
  speedSeconds: { type: Number, default: 120, min: 30, max: 300 },
  updatedAt: { type: Date, default: Date.now }
}, { collection: 'live_activity_settings', strict: false });
const AdminLiveActivitySettings = mongoose.model('AdminLiveActivitySettings', liveActivitySettingsSchema);

app.get('/api/admin/live-activities', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const [items, setting, total, activeCount] = await Promise.all([
      AdminLiveActivityItem.find().sort({ createdAt: -1 }).limit(500).lean(),
      AdminLiveActivitySettings.findOne({ key: 'global' }).lean(),
      AdminLiveActivityItem.countDocuments(),
      AdminLiveActivityItem.countDocuments({ active: { $ne: false } })
    ]);
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, items, settings: { enabled: setting?.enabled !== false, speedSeconds: Math.max(30, Math.min(300, Number(setting?.speedSeconds || 120))) }, total, activeCount });
  } catch (error) {
    console.error('List live activities:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to load live activities' });
  }
});

app.patch('/api/admin/live-activities/settings', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const enabled = req.body?.enabled;
    const speedSeconds = Number(req.body?.speedSeconds);
    if (typeof enabled !== 'boolean' || !Number.isInteger(speedSeconds) || speedSeconds < 30 || speedSeconds > 300)
      return res.status(400).json({ success: false, message: 'Invalid ticker settings' });
    const settings = await AdminLiveActivitySettings.findOneAndUpdate(
      { key: 'global' },
      { $set: { enabled, speedSeconds, updatedAt: new Date() }, $setOnInsert: { key: 'global' } },
      { upsert: true, new: true, runValidators: true }
    ).lean();
    await audit(req.admin, 'LIVE_ACTIVITY_SETTINGS_UPDATE', 'Updated live activity ticker settings');
    res.json({ success: true, settings });
  } catch (error) {
    console.error('Save live activity settings:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to save live activity settings' });
  }
});

app.post('/api/admin/live-activities', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const phone = String(req.body?.phone || '').trim();
    const message = String(req.body?.message || '').trim();
    const amountText = String(req.body?.amountText || '').trim();
    if (!phone || !message || !amountText)
      return res.status(400).json({ success: false, message: 'Phone number, display text and amount are required' });
    if (phone.length > 40 || message.length > 180 || amountText.length > 50)
      return res.status(400).json({ success: false, message: 'Live activity fields exceed the allowed length' });
    const item = await AdminLiveActivityItem.create({ phone, message, amountText, active: true });
    await audit(req.admin, 'LIVE_ACTIVITY_CREATE', 'Created PROMO live activity item');
    res.status(201).json({ success: true, item });
  } catch (error) {
    console.error('Create live activity:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to create live activity item' });
  }
});

app.patch('/api/admin/live-activities/:id', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid live activity id' });
    const updates = {};
    for (const key of ['phone', 'message', 'amountText']) {
      if (req.body?.[key] !== undefined) {
        updates[key] = String(req.body[key]).trim();
        const max = key === 'phone' ? 40 : key === 'message' ? 180 : 50;
        if (!updates[key] || updates[key].length > max) return res.status(400).json({ success: false, message: 'Invalid ' + key });
      }
    }
    if (req.body?.active !== undefined) {
      if (typeof req.body.active !== 'boolean') return res.status(400).json({ success: false, message: 'Active must be true or false' });
      updates.active = req.body.active;
    }
    if (!Object.keys(updates).length) return res.status(400).json({ success: false, message: 'No changes supplied' });
    const item = await AdminLiveActivityItem.findByIdAndUpdate(req.params.id, { $set: updates }, { new: true, runValidators: true });
    if (!item) return res.status(404).json({ success: false, message: 'Live activity item not found' });
    await audit(req.admin, 'LIVE_ACTIVITY_UPDATE', 'Updated PROMO live activity item');
    res.json({ success: true, item });
  } catch (error) {
    console.error('Update live activity:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to update live activity item' });
  }
});

app.delete('/api/admin/live-activities/:id', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid live activity id' });
    const item = await AdminLiveActivityItem.findByIdAndDelete(req.params.id);
    if (!item) return res.status(404).json({ success: false, message: 'Live activity item not found' });
    await audit(req.admin, 'LIVE_ACTIVITY_DELETE', 'Deleted PROMO live activity item');
    res.json({ success: true });
  } catch (error) {
    console.error('Delete live activity:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to delete live activity item' });
  }
});



// VIP Channel operations: isolated to VIP Channel users and shared platform records.
function vipChannelUserFilterForMain() {
  return { role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] };
}
async function vipChannelScopedUser(req, userId, isMain) {
  if (!mongoose.isValidObjectId(userId)) return null;
  const filter = isMain
    ? vipChannelUserFilterForMain()
    : { role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
  return User.findOne({ ...filter, _id: userId }).select('_id username email phone vipChannelOwnerAdminId vipChannelProfitRate').lean();
}
async function vipChannelSetProfitRate(req, res, userId, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const user = await vipChannelScopedUser(req, userId, isMain);
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    const raw = req.body?.profitRate;
    let rate = null;
    if (raw !== null && raw !== '' && raw !== undefined) {
      rate = Number(raw);
      if (!Number.isFinite(rate) || rate < 0 || rate > 100)
        return res.status(400).json({ success: false, message: 'Profit rate must be between 0 and 100 percent' });
    }
    await User.updateOne({ _id: user._id }, { $set: { vipChannelProfitRate: rate } });
    await audit(isMain ? req.admin : req.vipChannelAdmin, 'VIP_CHANNEL_USER_PROFIT_RATE', rate === null
      ? 'Reset VIP Channel user profit rate to assigned-admin default for ' + user.username
      : 'Set VIP Channel user profit rate to ' + rate + '% for ' + user.username, { targetUserId: user._id });
    return res.json({ success: true, userId: String(user._id), profitRate: rate, message: rate === null ? 'User profit rate reset to default' : 'User profit rate saved' });
  } catch (error) {
    console.error('VIP Channel user profit rate:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to save user profit rate' });
  }
}
app.post('/api/main-admin/vip-channel/users/:id/profit-rate', auth, (req, res) => vipChannelSetProfitRate(req, res, req.params.id, true));
app.post('/api/vip-channel-admin/users/:id/profit-rate', vipChannelAdminAuth, (req, res) => vipChannelSetProfitRate(req, res, req.params.id, false));

async function vipChannelListUsers(isMain, req) {
  const filter = isMain ? vipChannelUserFilterForMain() : { role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
  return User.find(filter).select('_id username email phone vipChannelOwnerAdminId vipChannelOwnerAdminUsername vipChannelProfitRate createdAt').sort({ createdAt: -1 }).limit(5000).lean();
}
async function vipChannelChatList(req, res, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const users = await vipChannelListUsers(isMain, req);
    const ids = users.map(u => u._id);
    const messages = ids.length ? await Message.find({ userId: { $in: ids }, $or: [{ subject: 'Customer Service' }, { sender: 'admin' }, { sender: 'user' }] }).sort({ createdAt: -1 }).limit(20000).lean() : [];
    const latest = new Map(), unread = new Map();
    for (const m of messages) {
      const id = String(m.userId);
      if (!latest.has(id)) latest.set(id, m);
      if (m.sender === 'user' && !m.read) unread.set(id, (unread.get(id) || 0) + 1);
    }
    return res.json({ success: true, chats: users.map(u => ({
      userId: String(u._id), username: u.username || '', email: u.email || '', phone: u.phone || '',
      vipAdmin: u.vipChannelOwnerAdminUsername || '', latestMessage: latest.get(String(u._id)) || null,
      unread: unread.get(String(u._id)) || 0
    })) });
  } catch (error) {
    console.error('VIP Channel chat inbox:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to load VIP Channel chats' });
  }
}
async function vipChannelChatThread(req, res, userId, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const user = await vipChannelScopedUser(req, userId, isMain);
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    await Message.updateMany({ userId: user._id, sender: 'user', read: false }, { $set: { read: true } });
    const messages = await Message.find({ userId: user._id, $or: [{ subject: 'Customer Service' }, { sender: 'admin' }, { sender: 'user' }] }).sort({ createdAt: 1 }).limit(2000).lean();
    return res.json({ success: true, user, messages });
  } catch (error) {
    console.error('VIP Channel chat thread:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to load chat conversation' });
  }
}
async function vipChannelChatReply(req, res, userId, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const user = await vipChannelScopedUser(req, userId, isMain);
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    const text = String(req.body?.text || '').trim();
    const image = String(req.body?.image || '').trim();
    if (!text && !image) return res.status(400).json({ success: false, message: 'Message or image is required' });
    if (text.length > 2000) return res.status(400).json({ success: false, message: 'Message is too long' });
    if (image && (!/^data:image\/(jpeg|jpg|png|webp);base64,/i.test(image) || image.length > 1600000))
      return res.status(400).json({ success: false, message: 'Invalid or oversized image' });
    const message = await Message.create({
      userId: user._id, subject: 'Customer Service', sender: 'admin',
      senderName: String((isMain ? req.admin : req.vipChannelAdmin).username || 'Customer Service'),
      text, image, read: false, createdAt: new Date()
    });
    await audit(isMain ? req.admin : req.vipChannelAdmin, 'VIP_CHANNEL_CHAT_REPLY', 'Replied to VIP Channel user ' + user.username, { targetUserId: user._id });
    return res.status(201).json({ success: true, message });
  } catch (error) {
    console.error('VIP Channel chat reply:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to send chat reply' });
  }
}
app.get('/api/main-admin/vip-channel/chats', auth, (req, res) => vipChannelChatList(req, res, true));
app.get('/api/vip-channel-admin/chats', vipChannelAdminAuth, (req, res) => vipChannelChatList(req, res, false));
app.get('/api/main-admin/vip-channel/chats/:userId', auth, (req, res) => vipChannelChatThread(req, res, req.params.userId, true));
app.get('/api/vip-channel-admin/chats/:userId', vipChannelAdminAuth, (req, res) => vipChannelChatThread(req, res, req.params.userId, false));
app.post('/api/main-admin/vip-channel/chats/:userId/reply', auth, (req, res) => vipChannelChatReply(req, res, req.params.userId, true));
app.post('/api/vip-channel-admin/chats/:userId/reply', vipChannelAdminAuth, (req, res) => vipChannelChatReply(req, res, req.params.userId, false));

async function vipChannelTransactions(req, res, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const users = await vipChannelListUsers(isMain, req);
    const ids = users.map(u => u._id);
    const transactions = ids.length ? await Transaction.find({ userId: { $in: ids } }).sort({ createdAt: -1 }).limit(5000).lean() : [];
    const names = new Map(users.map(u => [String(u._id), u]));
    return res.json({ success: true, transactions: transactions.map(t => ({
      ...t, username: names.get(String(t.userId))?.username || '',
      email: names.get(String(t.userId))?.email || '',
      vipAdmin: names.get(String(t.userId))?.vipChannelOwnerAdminUsername || ''
    })) });
  } catch (error) {
    console.error('VIP Channel transactions:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to load VIP Channel transactions' });
  }
}

async function reviewVipChannelTransaction(req, res, isMain, decision) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const transactionId = String(req.params.id || '');
    if (!mongoose.isValidObjectId(transactionId)) return res.status(400).json({ success: false, message: 'Invalid transaction id' });
    const tx = await Transaction.findById(transactionId).select('userId type status').lean();
    if (!tx || !['deposit','withdrawal'].includes(String(tx.type))) return res.status(404).json({ success: false, message: 'VIP Channel transaction not found' });
    const user = await User.findOne({ _id: tx.userId, ...(isMain ? vipChannelUserFilterForMain() : { role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id }) }).select('_id username vipChannelOwnerAdminId').lean();
    if (!user) return res.status(404).json({ success: false, message: 'Transaction is outside your VIP Channel users' });
    if (tx.status !== 'pending') return res.status(409).json({ success: false, message: 'Transaction already reviewed' });
    const actor = isMain ? req.admin : req.vipChannelAdmin;
    const backendToken = jwt.sign({ id: String(actor.id), username: String(actor.username || 'VIP Channel Admin'), role: 'admin', adminType: isMain ? 'superadmin' : 'vip_channel_admin' }, JWT_SECRET, { expiresIn: '2m' });
    const remote = await fetch(BACKEND_URL + '/api/admin/transactions/' + transactionId + '/' + decision, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + backendToken },
      body: JSON.stringify({ reason: String(req.body?.reason || '').slice(0, 1000), note: String(req.body?.note || '').slice(0, 1000) })
    });
    const raw = await remote.text();
    let result; try { result = JSON.parse(raw); } catch { result = { success: false, message: 'Platform backend returned invalid JSON' }; }
    if (!remote.ok || result.success !== true) return res.status(remote.status || 502).json({ success: false, message: result.message || 'Transaction review was not confirmed' });
    await audit({ id: actor.id, username: actor.username }, 'VIP_CHANNEL_TRANSACTION_' + decision.toUpperCase(), decision + 'd VIP Channel ' + tx.type + ' for ' + user.username, { targetUserId: user._id, targetTransactionId: tx._id });
    return res.json({ success: true, transaction: result.transaction || null, message: 'Transaction ' + decision + 'd successfully' });
  } catch (error) {
    console.error('VIP Channel transaction review:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to review VIP Channel transaction' });
  }
}
app.post('/api/main-admin/vip-channel/transactions/:id/approve', auth, (req, res) => reviewVipChannelTransaction(req, res, true, 'approve'));
app.post('/api/main-admin/vip-channel/transactions/:id/reject', auth, (req, res) => reviewVipChannelTransaction(req, res, true, 'reject'));
app.post('/api/vip-channel-admin/transactions/:id/approve', vipChannelAdminAuth, (req, res) => reviewVipChannelTransaction(req, res, false, 'approve'));
app.post('/api/vip-channel-admin/transactions/:id/reject', vipChannelAdminAuth, (req, res) => reviewVipChannelTransaction(req, res, false, 'reject'));

app.get('/api/main-admin/vip-channel/transactions', auth, (req, res) => vipChannelTransactions(req, res, true));
app.get('/api/vip-channel-admin/transactions', vipChannelAdminAuth, (req, res) => vipChannelTransactions(req, res, false));


// Start HTTP immediately so Render health checks can succeed even while MongoDB connects.
const server = app.listen(PORT, () => console.log(`Sweet admin server running on port ${PORT}`));

mongoose.connect(MONGO_URL)
  .then(() => {
    console.log('MongoDB connected successfully');
  })
  .catch(error => {
    console.error('MongoDB connection failed:', error.message);
    // Keep the HTTP server alive for Render health checks; database-dependent
    // requests will return their normal error responses until MongoDB recovers.
  });

process.on('SIGTERM', () => {
  server.close(() => process.exit(0));
});
);
    if (parts.length !== 3 || parts[0] !== 'scrypt') return resolve(false);
    crypto.scrypt(String(password), parts[1], 64, (err, derivedKey) => {
      if (err) return reject(err);
      try {
        resolve(crypto.timingSafeEqual(Buffer.from(parts[2], 'hex'), derivedKey));
      } catch {
        resolve(false);
      }
    });
  });
}

/* Platform user hashes use the platform backend's salt:hash format. */
function hashPlatformUserPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(String(password), salt, 64).toString('hex');
}
function verifyPlatformUserPassword(password, stored) {
  try {
    const parts = String(stored || '').split(':');
    if (parts.length !== 2 || !/^[a-f0-9]{32}$/i.test(parts[0]) || !/^[a-f0-9]{128}$/i.test(parts[1])) return false;
    const derived = crypto.scryptSync(String(password), parts[0], 64);
    return crypto.timingSafeEqual(Buffer.from(parts[1], 'hex'), derived);
  } catch { return false; }
}

function isSuperAdmin(req) {
  return req.admin?.adminType === 'superadmin';
}

function scopedUserFilter(req) {
  if (isSuperAdmin(req)) return { role: 'user' };
  return { role: 'user', ownerAdminId: String(req.admin.id) };
}

async function findScopedUser(req, id) {
  if (!mongoose.isValidObjectId(id)) return null;
  return User.findOne({ ...scopedUserFilter(req), _id: id });
}

async function getScopedUserIds(req) {
  if (isSuperAdmin(req)) return null;
  const ids = await User.find(scopedUserFilter(req)).select('_id').lean();
  return ids.map(x => x._id);
}

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'Admin login required' });
  }
  try {
    req.admin = jwt.verify(header.slice(7), JWT_SECRET);
    if (req.admin.role !== 'admin') throw new Error('Admin access required');
    if (!req.admin.adminType) {
      req.admin.adminType = req.admin.id === '000000000000000000000000' ? 'superadmin' : 'second_admin';
    }
    next();
  } catch {
    return res.status(401).json({ success: false, message: 'Invalid or expired admin token' });
  }
}

async function vipChannelAdminAuth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) return res.status(401).json({ success: false, message: 'VIP Channel Admin login required' });
    const payload = jwt.verify(header.slice(7), JWT_SECRET);
    if (payload.role !== 'vip_channel_admin' || payload.adminType !== 'vip_channel_admin') throw new Error('Invalid VIP admin token');
    const account = await VipChannelAdmin.findOne({ _id: payload.id, active: true }).select('+passwordHash').lean();
    if (!account) return res.status(403).json({ success: false, message: 'VIP Channel Admin account is inactive' });
    req.vipChannelAdmin = { id: String(account._id), username: account.username, profitRate: account.profitRate, minActivationUSDT: account.minActivationUSDT, maxActivationUSDT: account.maxActivationUSDT, supportTelegramUrl: account.supportTelegramUrl || '' };
    next();
  } catch {
    return res.status(401).json({ success: false, message: 'Invalid or expired VIP Channel Admin session' });
  }
}


function normalizeTelegramSupportUrl(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  if (/^@[A-Za-z0-9_]{5,32}$/.test(raw)) return 'https://t.me/' + raw.slice(1);
  let parsed;
  try { parsed = new URL(/^https?:\/\//i.test(raw) ? raw : 'https://' + raw); }
  catch { throw new Error('Enter a valid Telegram username or https://t.me link'); }
  if (!['t.me', 'www.t.me', 'telegram.me', 'www.telegram.me'].includes(parsed.hostname.toLowerCase()) ||
      parsed.protocol !== 'https:' || parsed.username || parsed.password ||
      !/^\/(?:\+)?[A-Za-z0-9_.-]{5,100}\/?$/.test(parsed.pathname) ||
      parsed.search || parsed.hash) {
    throw new Error('Use a Telegram username (@name) or a public https://t.me/name link');
  }
  return 'https://t.me/' + parsed.pathname.replace(/^\/+|\/+$/g, '');
}

function makeVipChannelInviteCode() {
  return 'VIP-' + crypto.randomBytes(6).toString('hex').toUpperCase();
}

async function audit(admin, action, details, extra = {}) {
  try {
    await Audit.create({
      adminId: mongoose.isValidObjectId(admin.id) ? admin.id : undefined,
      action,
      details,
      targetUserId: extra.targetUserId,
      targetTransactionId: extra.targetTransactionId
    });
  } catch (error) {
    console.error('Audit error:', error.message);
  }
}


const announcementSchema = new mongoose.Schema({
  title: { type: String, default: '' },
  text: { type: String, default: '' },
  image: { type: String, default: '' },
  audience: { type: String, enum: ['all', 'selected'], default: 'all' },
  recipientIds: [{ type: mongoose.Schema.Types.ObjectId }],
  dismissedBy: [{ type: mongoose.Schema.Types.ObjectId }],
  active: { type: Boolean, default: true },
  createdBy: { type: String, default: '' },
  createdAt: { type: Date, default: Date.now }
}, { collection: 'announcements', strict: false });
const Announcement = mongoose.model('AdminAnnouncement', announcementSchema);

app.get('/api/admin/announcements', auth, async (req, res) => {
  try {
    const filter = {};
    if (!isSuperAdmin(req)) {
      const ids = await getScopedUserIds(req);
      filter.$or = [
        { audience: 'all', createdBy: req.admin.username },
        { audience: 'selected', recipientIds: { $in: ids || [] } }
      ];
    }
    const announcements = await Announcement.find(filter).sort({ createdAt: -1 }).limit(300).lean();
    res.json({ success: true, announcements });
  } catch (error) {
    console.error('List announcements:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Failed to load announcements' });
  }
});

app.post('/api/admin/announcements', auth, async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const text = String(req.body?.text || '').trim();
    const image = String(req.body?.image || '').trim();
    const requestedAudience = String(req.body?.audience || 'all').toLowerCase();
    const suppliedIds = Array.isArray(req.body?.recipientIds) ? req.body.recipientIds.map(String) : [];
    if (!title && !text && !image)
      return res.status(400).json({ success: false, message: 'Add announcement text or an image' });
    if (title.length > 120 || text.length > 5000)
      return res.status(400).json({ success: false, message: 'Announcement text is too long' });
    if (image && (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(image) || image.length > 14000000))
      return res.status(400).json({ success: false, message: 'Image must be PNG, JPG, WEBP or GIF and no larger than 10 MB' });
    if (!['all', 'selected'].includes(requestedAudience))
      return res.status(400).json({ success: false, message: 'Invalid announcement audience' });

    let audience = requestedAudience;
    let recipientIds = [];
    if (isSuperAdmin(req)) {
      if (audience === 'selected') {
        if (!suppliedIds.length) return res.status(400).json({ success: false, message: 'Select at least one user' });
        const validUsers = await User.find({ role: 'user', _id: { $in: suppliedIds.filter(mongoose.isValidObjectId) } }).select('_id').lean();
        recipientIds = validUsers.map(user => user._id);
        if (recipientIds.length !== new Set(suppliedIds).size)
          return res.status(400).json({ success: false, message: 'One or more selected users are invalid' });
      }
    } else {
      const scopedIds = await getScopedUserIds(req) || [];
      const scopeSet = new Set(scopedIds.map(id => String(id)));
      if (audience === 'all') {
        audience = 'selected';
        recipientIds = scopedIds;
        if (!recipientIds.length) return res.status(400).json({ success: false, message: 'No users are assigned to this admin' });
      } else {
        if (!suppliedIds.length || suppliedIds.some(id => !mongoose.isValidObjectId(id) || !scopeSet.has(id)))
          return res.status(403).json({ success: false, message: 'Selected users must belong to your invite-code user list' });
        recipientIds = suppliedIds;
      }
    }

    const announcement = await Announcement.create({
      title, text, image, audience, recipientIds,
      active: true, createdBy: String(req.admin.username || req.admin.id)
    });
    await audit(req.admin, 'ANNOUNCEMENT_CREATE',
      'Created announcement for ' + (audience === 'all' ? 'all users' : recipientIds.length + ' selected users'));
    res.status(201).json({ success: true, announcement });
  } catch (error) {
    console.error('Create announcement:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Failed to send announcement' });
  }
});

app.patch('/api/admin/announcements/:id/status', auth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid announcement id' });
    if (typeof req.body?.active !== 'boolean') return res.status(400).json({ success: false, message: 'Active status must be true or false' });
    const announcement = await Announcement.findById(req.params.id);
    if (!announcement) return res.status(404).json({ success: false, message: 'Announcement not found' });
    if (!isSuperAdmin(req)) {
      const ids = await getScopedUserIds(req) || [];
      const allowed = announcement.createdBy === req.admin.username ||
        (announcement.audience === 'selected' && announcement.recipientIds.some(id => ids.some(own => String(own) === String(id))));
      if (!allowed) return res.status(403).json({ success: false, message: 'You cannot change this announcement' });
    }
    announcement.active = req.body.active;
    await announcement.save();
    await audit(req.admin, req.body.active ? 'ANNOUNCEMENT_ENABLE' : 'ANNOUNCEMENT_DISABLE', (req.body.active ? 'Enabled' : 'Disabled') + ' announcement ' + String(announcement._id));
    res.json({ success: true, announcement });
  } catch (error) {
    console.error('Update announcement status:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Failed to update announcement status' });
  }
});

app.delete('/api/admin/announcements/:id', auth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({ success: false, message: 'Invalid announcement id' });
    const announcement = await Announcement.findById(req.params.id);
    if (!announcement) return res.status(404).json({ success: false, message: 'Announcement not found' });
    if (!isSuperAdmin(req)) {
      const ids = await getScopedUserIds(req) || [];
      const allowed = announcement.createdBy === req.admin.username ||
        (announcement.audience === 'selected' && announcement.recipientIds.some(id => ids.some(own => String(own) === String(id))));
      if (!allowed) return res.status(403).json({ success: false, message: 'You cannot delete this announcement' });
    }
    await Announcement.deleteOne({ _id: announcement._id });
    await audit(req.admin, 'ANNOUNCEMENT_DELETE', 'Deleted announcement ' + String(announcement._id));
    res.json({ success: true, message: 'Announcement deleted' });
  } catch (error) {
    console.error('Delete announcement:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Failed to delete announcement' });
  }
});

app.get('/health', (req, res) => {
  res.status(200).json({ success: true, status: 'ok' });
});

app.get('/', (req, res) => {
  res.json({ success: true, service: 'Sweet Admin Server', status: 'online' });
});

app.post('/api/vip-channel-admin/login', async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    if (!username || !password) return res.status(400).json({ success: false, message: 'Username and password are required' });
    const account = await VipChannelAdmin.findOne({ username, active: true }).select('+passwordHash');
    if (!account || !(await verifyPassword(password, account.passwordHash)))
      return res.status(401).json({ success: false, message: 'Invalid VIP Channel Admin username or password' });
    const token = jwt.sign({ id: String(account._id), username: account.username, role: 'vip_channel_admin', adminType: 'vip_channel_admin' }, JWT_SECRET, { expiresIn: '12h' });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, token, admin: { id: String(account._id), username: account.username, adminType: 'vip_channel_admin' } });
  } catch (error) {
    console.error('VIP Channel Admin login:', error.message);
    return res.status(500).json({ success: false, message: 'VIP Channel Admin login failed' });
  }
});

app.get('/api/vip-channel-admin/me', vipChannelAdminAuth, async (req, res) => {
  try {
    const invite = await VipChannelInviteCode.findOne({ ownerVipAdminId: req.vipChannelAdmin.id, active: true }).sort({ createdAt: -1 }).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, admin: req.vipChannelAdmin, inviteCode: invite?.code || '', supportTelegramUrl: req.vipChannelAdmin.supportTelegramUrl || '' });
  } catch (error) {
    console.error('VIP Admin profile:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel Admin profile' });
  }
});


app.patch('/api/vip-channel-admin/profile', vipChannelAdminAuth, async (req, res) => {
  try {
    const supportTelegramUrl = normalizeTelegramSupportUrl(req.body?.supportTelegramUrl);
    const account = await VipChannelAdmin.findOneAndUpdate(
      { _id: req.vipChannelAdmin.id, active: true },
      { $set: { supportTelegramUrl, updatedAt: new Date() } },
      { new: true }
    ).select('username supportTelegramUrl profitRate minActivationUSDT maxActivationUSDT');
    if (!account) return res.status(404).json({ success: false, message: 'VIP Channel Admin account not found' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_SUPPORT_UPDATE', 'Updated VIP Channel customer service Telegram contact');
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, supportTelegramUrl: account.supportTelegramUrl || '', message: 'Customer service contact saved' });
  } catch (error) {
    res.status(400).json({ success: false, message: error.message || 'Unable to save customer service contact' });
  }
});


app.get('/api/vip-channel-admin/deposit-addresses', vipChannelAdminAuth, async (req,res)=>{
  try{const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
    const bridge=String(process.env.BACKEND_BRIDGE_SECRET||'');if(bridge)headers['x-deposit-settings-key']=bridge;
    const r=await fetch(BACKEND_URL+'/api/public/vip-channel/deposit-addresses',{headers});const d=await r.json().catch(()=>({}));
    if(!r.ok)return res.status(r.status).json(d);res.set('Cache-Control','no-store');res.json(d);
  }catch(e){res.status(502).json({success:false,message:'VIP backend unavailable'});}
});
app.put('/api/vip-channel-admin/deposit-addresses', vipChannelAdminAuth, async (req,res)=>{
  try{const addresses={};for(const k of ['USDT-TRC20','USDT-ERC20','ETH-ERC20','BTC-BTC']){const v=String(req.body?.[k]||'').trim();if(!v||v.length>180)return res.status(400).json({success:false,message:'Enter all four valid deposit addresses.'});addresses[k]=v;}
    const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
    const bridge=String(process.env.BACKEND_BRIDGE_SECRET||'');if(bridge)headers['x-deposit-settings-key']=bridge;
    const r=await fetch(BACKEND_URL+'/api/internal/vip-channel/deposit-addresses',{method:'PUT',headers,body:JSON.stringify(addresses)});const d=await r.json().catch(()=>({}));
    if(!r.ok)return res.status(r.status).json(d);await audit({id:req.vipChannelAdmin.id,username:req.vipChannelAdmin.username},'VIP_CHANNEL_DEPOSIT_ADDRESSES_UPDATE','Updated VIP Channel crypto deposit addresses');
    res.set('Cache-Control','no-store');res.json(d);
  }catch(e){console.error('VIP deposit addresses save:',e.message);res.status(502).json({success:false,message:'Unable to save VIP Channel deposit addresses'});}
});
app.patch('/api/vip-channel-admin/users/:id/bank-accounts', vipChannelAdminAuth, async(req,res)=>{
  try{if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:'Invalid user id'});
    const bankName=String(req.body?.bankName||'').trim(),accountName=String(req.body?.accountName||'').trim(),accountNumber=String(req.body?.accountNumber||'').trim(),additionalDetails=String(req.body?.additionalDetails||'').trim();
    if(!bankName||!accountName||!accountNumber)return res.status(400).json({success:false,message:'Bank name, account name and account number are required'});
    if(bankName.length>100||accountName.length>120||accountNumber.length>80||additionalDetails.length>500)return res.status(400).json({success:false,message:'Bank information is too long'});
    const user=await User.findOne({_id:req.params.id,role:'user',vipChannelOwnerAdminId:req.vipChannelAdmin.id});
    if(!user)return res.status(404).json({success:false,message:'User not found in your VIP Channel account'});
    user.bankAccounts=Array.isArray(user.bankAccounts)?user.bankAccounts:[];const accountId=String(req.body?.accountId||''),account=accountId?user.bankAccounts.find(a=>String(a._id||a.id)===accountId):null;
    if(accountId&&!account)return res.status(404).json({success:false,message:'Bank account not found'});
    if(account){account.bankName=bankName;account.accountName=accountName;account.accountNumber=accountNumber;account.additionalDetails=additionalDetails;}
    else user.bankAccounts.push({_id:new mongoose.Types.ObjectId(),bankName,accountName,accountNumber,additionalDetails,createdAt:new Date()});
    user.markModified('bankAccounts');await user.save();const bankAccounts=user.bankAccounts.map(a=>({id:a._id||a.id,bankName:a.bankName,accountName:a.accountName,accountNumber:a.accountNumber,additionalDetails:a.additionalDetails||'',createdAt:a.createdAt}));
    await audit({id:req.vipChannelAdmin.id,username:req.vipChannelAdmin.username},'VIP_CHANNEL_USER_BANK_UPDATE','Updated bank information for VIP user '+user.username,{targetUserId:user._id});
    res.set('Cache-Control','no-store');res.json({success:true,bankAccounts});
  }catch(e){console.error('VIP user bank update:',e.message);res.status(500).json({success:false,message:'Unable to update VIP user bank information'});}
});

app.post('/api/vip-channel-admin/users/:id/password', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const newPassword = String(req.body?.newPassword || '');
    if (newPassword.length < 6 || newPassword.length > 128) return res.status(400).json({ success: false, message: 'Login password must be 6 to 128 characters' });
    const filter = { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
    const target = await User.findOne(filter).select('_id username');
    if (!target) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const passwordHash = await hashPassword(newPassword);
    const result = await User.updateOne(filter, { $set: { passwordHash } });
    if (!result.modifiedCount) return res.status(409).json({ success: false, message: 'Login password was not changed. Please retry.' });
    const saved = await User.findOne(filter).select('passwordHash');
    if (!saved || !(await verifyPassword(newPassword, saved.passwordHash))) return res.status(500).json({ success: false, message: 'New login password could not be verified in the database' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_USER_LOGIN_PASSWORD_RESET', 'Changed login password for VIP user ' + target.username, { targetUserId: target._id });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, passwordChanged: true, message: 'VIP user login password changed successfully' });
  } catch (error) {
    console.error('VIP user login password change:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to change VIP user login password' });
  }
});

app.post('/api/vip-channel-admin/users/:id/withdrawal-password', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const newPassword = String(req.body?.newPassword || '');
    if (newPassword.length < 6 || newPassword.length > 128) return res.status(400).json({ success: false, message: 'Withdrawal password must be 6 to 128 characters' });
    const filter = { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
    const target = await User.findOne(filter).select('_id username');
    if (!target) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const withdrawalPasswordHash = await hashPassword(newPassword);
    const result = await User.updateOne(filter, { $set: { withdrawalPasswordHash } });
    if (!result.modifiedCount) return res.status(409).json({ success: false, message: 'Withdrawal password was not changed. Please retry.' });
    const saved = await User.findOne(filter).select('withdrawalPasswordHash');
    if (!saved || !(await verifyPassword(newPassword, saved.withdrawalPasswordHash))) return res.status(500).json({ success: false, message: 'New withdrawal password could not be verified in the database' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_USER_WITHDRAWAL_PASSWORD_RESET', 'Changed withdrawal password for VIP user ' + target.username, { targetUserId: target._id });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, passwordChanged: true, message: 'VIP user withdrawal password changed successfully' });
  } catch (error) {
    console.error('VIP user withdrawal password change:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to change VIP user withdrawal password' });
  }
});

app.get('/api/vip-channel-admin/users', vipChannelAdminAuth, async (req, res) => {
  try {
    const users = await User.find({ role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id })
       .select('username email phone currency balances balance frozenAmount totalProfit creditPoints vipLevel vipChannelProfitRate vipChannelSuspended bankAccounts createdAt')
      .sort({ createdAt: -1 }).limit(1000).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, users });
  } catch (error) {
    console.error('VIP Admin users:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load your VIP Channel users' });
  }
});

app.get('/api/vip-channel-admin/chat/:userId', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.userId))
      return res.status(400).json({ success: false, message: 'Invalid user id' });
    const user = await User.findOne({
      _id: req.params.userId,
      role: 'user',
      vipChannelOwnerAdminId: req.vipChannelAdmin.id
    }).select('_id username email phone').lean();
    if (!user) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const messages = await Message.find({
      userId: user._id,
      $or: [{ subject: 'Customer Service' }, { sender: 'admin' }, { sender: 'user' }]
    }).sort({ createdAt: 1 }).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, user, messages });
  } catch (error) {
    console.error('VIP Channel chat load:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load customer service chat' });
  }
});

app.post('/api/vip-channel-admin/chat/:userId/reply', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.userId))
      return res.status(400).json({ success: false, message: 'Invalid user id' });
    const text = String(req.body?.text || '').trim();
    if (!text) return res.status(400).json({ success: false, message: 'Reply is required' });
    if (text.length > 2000) return res.status(400).json({ success: false, message: 'Reply is too long' });
    const user = await User.findOne({
      _id: req.params.userId,
      role: 'user',
      vipChannelOwnerAdminId: req.vipChannelAdmin.id
    }).select('_id username').lean();
    if (!user) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const message = await Message.create({
      userId: user._id,
      subject: 'Customer Service',
      sender: 'admin',
      text,
      read: false,
      createdAt: new Date()
    });
    await audit(
      { id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username },
      'VIP_CHANNEL_CHAT_REPLY',
      'Customer Service reply sent to ' + String(user.username || user._id),
      { targetUserId: user._id }
    );
    res.status(201).json({ success: true, message });
  } catch (error) {
    console.error('VIP Channel chat reply:', error.message);
    res.status(500).json({ success: false, message: 'Unable to send customer service reply' });
  }
});

app.get('/api/vip-channel-admin/activations', vipChannelAdminAuth, async (req, res) => {
  try {
    const users = await User.find({ role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id }).select('_id username').lean();
    const ids = users.map(user => user._id);
    const activations = ids.length ? await VipChannelActivation.find({ userId: { $in: ids } }).sort({ startedAt: -1 }).limit(2000).lean() : [];
    const names = new Map(users.map(user => [String(user._id), user.username]));
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, activations: activations.map(item => ({ ...item, username: names.get(String(item.userId)) || '' })) });
  } catch (error) {
    console.error('VIP Admin activations:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel activation records' });
  }
});

app.get('/api/vip-channel-admin/media', vipChannelAdminAuth, async (req, res) => {
  try {
    const items = await VipChannelMedia.find({ ownerVipAdminId: req.vipChannelAdmin.id }).sort({ type: 1, sortOrder: 1, createdAt: -1 }).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, items });
  } catch (error) {
    console.error('VIP Admin media list:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load your VIP Channel content' });
  }
});

app.post('/api/vip-channel-admin/media', vipChannelAdminAuth, async (req, res) => {
  try {
    const type = String(req.body?.type || '');
    const title = String(req.body?.title || '').trim();
    const caption = String(req.body?.caption || '').trim();
    const image = String(req.body?.image || '').trim();
    let videoUrl = String(req.body?.videoUrl || '').trim();
    const iframeSrc = videoUrl.match(/<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/i);
    if (iframeSrc) videoUrl = iframeSrc[1].trim();
    const sortOrder = Number(req.body?.sortOrder || 0);
    if (!['banner', 'entry', 'gallery', 'hot', 'video'].includes(type)) return res.status(400).json({ success: false, message: 'Choose a valid content type' });
    if (title.length > 120 || caption.length > 240) return res.status(400).json({ success: false, message: 'Title or caption is too long' });
    if (type === 'video') {
      let parsedVideoUrl;
      try { parsedVideoUrl = new URL(videoUrl); } catch { return res.status(400).json({ success: false, message: 'Enter a valid HTTPS video URL or iframe embed code' }); }
      if (parsedVideoUrl.protocol !== 'https:' || !parsedVideoUrl.hostname || parsedVideoUrl.username || parsedVideoUrl.password || videoUrl.length > 2048)
        return res.status(400).json({ success: false, message: 'Enter a public HTTPS video URL or iframe embed code' });
      videoUrl = parsedVideoUrl.href;
    }
    if (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(image) || image.length > 12 * 1024 * 1024) return res.status(400).json({ success: false, message: 'Upload a cover image (PNG, JPG, WEBP or GIF) up to 9 MB' });
    if (!Number.isInteger(sortOrder) || sortOrder < 0 || sortOrder > 9999) return res.status(400).json({ success: false, message: 'Sort order must be between 0 and 9999' });
    const item = await VipChannelMedia.create({ type, title, caption, image, videoUrl: type === 'video' ? videoUrl : '', sortOrder, active: true, ownerVipAdminId: req.vipChannelAdmin.id, ownerVipAdminUsername: req.vipChannelAdmin.username });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_ADMIN_MEDIA_CREATE', 'Added VIP Channel ' + type + ' content: ' + title);
    res.status(201).json({ success: true, item });
  } catch (error) {
    console.error('VIP Admin media create:', error.message);
    res.status(500).json({ success: false, message: 'Unable to save VIP Channel content' });
  }
});

app.put('/api/vip-channel-admin/media/:id', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid content id' });
    const update = {};
    if (req.body?.type !== undefined) {
      const type = String(req.body.type);
      if (!['banner', 'entry', 'gallery', 'hot', 'video'].includes(type)) return res.status(400).json({ success: false, message: 'Choose a valid content type' });
      update.type = type;
    }
    if (req.body?.title !== undefined) {
      update.title = String(req.body.title || '').trim();
      if (update.title.length > 120) return res.status(400).json({ success: false, message: 'Title is too long' });
    }
    if (req.body?.caption !== undefined) {
      update.caption = String(req.body.caption || '').trim();
      if (update.caption.length > 240) return res.status(400).json({ success: false, message: 'Caption is too long' });
    }
    if (req.body?.videoUrl !== undefined) { const videoUrl = String(req.body.videoUrl || '').trim(); if (videoUrl && !/^https:\/\//i.test(videoUrl)) return res.status(400).json({ success: false, message: 'Video URL must use HTTPS' }); update.videoUrl = videoUrl; }
    if (req.body?.image !== undefined) {
      const image = String(req.body.image || '').trim();
      if (!/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(image) || image.length > 12 * 1024 * 1024)
        return res.status(400).json({ success: false, message: 'Upload a PNG, JPG, WEBP or GIF image up to 9 MB' });
      update.image = image;
    }
    if (req.body?.sortOrder !== undefined) {
      const sortOrder = Number(req.body.sortOrder);
      if (!Number.isInteger(sortOrder) || sortOrder < 0 || sortOrder > 9999) return res.status(400).json({ success: false, message: 'Sort order must be between 0 and 9999' });
      update.sortOrder = sortOrder;
    }
    if (req.body?.active !== undefined) update.active = req.body.active === true || String(req.body.active).toLowerCase() === 'true';
    update.updatedAt = new Date();
    const item = await VipChannelMedia.findOneAndUpdate({ _id: req.params.id, ownerVipAdminId: req.vipChannelAdmin.id }, { $set: update }, { new: true, runValidators: true });
    if (!item) return res.status(404).json({ success: false, message: 'VIP Channel content not found in your account' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_ADMIN_MEDIA_UPDATE', 'Updated VIP Channel content: ' + (item.title || String(item._id)));
    res.json({ success: true, item });
  } catch (error) {
    console.error('VIP Admin media update:', error.message);
    res.status(500).json({ success: false, message: 'Unable to update VIP Channel content' });
  }
});

app.delete('/api/vip-channel-admin/media/:id', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid content id' });
    const item = await VipChannelMedia.findOneAndDelete({ _id: req.params.id, ownerVipAdminId: req.vipChannelAdmin.id });
    if (!item) return res.status(404).json({ success: false, message: 'VIP Channel content not found in your account' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_ADMIN_MEDIA_DELETE', 'Deleted VIP Channel content: ' + (item.title || String(item._id)));
    res.json({ success: true, deleted: true });
  } catch (error) {
    console.error('VIP Admin media delete:', error.message);
    res.status(500).json({ success: false, message: 'Unable to delete VIP Channel content' });
  }
});

app.post('/api/main-admin/vip-channel/admins', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const profitRate = Number(req.body?.profitRate ?? 3);
    const minActivationUSDT = Number(req.body?.minActivationUSDT ?? 1);
    const maxActivationUSDT = Number(req.body?.maxActivationUSDT ?? 100000);
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) return res.status(400).json({ success: false, message: 'Username must be 3–32 characters and use letters, numbers, dot, dash or underscore' });
    if (password.length < 8 || password.length > 128) return res.status(400).json({ success: false, message: 'Password must be 8–128 characters' });
    if (![3, 6, 9, 12, 25].includes(profitRate)) return res.status(400).json({ success: false, message: 'Invalid activation profit rate' });
    if (!Number.isFinite(minActivationUSDT) || !Number.isFinite(maxActivationUSDT) || minActivationUSDT <= 0 || maxActivationUSDT < minActivationUSDT || maxActivationUSDT > 100000000)
      return res.status(400).json({ success: false, message: 'Invalid activation amount limits' });
    if (await VipChannelAdmin.exists({ username })) return res.status(409).json({ success: false, message: 'VIP Channel Admin username already exists' });
    const account = await VipChannelAdmin.create({ username, passwordHash: await hashPassword(password), active: true, profitRate, minActivationUSDT, maxActivationUSDT });
    let code = makeVipChannelInviteCode();
    while (await VipChannelInviteCode.exists({ code })) code = makeVipChannelInviteCode();
    const invite = await VipChannelInviteCode.create({ code, ownerVipAdminId: String(account._id), ownerVipAdminUsername: username, active: true });
    await audit(req.admin, 'VIP_CHANNEL_ADMIN_CREATE', 'Created VIP Channel Admin ' + username);
    res.status(201).json({ success: true, admin: { id: String(account._id), username, active: true, profitRate, minActivationUSDT, maxActivationUSDT, createdAt: account.createdAt }, inviteCode: invite.code });
  } catch (error) {
    console.error('Create VIP Channel Admin:', error.message);
    res.status(500).json({ success: false, message: 'Unable to create VIP Channel Admin' });
  }
});

app.get('/api/main-admin/vip-channel/admins', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    const [admins, codes, counts] = await Promise.all([
      VipChannelAdmin.find().select('username active profitRate minActivationUSDT maxActivationUSDT supportTelegramUrl createdAt').sort({ createdAt: -1 }).lean(),
      VipChannelInviteCode.find().sort({ createdAt: 1 }).lean(),
      User.aggregate([{ $match: { role: 'user', vipChannelOwnerAdminId: { $ne: null } } }, { $group: { _id: '$vipChannelOwnerAdminId', count: { $sum: 1 } } }])
    ]);
    const codeMap = new Map(codes.map(code => [String(code.ownerVipAdminId), code]));
    const countMap = new Map(counts.map(row => [String(row._id), row.count]));
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, admins: admins.map(item => ({ id: String(item._id), username: item.username, active: item.active !== false, profitRate: item.profitRate, minActivationUSDT: item.minActivationUSDT, maxActivationUSDT: item.maxActivationUSDT, supportTelegramUrl: item.supportTelegramUrl || '', userCount: countMap.get(String(item._id)) || 0, inviteCode: codeMap.get(String(item._id))?.code || '', inviteActive: codeMap.get(String(item._id))?.active === true, createdAt: item.createdAt })) });
  } catch (error) {
    console.error('List VIP Channel Admins:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel Admins' });
  }
});

app.patch('/api/main-admin/vip-channel/admins/:id', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid VIP Channel Admin id' });
    const account = await VipChannelAdmin.findById(req.params.id);
    if (!account) return res.status(404).json({ success: false, message: 'VIP Channel Admin not found' });
    if (typeof req.body?.active === 'boolean') account.active = req.body.active;
    if (req.body?.supportTelegramUrl !== undefined) account.supportTelegramUrl = normalizeTelegramSupportUrl(req.body.supportTelegramUrl);
    if (req.body?.password !== undefined) {
      const password = String(req.body.password);
      if (password.length < 8 || password.length > 128) return res.status(400).json({ success: false, message: 'Password must be 8–128 characters' });
      account.passwordHash = await hashPassword(password);
    }
    if (req.body?.profitRate !== undefined) {
      const rate = Number(req.body.profitRate);
      if (![3, 6, 9, 12, 25].includes(rate)) return res.status(400).json({ success: false, message: 'Invalid activation profit rate' });
      account.profitRate = rate;
    }
    if (req.body?.minActivationUSDT !== undefined) account.minActivationUSDT = Number(req.body.minActivationUSDT);
    if (req.body?.maxActivationUSDT !== undefined) account.maxActivationUSDT = Number(req.body.maxActivationUSDT);
    if (!Number.isFinite(account.minActivationUSDT) || !Number.isFinite(account.maxActivationUSDT) || account.minActivationUSDT <= 0 || account.maxActivationUSDT < account.minActivationUSDT || account.maxActivationUSDT > 100000000)
      return res.status(400).json({ success: false, message: 'Invalid activation amount limits' });
    account.updatedAt = new Date();
    await account.save();
    let inviteCode = '';
    if (req.body?.rotateInviteCode === true) {
      await VipChannelInviteCode.updateMany({ ownerVipAdminId: String(account._id), active: true }, { $set: { active: false, revokedAt: new Date() } });
      inviteCode = makeVipChannelInviteCode();
      while (await VipChannelInviteCode.exists({ code: inviteCode })) inviteCode = makeVipChannelInviteCode();
      await VipChannelInviteCode.create({ code: inviteCode, ownerVipAdminId: String(account._id), ownerVipAdminUsername: account.username, active: true });
    }
    await audit(req.admin, 'VIP_CHANNEL_ADMIN_UPDATE', 'Updated VIP Channel Admin ' + account.username);
    res.json({ success: true, admin: { id: String(account._id), username: account.username, active: account.active, profitRate: account.profitRate, minActivationUSDT: account.minActivationUSDT, maxActivationUSDT: account.maxActivationUSDT }, inviteCode });
  } catch (error) {
    console.error('Update VIP Channel Admin:', error.message);
    res.status(500).json({ success: false, message: 'Unable to update VIP Channel Admin' });
  }
});

app.get('/api/main-admin/vip-channel/users', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    const users = await User.find({ role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] }).select('username email phone currency balances balance totalProfit vipLevel vipChannelProfitRate vipChannelOwnerAdminId vipChannelOwnerAdminUsername vipChannelJoinedAt vipChannelSuspended createdAt').sort({ createdAt: -1 }).limit(5000).lean();
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, users });
  } catch (error) {
    console.error('Main Admin VIP Channel users:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel users' });
  }
});


async function applyVipChannelBalanceChange(req, res, targetUser, delta, actor) {
  try {
    const backendToken = jwt.sign(
      { id: String(actor.id), username: String(actor.username || 'VIP Admin'), role: 'admin', adminType: actor.adminType || 'vip_channel_admin', platformScope: 'vip-channel' },
      JWT_SECRET,
      { expiresIn: '2m' }
    );
    const adjustmentId = crypto.randomUUID();
    const requestStartedAt = new Date();
    const remote = await fetch(BACKEND_URL + '/api/admin/users/' + encodeURIComponent(String(targetUser._id)) + '/balance', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + backendToken },
      body: JSON.stringify({ amount: delta, currency: 'USDT', adjustmentId })
    });
    const raw = await remote.text();
    let result;
    try { result = JSON.parse(raw); } catch { result = { success: false, message: 'Platform backend returned an invalid response' }; }
    if (!remote.ok || result.success !== true) {
      return res.status(remote.status || 502).json({ success: false, message: result.message || 'Platform backend did not confirm the balance update' });
    }
    const amount = Number(result.amount ?? delta);
    const balance = Number(result.newBalance ?? result.balances?.USDT ?? result.user?.balances?.USDT ?? result.user?.balance ?? 0);
    let transactionId = result.transactionId || result.transaction?._id || null;
    if (!transactionId) {
      try {
        const existingLedger = await Transaction.findOne({
          userId: targetUser._id,
          type: amount > 0 ? 'admin_balance_add' : 'admin_balance_subtract',
          'details.adminId': String(actor.id || ''),
          'details.signedAmountUSDT': amount,
          createdAt: { $gte: requestStartedAt }
        }).sort({ createdAt: -1 }).lean();
        if (existingLedger) transactionId = String(existingLedger._id);
        if (!transactionId) {
          const ledger = await Transaction.create({
          userId: targetUser._id,
          type: amount > 0 ? 'admin_balance_add' : 'admin_balance_subtract',
          amount: Number(Math.abs(amount).toFixed(2)),
          currency: 'USDT',
          convertedAmountUSDT: Number(Math.abs(amount).toFixed(2)),
          status: 'approved',
          note: 'VIP Channel Admin balance ' + (amount > 0 ? 'add' : 'subtract') + ' by ' + String(actor.username || 'Admin'),
          details: {
            adminId: String(actor.id || ''),
            adminUsername: String(actor.username || 'Admin'),
            source: 'vip-channel-admin-balance-proxy',
            adjustmentId,
            signedAmountUSDT: amount,
            previousBalanceUSDT: Number(result.previousBalance ?? NaN),
            newBalanceUSDT: balance
          },
          reviewedAt: new Date(),
          createdAt: new Date()
        });
          transactionId = String(ledger._id);
        }
      } catch (ledgerError) {
        console.error('VIP Channel balance ledger write failed after confirmed balance update:', ledgerError.message);
      }
    }
    await audit({ id: actor.id, username: actor.username }, amount > 0 ? 'VIP_CHANNEL_BALANCE_ADD' : 'VIP_CHANNEL_BALANCE_SUBTRACT',
      (amount > 0 ? '+' : '') + amount.toFixed(2) + ' USDT for VIP Channel user ' + targetUser.username + '; new balance ' + balance.toFixed(2) + ' USDT',
      { targetUserId: targetUser._id });
    const message = transactionId ? 'User balance updated successfully' : 'Balance updated, but its transaction record could not be saved. Do not repeat the adjustment; contact support.';
    return res.json({ ...result, success: true, transactionId, message });
  } catch (error) {
    console.error('VIP Channel balance proxy:', error.message);
    return res.status(502).json({ success: false, message: 'Platform backend unavailable. Balance was not confirmed; check the account before retrying.' });
  }
}

app.post('/api/vip-channel-admin/users/:id/balance', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const amount = Number(req.body?.amount);
    if (!Number.isFinite(amount) || amount === 0 || Math.abs(amount) > 100000000) return res.status(400).json({ success: false, message: 'Enter a non-zero amount within the allowed limit' });
    const target = await User.findOne({ _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id }).select('_id username vipChannelOwnerAdminId').lean();
    if (!target) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    return applyVipChannelBalanceChange(req, res, target, Number(amount.toFixed(2)), req.vipChannelAdmin);
  } catch (error) {
    console.error('VIP Admin balance adjustment:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to update VIP Channel user balance' });
  }
});

app.post('/api/vip-channel-admin/users/:id/credit-points', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const amount = Number(req.body?.amount);
    if (!Number.isSafeInteger(amount) || amount === 0 || Math.abs(amount) > 1000000000)
      return res.status(400).json({ success: false, message: 'Enter a non-zero whole-number credit points amount' });
    const ownerFilter = { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
    const target = await User.findOne(ownerFilter).select('_id username').lean();
    if (!target) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    const updated = await User.findOneAndUpdate(
      { ...ownerFilter, $expr: { $gte: [{ $add: [{ $ifNull: ['$creditPoints', 0] }, amount] }, 0] } },
      [{ $set: { creditPoints: { $add: [{ $ifNull: ['$creditPoints', 0] }, amount] } } }],
      { new: true, projection: { username: 1, creditPoints: 1 } }
    ).lean();
    if (!updated) return res.status(400).json({ success: false, message: 'Insufficient credit points. The balance cannot go below zero.' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username },
      amount > 0 ? 'VIP_CHANNEL_CREDIT_POINTS_ADD' : 'VIP_CHANNEL_CREDIT_POINTS_SUBTRACT',
      (amount > 0 ? 'Added ' : 'Subtracted ') + Math.abs(amount) + ' credit points for VIP user ' + updated.username + '. New total: ' + Number(updated.creditPoints || 0),
      { targetUserId: req.params.id });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, username: updated.username, creditPoints: Number(updated.creditPoints || 0), adjustedBy: amount });
  } catch (error) {
    console.error('VIP Admin credit points adjustment:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to update VIP Channel user credit points' });
  }
});

app.post('/api/vip-channel-admin/users/:id/frozen-amount', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const frozenAmount = Number(req.body?.frozenAmount);
    if (!Number.isFinite(frozenAmount) || frozenAmount < 0 || frozenAmount > 1000000000)
      return res.status(400).json({ success: false, message: 'Frozen amount must be between 0 and 1,000,000,000 USDT' });
    const user = await User.findOneAndUpdate(
      { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id },
      { $set: { frozenAmount: Number(frozenAmount.toFixed(2)) } },
      { new: true, runValidators: true }
    ).select('_id username frozenAmount');
    if (!user) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username },
      'VIP_CHANNEL_FROZEN_AMOUNT_UPDATE',
      'Updated frozen amount for VIP user ' + user.username + ' to ' + Number(user.frozenAmount || 0).toFixed(2) + ' USDT',
      { targetUserId: user._id });
    res.set('Cache-Control', 'no-store');
    return res.json({ success: true, username: user.username, frozenAmount: Number(user.frozenAmount || 0) });
  } catch (error) {
    console.error('VIP Admin frozen amount update:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to update VIP Channel user frozen amount' });
  }
});

app.post('/api/main-admin/vip-channel/users/:id/balance', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const amount = Number(req.body?.amount);
    if (!Number.isFinite(amount) || amount === 0 || Math.abs(amount) > 100000000) return res.status(400).json({ success: false, message: 'Enter a non-zero amount within the allowed limit' });
    const target = await User.findOne({ _id: req.params.id, role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] }).select('_id username vipChannelOwnerAdminId').lean();
    if (!target) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    return applyVipChannelBalanceChange(req, res, target, Number(amount.toFixed(2)), req.admin);
  } catch (error) {
    console.error('Main Admin VIP balance adjustment:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to update VIP Channel user balance' });
  }
});

app.patch('/api/vip-channel-admin/users/:id/status', vipChannelAdminAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    if (typeof req.body?.suspended !== 'boolean') return res.status(400).json({ success: false, message: 'Suspended status is required' });
    const user = await User.findOneAndUpdate(
      { _id: req.params.id, role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id },
      { $set: { vipChannelSuspended: req.body.suspended, vipChannelSuspendedAt: req.body.suspended ? new Date() : null } },
      { new: true }
    ).select('username vipChannelSuspended');
    if (!user) return res.status(404).json({ success: false, message: 'User not found in your VIP Channel account' });
    await audit({ id: req.vipChannelAdmin.id, username: req.vipChannelAdmin.username }, 'VIP_CHANNEL_USER_STATUS', (req.body.suspended ? 'Suspended ' : 'Reactivated ') + 'VIP Channel user ' + user.username);
    res.json({ success: true, user: { username: user.username, suspended: user.vipChannelSuspended === true } });
  } catch (error) {
    console.error('VIP Admin user status:', error.message);
    res.status(500).json({ success: false, message: 'Unable to update VIP Channel user status' });
  }
});

app.patch('/api/main-admin/vip-channel/users/:id/status', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    if (typeof req.body?.suspended !== 'boolean') return res.status(400).json({ success: false, message: 'Suspended status is required' });
    const user = await User.findOneAndUpdate(
      { _id: req.params.id, role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] },
      { $set: { vipChannelSuspended: req.body.suspended, vipChannelSuspendedAt: req.body.suspended ? new Date() : null } },
      { new: true }
    ).select('username vipChannelSuspended');
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    await audit(req.admin, 'VIP_CHANNEL_USER_STATUS', (req.body.suspended ? 'Suspended ' : 'Reactivated ') + 'VIP Channel user ' + user.username, { targetUserId: user._id });
    res.json({ success: true, user: { username: user.username, suspended: user.vipChannelSuspended === true } });
  } catch (error) {
    console.error('Main Admin VIP user status:', error.message);
    res.status(500).json({ success: false, message: 'Unable to update VIP Channel user status' });
  }
});

app.get('/api/main-admin/vip-channel/activations', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    const users = await User.find({ role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] }).select('_id username vipChannelOwnerAdminUsername').lean();
    const ids = users.map(user => user._id);
    const activations = ids.length ? await VipChannelActivation.find({ userId: { $in: ids } }).sort({ startedAt: -1 }).limit(5000).lean() : [];
    const userMap = new Map(users.map(user => [String(user._id), user]));
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, activations: activations.map(item => ({ ...item, username: userMap.get(String(item.userId))?.username || '', vipAdmin: userMap.get(String(item.userId))?.vipChannelOwnerAdminUsername || '' })) });
  } catch (error) {
    console.error('Main Admin VIP Channel activations:', error.message);
    res.status(500).json({ success: false, message: 'Unable to load VIP Channel activation records' });
  }
});

app.patch('/api/main-admin/vip-channel/users/:id/assignment', auth, async (req, res) => {
  if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const targetAdminId = String(req.body?.vipAdminId || '');
    const targetAdmin = await VipChannelAdmin.findOne({ _id: targetAdminId, active: true }).lean();
    if (!targetAdmin) return res.status(400).json({ success: false, message: 'Select an active VIP Channel Admin' });
    const user = await User.findOneAndUpdate({ _id: req.params.id, role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] }, { $set: { vipChannelOwnerAdminId: String(targetAdmin._id), vipChannelOwnerAdminUsername: targetAdmin.username } }, { new: true });
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    await audit(req.admin, 'VIP_CHANNEL_USER_REASSIGN', 'Reassigned VIP Channel user ' + user.username + ' to ' + targetAdmin.username, { targetUserId: user._id });
    res.json({ success: true, user: { id: String(user._id), username: user.username, vipAdmin: targetAdmin.username } });
  } catch (error) {
    console.error('Reassign VIP Channel user:', error.message);
    res.status(500).json({ success: false, message: 'Unable to reassign VIP Channel user' });
  }
});

app.post('/api/admin/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');

    if (username === ADMIN_USERNAME && password === ADMIN_PASSWORD) {
      const admin = {
        id: '000000000000000000000000',
        username: ADMIN_USERNAME,
        role: 'admin',
        adminType: 'superadmin'
      };
      return res.json({ success: true, token: tokenFor(admin), admin });
    }

    const account = await AdminAccount.findOne({ username, active: true });
    if (!account || !(await verifyPassword(password, account.passwordHash))) {
      return res.status(401).json({ success: false, message: 'Invalid admin username or password' });
    }

    const admin = {
      id: String(account._id),
      username: account.username,
      role: 'admin',
      adminType: 'second_admin'
    };
    res.json({ success: true, token: tokenFor(admin), admin });
  } catch (error) {
    console.error('Admin login error:', error.message);
    res.status(500).json({ success: false, message: 'Admin login failed' });
  }
});

app.get('/api/admin/me', auth, async (req, res) => {
  const adminType = req.admin.adminType || 'superadmin';
  const isMainAdmin = adminType === 'superadmin';
  res.json({
    success: true,
    admin: {
      id: req.admin.id,
      username: req.admin.username,
      role: req.admin.role,
      adminType,
      roleLabel: isMainAdmin ? 'Main Admin' : 'Second Admin',
      displayName: isMainAdmin ? 'Owner' : String(req.admin.username || 'Second Admin')
    }
  });
});

/* Main admin only: create/list second admins and manage invite codes. */
app.post('/api/admin/second-admins', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    if (!/^[A-Za-z0-9_.-]{3,40}$/.test(username))
      return res.status(400).json({ success: false, message: 'Username must be 3-40 characters and use letters, numbers, _, . or -' });
    if (password.length < 6)
      return res.status(400).json({ success: false, message: 'Password must be at least 6 characters' });
    if (username === ADMIN_USERNAME)
      return res.status(400).json({ success: false, message: 'That username is reserved for the main admin' });
    if (await AdminAccount.findOne({ username }))
      return res.status(409).json({ success: false, message: 'Admin username already exists' });

    const account = await AdminAccount.create({
      username,
      passwordHash: await hashPassword(password),
      role: 'admin',
      adminType: 'second_admin',
      active: true
    });
    await audit(req.admin, 'SECOND_ADMIN_CREATE', `Created second admin ${username}`);
    res.status(201).json({
      success: true,
      admin: { id: account._id, username: account.username, adminType: account.adminType, active: account.active, createdAt: account.createdAt }
    });
  } catch (error) {
    console.error('Create second admin:', error.message);
    res.status(500).json({ success: false, message: 'Failed to create second admin' });
  }
});

app.post('/api/admin/second-admins/:id/status', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({ success: false, message: 'Invalid admin id' });
    const active = req.body.active === true || String(req.body.active).toLowerCase() === 'true';
    const account = await AdminAccount.findByIdAndUpdate(
      req.params.id, { $set: { active } }, { new: true }
    ).select('-passwordHash');
    if (!account) return res.status(404).json({ success: false, message: 'Second admin not found' });
    if (!active) {
      await AdminInviteCode.updateMany({ ownerAdminId: String(account._id), active: true }, { $set: { active: false } });
    }
    await audit(req.admin, active ? 'SECOND_ADMIN_ENABLE' : 'SECOND_ADMIN_DISABLE', `${account.username}`);
    res.json({ success: true, admin: account });
  } catch (error) {
    console.error('Second admin status:', error.message);
    res.status(500).json({ success: false, message: 'Failed to update second admin status' });
  }
});

app.get('/api/admin/second-admins', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const admins = await AdminAccount.find().select('-passwordHash').sort({ createdAt: -1 }).lean();
    const counts = await Promise.all(admins.map(async a => ({
      ...a,
      userCount: await User.countDocuments({ role: 'user', ownerAdminId: String(a._id) })
    })));
    res.json({ success: true, admins: counts });
  } catch (error) {
    console.error('List second admins:', error.message);
    res.status(500).json({ success: false, message: 'Failed to load second admins' });
  }
});

app.put('/api/admin/second-admins/:id/password', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({ success: false, message: 'Invalid admin id' });

    const password = String(req.body?.password ?? '');
    if (password.length < 6 || password.length > 128)
      return res.status(400).json({ success: false, message: 'Password must be 6-128 characters' });

    const account = await AdminAccount.findById(req.params.id);
    if (!account) return res.status(404).json({ success: false, message: 'Second admin not found' });
    if ((account.adminType || 'second_admin') !== 'second_admin')
      return res.status(403).json({ success: false, message: 'Only Second Admin passwords can be changed here' });

    account.passwordHash = await hashPassword(password);
    await account.save();
    await audit(req.admin, 'SECOND_ADMIN_PASSWORD_RESET', 'Reset login password for Second Admin ' + account.username);

    res.json({
      success: true,
      message: 'Second Admin password updated successfully',
      admin: { id: String(account._id), username: account.username }
    });
  } catch (error) {
    console.error('Second admin password reset:', error.message);
    res.status(500).json({ success: false, message: 'Failed to change Second Admin password' });
  }
});

app.post('/api/admin/invite-codes', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const ownerId = String(req.body.ownerAdminId || '');
    if (!mongoose.isValidObjectId(ownerId))
      return res.status(400).json({ success: false, message: 'Valid second admin is required' });
    const owner = await AdminAccount.findOne({ _id: ownerId, active: true });
    if (!owner) return res.status(404).json({ success: false, message: 'Second admin not found or inactive' });

    let code = '';
    for (let i = 0; i < 10; i++) {
      code = crypto.randomBytes(5).toString('hex').toUpperCase();
      if (!(await AdminInviteCode.findOne({ code }))) break;
    }
    const invite = await AdminInviteCode.create({
      code,
      ownerAdminId: String(owner._id),
      ownerAdminUsername: owner.username,
      active: true
    });
    await audit(req.admin, 'INVITE_CODE_CREATE', `Invite ${code} for ${owner.username}`);
    res.status(201).json({ success: true, invite });
  } catch (error) {
    console.error('Create invite code:', error.message);
    res.status(500).json({ success: false, message: 'Failed to create invite code' });
  }
});

app.get('/api/admin/invite-codes', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const invites = await AdminInviteCode.find().sort({ createdAt: -1 }).lean();
    res.json({ success: true, invites });
  } catch (error) {
    console.error('List invite codes:', error.message);
    res.status(500).json({ success: false, message: 'Failed to load invite codes' });
  }
});

app.post('/api/admin/invite-codes/:id/revoke', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({ success: false, message: 'Invalid invite code id' });
    const invite = await AdminInviteCode.findByIdAndUpdate(
      req.params.id, { $set: { active: false } }, { new: true }
    );
    if (!invite) return res.status(404).json({ success: false, message: 'Invite code not found' });
    await audit(req.admin, 'INVITE_CODE_REVOKE', `Invite ${invite.code} revoked`);
    res.json({ success: true, invite });
  } catch (error) {
    console.error('Revoke invite code:', error.message);
    res.status(500).json({ success: false, message: 'Failed to revoke invite code' });
  }
});

const DEFAULT_TELEGRAM_SUPPORT_URL='https://t.me/Zonguru_support';
function normalizeTelegramSupportUrl(input){
  let value=String(input||'').trim();
  if(!value)value=DEFAULT_TELEGRAM_SUPPORT_URL;
  if(/^@?[A-Za-z0-9_]{5,32}$/.test(value)) value='https://t.me/'+value.replace(/^@/,'');
  if(!/^https?:\/\//i.test(value)) value='https://'+value;
  let parsed;try{parsed=new URL(value)}catch{return null}
  if(parsed.protocol!=='https:' || !['t.me','www.t.me'].includes(parsed.hostname.toLowerCase()) || !/^\/[A-Za-z0-9_]{5,32}\/?$/.test(parsed.pathname) || parsed.search || parsed.hash)return null;
  return 'https://t.me/'+parsed.pathname.split('/').filter(Boolean)[0];
}
app.get('/api/public/telegram-support',async(req,res)=>{
  try{
    const s=await PlatformSetting.findOne({key:'telegram_support_url'}).lean();
    res.set('Cache-Control','no-store');
    res.json({success:true,url:normalizeTelegramSupportUrl(s?.value?.url)||DEFAULT_TELEGRAM_SUPPORT_URL});
  }catch(e){res.json({success:true,url:DEFAULT_TELEGRAM_SUPPORT_URL});}
});
app.get('/api/admin/events',auth,async(req,res)=>{try{const r=await fetch(BACKEND_URL+'/api/public/events',{headers:{'Cache-Control':'no-store'}});const data=await r.json().catch(()=>({}));if(!r.ok||data.success!==true)return res.status(r.status||502).json({success:false,message:data.message||'Unable to load Events content'});res.json(data)}catch(e){res.status(502).json({success:false,message:'Platform backend unavailable'})}});
app.put('/api/admin/events',auth,async(req,res)=>{try{const bridge=String(process.env.BACKEND_BRIDGE_SECRET||'');if(!bridge)return res.status(503).json({success:false,message:'Backend bridge secret is not configured'});const r=await fetch(BACKEND_URL+'/api/internal/events',{method:'PUT',headers:{'Content-Type':'application/json','x-deposit-settings-key':bridge},body:JSON.stringify(req.body||{})});const data=await r.json().catch(()=>({}));if(!r.ok||data.success!==true)return res.status(r.status||502).json({success:false,message:data.message||'Unable to save Events content'});await audit(req.admin,'EVENTS_CONTENT_UPDATE','Updated Events page content');res.json(data)}catch(e){res.status(502).json({success:false,message:'Platform backend unavailable'})}});


function cleanVipChannelAdminItem(item){
  return {id:String(item._id),type:item.type,title:item.title||'',caption:item.caption||'',image:item.image||'',sortOrder:Number(item.sortOrder||0),active:item.active!==false,createdAt:item.createdAt||null,updatedAt:item.updatedAt||null};
}
function validVipChannelAdminImage(image){
  return typeof image==='string'&&/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/i.test(image)&&image.length<=500000;
}
app.get('/api/admin/vip-channel',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    const items=await VipChannelMedia.find().sort({type:1,sortOrder:1,createdAt:-1}).lean();
    res.set('Cache-Control','no-store');res.json({success:true,items:items.map(cleanVipChannelAdminItem)});
  }catch(e){console.error('Load VIP Channel images:',e.message);res.status(500).json({success:false,message:'Unable to load VIP Channel images'});}
});
app.post('/api/admin/vip-channel/items',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    const type=String(req.body?.type||'gallery'),title=String(req.body?.title||'').trim(),caption=String(req.body?.caption||'').trim(),image=String(req.body?.image||''),sortOrder=Number(req.body?.sortOrder||0),active=req.body?.active!==false;
    if(!['banner','entry','gallery'].includes(type))return res.status(400).json({success:false,message:'Choose a valid content type'});
    if(!title||title.length>120||caption.length>240)return res.status(400).json({success:false,message:'Title is required and text must be within the allowed length'});
    if(!validVipChannelAdminImage(image))return res.status(400).json({success:false,message:'Image must be PNG, JPG or WEBP and no larger than 500 KB after compression'});
    if(!Number.isInteger(sortOrder)||sortOrder<0||sortOrder>9999)return res.status(400).json({success:false,message:'Sort order must be between 0 and 9999'});
    if(await VipChannelMedia.countDocuments()>=24)return res.status(400).json({success:false,message:'VIP Channel supports up to 24 images'});
    const item=await VipChannelMedia.create({type,title,caption,image,sortOrder,active,updatedAt:new Date()});
    await audit(req.admin,'VIP_CHANNEL_CONTENT_UPDATE','Added VIP Channel image: '+title);
    res.json({success:true,item:cleanVipChannelAdminItem(item.toObject()),message:'VIP Channel image saved'});
  }catch(e){console.error('Create VIP Channel image:',e.message);res.status(500).json({success:false,message:'Unable to save VIP Channel image'});}
});
app.put('/api/admin/vip-channel/items/:id',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:'Invalid image id'});
    const update={updatedAt:new Date()};
    if(req.body?.type!==undefined){const type=String(req.body.type);if(!['banner','entry','gallery'].includes(type))return res.status(400).json({success:false,message:'Choose a valid content type'});update.type=type;}
    if(req.body?.title!==undefined){const title=String(req.body.title||'').trim();if(!title||title.length>120)return res.status(400).json({success:false,message:'Title is required and must be 120 characters or fewer'});update.title=title;}
    if(req.body?.caption!==undefined){const caption=String(req.body.caption||'').trim();if(caption.length>240)return res.status(400).json({success:false,message:'Caption must be 240 characters or fewer'});update.caption=caption;}
    if(req.body?.image!==undefined){const image=String(req.body.image||'');if(!validVipChannelAdminImage(image))return res.status(400).json({success:false,message:'Image must be PNG, JPG or WEBP and no larger than 500 KB after compression'});update.image=image;}
    if(req.body?.sortOrder!==undefined){const sortOrder=Number(req.body.sortOrder);if(!Number.isInteger(sortOrder)||sortOrder<0||sortOrder>9999)return res.status(400).json({success:false,message:'Sort order must be between 0 and 9999'});update.sortOrder=sortOrder;}
    if(req.body?.active!==undefined)update.active=req.body.active===true||String(req.body.active).toLowerCase()==='true';
    const item=await VipChannelMedia.findByIdAndUpdate(req.params.id,{$set:update},{new:true,runValidators:true});
    if(!item)return res.status(404).json({success:false,message:'VIP Channel image not found'});
    await audit(req.admin,'VIP_CHANNEL_CONTENT_UPDATE','Updated VIP Channel image: '+(item.title||String(item._id)));
    res.json({success:true,item:cleanVipChannelAdminItem(item.toObject()),message:'VIP Channel image updated'});
  }catch(e){console.error('Update VIP Channel image:',e.message);res.status(500).json({success:false,message:'Unable to update VIP Channel image'});}
});
app.delete('/api/admin/vip-channel/items/:id',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:'Invalid image id'});
    const item=await VipChannelMedia.findByIdAndDelete(req.params.id);
    if(!item)return res.status(404).json({success:false,message:'VIP Channel image not found'});
    await audit(req.admin,'VIP_CHANNEL_CONTENT_UPDATE','Deleted VIP Channel image: '+(item.title||String(item._id)));
    res.json({success:true,deleted:true});
  }catch(e){console.error('Delete VIP Channel image:',e.message);res.status(500).json({success:false,message:'Unable to delete VIP Channel image'});}
});

app.get('/api/admin/telegram-support',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{const s=await PlatformSetting.findOne({key:'telegram_support_url'}).lean();res.json({success:true,url:normalizeTelegramSupportUrl(s?.value?.url)||DEFAULT_TELEGRAM_SUPPORT_URL})}
  catch(e){res.status(500).json({success:false,message:'Failed to load Telegram CS account'})}
});
app.put('/api/admin/telegram-support',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  const url=normalizeTelegramSupportUrl(req.body?.url);
  if(!url)return res.status(400).json({success:false,message:'Enter a valid Telegram t.me username link, e.g. https://t.me/Zonguru_support'});
  try{
    await PlatformSetting.findOneAndUpdate({key:'telegram_support_url'},{$set:{value:{url},updatedAt:new Date()}},{upsert:true,new:true,setDefaultsOnInsert:true});
    await audit(req.admin,'TELEGRAM_SUPPORT_UPDATE','Updated Telegram Customer Service link to '+url);
    res.json({success:true,url,message:'Telegram CS account saved'});
  }catch(e){res.status(500).json({success:false,message:'Failed to save Telegram CS account'})}
});


const DEFAULT_PLATFORM_BRANDING={name:'Sweet',logoDataUrl:''};
const MAX_PLATFORM_LOGO_BYTES=2*1024*1024;
function cleanPlatformBranding(value){
  const stored=value&&typeof value==='object'?value:{};
  const rawName=String(stored.name||DEFAULT_PLATFORM_BRANDING.name).trim();
  const name=(/^zonguru$/i.test(rawName)||/^vip channel$/i.test(rawName)?DEFAULT_PLATFORM_BRANDING.name:rawName).slice(0,40)||DEFAULT_PLATFORM_BRANDING.name;
  const logoDataUrl=typeof stored.logoDataUrl==='string'&&/^data:image\/(png|jpeg|webp|gif);base64,/i.test(stored.logoDataUrl)?stored.logoDataUrl:'';
  return {name,logoDataUrl};
}
app.get('/api/public/branding',async(req,res)=>{
  res.set('Cache-Control','no-store, no-cache, must-revalidate');
  try{
    const setting=await PlatformSetting.findOne({key:'platform_branding'}).lean();
    res.json({success:true,branding:cleanPlatformBranding(setting?.value)});
  }catch(error){
    console.error('Public platform branding:',error.message);
    res.json({success:true,branding:DEFAULT_PLATFORM_BRANDING});
  }
});
app.get('/api/admin/branding',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    const setting=await PlatformSetting.findOne({key:'platform_branding'}).lean();
    res.set('Cache-Control','no-store');
    res.json({success:true,branding:cleanPlatformBranding(setting?.value)});
  }catch(error){
    console.error('Load platform branding:',error.message);
    res.status(500).json({success:false,message:'Failed to load platform branding'});
  }
});
app.put('/api/admin/branding',auth,async(req,res)=>{
  if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
  try{
    const body=req.body&&typeof req.body==='object'?req.body:{};
    const name=String(body.name||'').trim();
    if(name.length<2||name.length>40)
      return res.status(400).json({success:false,message:'Platform name must be 2 to 40 characters'});
    const current=await PlatformSetting.findOne({key:'platform_branding'}).lean();
    let logoDataUrl=typeof body.logoDataUrl==='string'?body.logoDataUrl.trim():String(current?.value?.logoDataUrl||'');
    if(logoDataUrl){
      const match=logoDataUrl.match(/^data:image\/(png|jpeg|webp|gif);base64,([A-Za-z0-9+/]+={0,2})$/i);
      if(!match)return res.status(400).json({success:false,message:'Logo must be PNG, JPG, WEBP or GIF'});
      const bytes=Buffer.from(match[2],'base64');
      if(!bytes.length||bytes.length>MAX_PLATFORM_LOGO_BYTES)
        return res.status(400).json({success:false,message:'Logo image must be no larger than 2 MB'});
    }
    const branding={name,logoDataUrl};
    await PlatformSetting.findOneAndUpdate(
      {key:'platform_branding'},
      {$set:{value:branding,updatedAt:new Date()}},
      {upsert:true,new:true,setDefaultsOnInsert:true}
    );
    await audit(req.admin,'PLATFORM_BRANDING_UPDATE','Updated platform name and logo');
    res.set('Cache-Control','no-store');
    res.json({success:true,branding,message:'Platform branding saved'});
  }catch(error){
    console.error('Save platform branding:',error.stack||error.message);
    res.status(500).json({success:false,message:'Failed to save platform branding'});
  }
});

const DEPOSIT_ADDRESS_DEFAULTS={'USDT-TRC20':'TS3fFhpyCECAtEnV7gurRyojgKVznieun5','USDT-ERC20':'0x84a872810ab213eacb8ac8e9e962faf34cd9a72b','ETH-ERC20':'0x84a872810ab213eacb8ac8e9e962faf34cd9a72b','BTC-BTC':'176xzWWVLW5KsHoikVPatuinJJ6vMrvifW'};
app.get('/api/admin/deposit-addresses', auth, async (req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});const s=await PlatformSetting.findOne({key:'deposit_addresses'}).lean();res.json({success:true,addresses:{...DEPOSIT_ADDRESS_DEFAULTS,...(s?.value||{})}})}catch(e){console.error('Load deposit addresses:',e.message);res.status(500).json({success:false,message:'Failed to load deposit addresses'})}});
app.put('/api/admin/deposit-addresses', auth, async (req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});const body=req.body||{};const addresses={};for(const k of Object.keys(DEPOSIT_ADDRESS_DEFAULTS)){const v=String(body[k]??'').trim();if(!v)return res.status(400).json({success:false,message:'All deposit addresses are required.'});addresses[k]=v}const s=await PlatformSetting.findOneAndUpdate({key:'deposit_addresses'},{$set:{value:addresses,updatedAt:new Date()}},{upsert:true,new:true,setDefaultsOnInsert:true});await audit(req.admin,'DEPOSIT_ADDRESSES_UPDATE','Updated all deposit addresses');res.json({success:true,addresses:s.value})}catch(e){console.error('Save deposit addresses:',e.stack||e.message);res.status(500).json({success:false,message:'Failed to save deposit addresses'})}});


/* Admin data is handled directly against the same Zonguru MongoDB used by the platform backend.
   Keep these routes local so admin actions do not depend on a missing /api/internal bridge. */
/* Core platform data is authoritative in the deployed Zonguru backend database. */
const BACKEND_URL=String(process.env.BACKEND_URL||'https://zonguru-vip-staging-backend.onrender.com').replace(/\/$/,'');
async function proxyBackend(req,res,targetPath){
  try{
    const headers={'Content-Type':'application/json'};
    if(req.headers.authorization) headers.Authorization=req.headers.authorization;
    const bridge=String(process.env.BACKEND_BRIDGE_SECRET||'');
    if(bridge) headers['x-deposit-settings-key']=bridge;
    const opts={method:req.method,headers};
    if(!['GET','HEAD'].includes(req.method)) opts.body=JSON.stringify(req.body||{});
    const r=await fetch(BACKEND_URL+targetPath,opts);
    const text=await r.text();
    let data;try{data=JSON.parse(text)}catch{data={success:false,message:'Backend returned non-JSON response'}}
    return res.status(r.status).json(data);
  }catch(e){console.error('Backend proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable'});}
}
app.use('/api/admin', auth, async (req,res,next)=>{
  const p=req.path;
  // Activation profit settings live in the authoritative platform backend.
  if(p==='/vip-channel/activation-settings' && ['GET','PUT'].includes(req.method)){
    if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
    return proxyBackend(req,res,'/api/admin'+p);
  }
  // VIP Channel gallery management is stored in the platform backend.
  if((p==='/vip-channel' && req.method==='GET') || (p==='/vip-channel/items' && req.method==='POST') || (p.startsWith('/vip-channel/items/') && ['PUT','DELETE'].includes(req.method))){
    if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main admin only'});
    const result=await proxyBackend(req,res,'/api/admin'+p);
    if(req.method!=='GET')await audit(req.admin,'VIP_CHANNEL_MEDIA_CHANGE','Changed VIP Channel gallery media',{});
    return result;
  }
  // Route VIP Channel PIN changes through the platform backend and enforce
  // the same user ownership boundary used by other sensitive account changes.
  const vipPinResetMatch=p.match(/^\/users\/([^/]+)\/reset-vip-channel-pin$/);
  if(vipPinResetMatch && req.method==='POST'){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization)headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const raw=await listResponse.text();let listData={};try{listData=JSON.parse(raw)}catch{}
      if(!listResponse.ok||listData.success!==true||!Array.isArray(listData.users))
        return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(vipPinResetMatch[1])&&u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req)&&String(target.ownerAdminId||'')!==String(req.admin.id))
        return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){console.error('VIP Channel PIN reset proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; PIN was not confirmed changed'});}
  }
  const txPath=p==='/transactions' || p.startsWith('/transactions/');
  const productPath=p.startsWith('/products');
  // User and Customer Service routes are handled locally below against the
  // shared admin MongoDB. Do not proxy them to the platform backend, because
  // the platform backend does not expose the admin chat/user-control routes.
  // Transactions must stay on this server so second-admin ownership
  // checks are applied to lists and approve/reject actions. Only proof-image
  // reads are proxied to the platform backend.
  const isCore=(txPath&&(req.method==='GET'||req.method==='POST'))
    ||((req.method==='GET'||req.method==='POST')&&productPath)
    ||((req.method==='GET'||req.method==='PUT'||req.method==='PATCH'||req.method==='DELETE')&&p==='/deposit-addresses');
  const ruleMatch=p.match(/^\/users\/([^/]+)\/insufficient-balance$/);
  if(ruleMatch && (req.method==='GET' || req.method==='POST')){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok || listData.success!==true || !Array.isArray(listData.users))
        return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(ruleMatch[1]) && u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req) && String(target.ownerAdminId||'')!==String(req.admin.id))
        return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){console.error('Insufficient-balance proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; insufficient-balance rule was not changed'});}
  }
  const spinTicketMatch=p.match(/^\/users\/([^/]+)\/lucky-spin\/tickets$/);
  if(spinTicketMatch && (req.method==='POST')){
    try{
      const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok||listData.success!==true||!Array.isArray(listData.users))return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(spinTicketMatch[1])&&u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req)&&String(target.ownerAdminId||'')!==String(req.admin.id))return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      const result=await fetch(BACKEND_URL+'/api/admin/users/'+encodeURIComponent(spinTicketMatch[1])+'/lucky-spin/tickets',{method:'POST',headers,body:JSON.stringify(req.body||{})});
      const raw=await result.text();let data;try{data=JSON.parse(raw)}catch{data={success:false,message:'Backend returned non-JSON response'}};
      if(result.ok&&data.success===true)await audit(req.admin,'LUCKY_SPIN_TICKETS_UPDATE','Adjusted Lucky Spin tickets for '+target.username,{targetUserId:spinTicketMatch[1],delta:Number(req.body?.delta||0),freeTickets:data.freeTickets});
      return res.status(result.status).json(data);
    }catch(e){console.error('Lucky Spin ticket proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; tickets were not changed'});}
  }
  const wheelSettingMatch=p.match(/^\/users\/([^/]+)\/lucky-spin\/setting$/);
  if(wheelSettingMatch && req.method==='POST'){
    try{
      const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok||listData.success!==true||!Array.isArray(listData.users))return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(wheelSettingMatch[1])&&u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req)&&String(target.ownerAdminId||'')!==String(req.admin.id))return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      const result=await fetch(BACKEND_URL+'/api/admin/users/'+encodeURIComponent(wheelSettingMatch[1])+'/lucky-spin/setting',{method:'POST',headers,body:JSON.stringify(req.body||{})});
      const raw=await result.text();let data;try{data=JSON.parse(raw)}catch{data={success:false,message:'Backend returned non-JSON response'}};
      if(result.ok&&data.success===true)await audit(req.admin,'LUCKY_SPIN_SETTING_UPDATE','Updated Lucky Spin wheel setting for '+target.username,{targetUserId:wheelSettingMatch[1],mode:data.mode});
      return res.status(result.status).json(data);
    }catch(e){console.error('Lucky Spin setting proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; wheel setting was not changed'});}
  }
  const passwordResetMatch=p.match(/^\/users\/([^/]+)\/reset-password$/);
  if(passwordResetMatch && req.method==='POST'){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok || listData.success!==true || !Array.isArray(listData.users))
        return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(passwordResetMatch[1]) && u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req) && String(target.ownerAdminId||'')!==String(req.admin.id))
        return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      await audit(req.admin,'USER_PASSWORD_RESET_REQUEST',`Requested platform login password reset for user ${target.username}`,{targetUserId:passwordResetMatch[1]});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){console.error('User password-reset proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; password was not confirmed changed'});}
  }
  if(p.startsWith('/users/') && p.endsWith('/bank-accounts') && req.method==='PUT'){
    try{
      const userId=p.split('/')[2];
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const listResponse=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const listText=await listResponse.text();let listData={};try{listData=JSON.parse(listText)}catch{}
      if(!listResponse.ok || listData.success!==true || !Array.isArray(listData.users))
        return res.status(listResponse.status||502).json({success:false,message:listData.message||'Unable to verify user in platform backend'});
      const target=listData.users.find(u=>String(u._id||u.id)===String(userId) && u.role==='user');
      if(!target)return res.status(404).json({success:false,message:'User not found in platform backend'});
      if(!isSuperAdmin(req) && String(target.ownerAdminId||'')!==String(req.admin.id))
        return res.status(403).json({success:false,message:'This user is outside your invite-code scope'});
      await audit(req.admin,'USER_BANK_ACCOUNTS_UPDATE_REQUEST','Requested bank information update for '+target.username,{targetUserId:userId});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){
      console.error('User bank-accounts proxy:',e.stack||e.message);
      return res.status(502).json({success:false,message:'Main backend unavailable; bank information was not confirmed saved'});
    }
  }
  if(!isCore) return next();
  if(p==='/deposit-addresses'){
    if(req.method==='GET') return proxyBackend(req,res,'/api/public/deposit-addresses');
    return proxyBackend(req,res,'/api/internal/deposit-addresses');
  }
  // Read legacy transaction/chat records from both the Admin DB and the
  // deployed platform backend. This preserves older records if they were
  // written before the two services were separated.
  if(req.method==='GET' && p==='/chat-users'){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const r=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const text=await r.text(); let remote={}; try{remote=JSON.parse(text)}catch{}
      const remoteUsers=Array.isArray(remote.users)?remote.users:[];
      const localUsers=await User.find(scopedUserFilter(req)).select('-passwordHash').sort({createdAt:-1}).lean();
      const merged=[...remoteUsers,...localUsers],seen=new Set();
      const users=merged.filter(u=>{const id=String(u._id||u.id||'');if(!id||seen.has(id))return false;seen.add(id);return true;});
      return res.json({success:true,users});
    }catch(e){
      const users=await User.find(scopedUserFilter(req)).select('-passwordHash').sort({createdAt:-1}).lean();
      return res.json({success:true,users});
    }
  }
  if(req.method==='POST' && p.startsWith('/users/') && p.endsWith('/task-reset')){
    try{
      const id=p.split('/')[2];
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const list=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
      const body=await list.text(); let data={}; try{data=JSON.parse(body)}catch{}
      const user=(Array.isArray(data.users)?data.users:[]).find(u=>String(u._id||u.id)===String(id));
      if(!user)return res.status(404).json({success:false,message:'User not found'});
      const r=await fetch(BACKEND_URL+'/api/admin/users/'+id+'/vip',{method:'POST',headers,body:JSON.stringify({vipLevel:Number(user.vipLevel||0)})});
      const text=await r.text(); let out; try{out=JSON.parse(text)}catch{out={success:false,message:'Backend returned non-JSON response'}}
      return res.status(r.status).json(r.ok?{...out,taskReset:true,message:'Task reset to 0. Previous orders and profits were preserved.'}:out);
    }catch(e){return res.status(502).json({success:false,message:'Main backend unavailable'});}
  }
  if(req.method==='GET' && p==='/transactions'){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const [r,userResponse]=await Promise.all([
        fetch(BACKEND_URL+'/api/admin/transactions',{method:'GET',headers}),
        fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers})
      ]);
      const [txText,userText]=await Promise.all([r.text(),userResponse.text()]);
      let remote={},userData={};try{remote=JSON.parse(txText)}catch{}try{userData=JSON.parse(userText)}catch{}
      if(!r.ok||remote.success!==true||!Array.isArray(remote.transactions))
        return res.status(r.status||502).json({success:false,message:remote.message||'Unable to load transactions from platform backend'});
      if(!userResponse.ok||userData.success!==true||!Array.isArray(userData.users))
        return res.status(userResponse.status||502).json({success:false,message:userData.message||'Unable to verify transaction ownership'});
      const visibleUsers=userData.users.filter(u=>u.role==='user'&&(isSuperAdmin(req)||String(u.ownerAdminId||'')===String(req.admin.id)));
      const visibleIds=new Set(visibleUsers.map(u=>String(u._id||u.id)));
      const remoteRows=remote.transactions.filter(t=>isSuperAdmin(req)||visibleIds.has(String(t.userId?._id||t.userId||'')));
      const local=await Transaction.find(isSuperAdmin(req)?{}:{userId:{$in:[...visibleIds]}}).sort({createdAt:-1}).limit(500).lean();

      // The Admin service may still contain legacy copies of transactions that
      // are now served by the platform backend. Their Mongo IDs can differ even
      // when they represent the same user submission. Keep the platform copy
      // and suppress only matching cross-database legacy copies; never collapse
      // two rows that both came from the same source.
      const transactionType=t=>{
        const type=String(t?.type||'').trim().toLowerCase();
        return type==='withdraw'?'withdrawal':type;
      };
      const canonicalValue=value=>{
        if(Array.isArray(value))return value.map(canonicalValue);
        if(value&&typeof value==='object'){
          return Object.keys(value).sort().reduce((out,key)=>{out[key]=canonicalValue(value[key]);return out;},{});
        }
        return value;
      };
      const stableDetails=t=>{
        const value=t?.details;
        if(!value||typeof value!=='object')return '';
        return JSON.stringify(canonicalValue(value));
      };
      const isLegacyCopyOfRemote=(legacy,current)=>{
        const legacyId=String(legacy?._id||legacy?.id||'');
        const currentId=String(current?._id||current?.id||'');
        if(legacyId&&currentId&&legacyId===currentId)return true;

        const legacyUser=String(legacy?.userId?._id||legacy?.userId||'');
        const currentUser=String(current?.userId?._id||current?.userId||'');
        if(!legacyUser||legacyUser!==currentUser)return false;
        if(transactionType(legacy)!==transactionType(current))return false;

        const legacyAmount=Number(legacy?.amount),currentAmount=Number(current?.amount);
        if(!Number.isFinite(legacyAmount)||!Number.isFinite(currentAmount)||
           Math.round(legacyAmount*100)!==Math.round(currentAmount*100))return false;
        const legacyCurrency=String(legacy?.currency||'USDT').trim().toUpperCase();
        const currentCurrency=String(current?.currency||'USDT').trim().toUpperCase();
        if(legacyCurrency!==currentCurrency)return false;

        const legacyTime=new Date(legacy?.createdAt||0).getTime();
        const currentTime=new Date(current?.createdAt||0).getTime();
        if(!Number.isFinite(legacyTime)||!Number.isFinite(currentTime)||!legacyTime||!currentTime||
           Math.abs(legacyTime-currentTime)>15000)return false;

        const legacyMethod=String(legacy?.method||'').trim().toLowerCase();
        const currentMethod=String(current?.method||'').trim().toLowerCase();
        if(legacyMethod&&currentMethod&&legacyMethod!==currentMethod)return false;

        const legacyDetails=stableDetails(legacy),currentDetails=stableDetails(current);
        if(legacyDetails&&currentDetails&&legacyDetails!==currentDetails)return false;

        const legacyProof=String(legacy?.proofImage||legacy?.details?.proofImage||legacy?.details?.screenshot||'');
        const currentProof=String(current?.proofImage||current?.details?.proofImage||current?.details?.screenshot||'');
        if(legacyProof&&currentProof&&legacyProof!==currentProof)return false;

        const legacyDebit=Number(legacy?.debitedAmount||0),currentDebit=Number(current?.debitedAmount||0);
        if(legacyDebit>0&&currentDebit>0&&Math.round(legacyDebit*100)!==Math.round(currentDebit*100))return false;
        const legacyDebitCurrency=String(legacy?.debitedCurrency||'').trim().toUpperCase();
        const currentDebitCurrency=String(current?.debitedCurrency||'').trim().toUpperCase();
        if(legacyDebitCurrency&&currentDebitCurrency&&legacyDebitCurrency!==currentDebitCurrency)return false;

        return true;
      };
      const legacyOnly=local.filter(legacy=>!remoteRows.some(current=>isLegacyCopyOfRemote(legacy,current)));
      const transactions=[...remoteRows,...legacyOnly]
        .sort((a,b)=>new Date(b.createdAt||0)-new Date(a.createdAt||0)).slice(0,500);
      return res.json({success:true,transactions});
    }catch(e){
      console.error('Load transactions from platform backend:',e.message);
      return res.status(502).json({success:false,message:'Unable to load current platform transactions'});
    }
  }
if(txPath&&req.method==='POST'&&(p.endsWith('/approve')||p.endsWith('/reject'))){
    try{
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization)headers.Authorization=req.headers.authorization;
      const id=p.split('/')[2];
      const [r,userResponse]=await Promise.all([
        fetch(BACKEND_URL+'/api/admin/transactions',{method:'GET',headers}),
        fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers})
      ]);
      const [txText,userText]=await Promise.all([r.text(),userResponse.text()]);
      let remote={},userData={};try{remote=JSON.parse(txText)}catch{}try{userData=JSON.parse(userText)}catch{}
      if(!r.ok||!Array.isArray(remote.transactions)||!userResponse.ok||!Array.isArray(userData.users))
        return res.status(502).json({success:false,message:'Unable to verify this transaction with the platform backend'});
      const transaction=remote.transactions.find(t=>String(t._id||t.id)===id);
      if(!transaction)return res.status(404).json({success:false,message:'Transaction not found in platform backend'});
      const user=userData.users.find(u=>String(u._id||u.id)===String(transaction.userId?._id||transaction.userId||''));
      if(!user||user.role!=='user'||(!isSuperAdmin(req)&&String(user.ownerAdminId||'')!==String(req.admin.id)))
        return res.status(403).json({success:false,message:'This transaction is outside your admin scope'});
      return proxyBackend(req,res,'/api/admin'+p);
    }catch(e){
      console.error('Review platform transaction:',e.message);
      return res.status(502).json({success:false,message:'Unable to review transaction with the platform backend'});
    }
  }
  if(req.method==='GET' && p.startsWith('/chat/')){
    try{
      const userId=p.split('/')[2];
      const headers={'Content-Type':'application/json'};
      if(req.headers.authorization) headers.Authorization=req.headers.authorization;
      const r=await fetch(BACKEND_URL+p,{method:'GET',headers});
      const text=await r.text(); let remote={}; try{remote=JSON.parse(text)}catch{}
      const local=await Message.find({userId}).sort({createdAt:1}).lean();
      const merged=[...(Array.isArray(remote.messages)?remote.messages:[]),...local];
      const seen=new Set();
      const messages=merged.filter(m=>{
        const key=String(m._id||'')+'|'+String(m.userId||'')+'|'+String(m.createdAt||'')+'|'+String(m.sender||'')+'|'+String(m.text||'');
        if(seen.has(key))return false; seen.add(key); return true;
      }).sort((a,b)=>new Date(a.createdAt||0)-new Date(b.createdAt||0));
      return res.status(r.ok?200:r.status).json({success:r.ok||messages.length>0,messages});
    }catch(e){
      const messages=await Message.find({userId:p.split('/')[2]}).sort({createdAt:1});
      return res.json({success:true,messages});
    }
  }
  return proxyBackend(req,res,'/api/admin'+p);
});



app.post('/api/admin/notifications',auth,async(req,res)=>{
  try{
    const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
    const response=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
    const raw=await response.text();let data={};try{data=JSON.parse(raw)}catch{}
    if(!response.ok||data.success!==true||!Array.isArray(data.users))return res.status(response.status||502).json({success:false,message:data.message||'Unable to verify notification recipients'});
    let allowed=data.users.filter(u=>u.role==='user');if(!isSuperAdmin(req))allowed=allowed.filter(u=>String(u.ownerAdminId||'')===String(req.admin.id));
    const requested=String(req.body?.target||'all'),ids=requested==='all'?allowed.map(u=>String(u._id||u.id)):Array.isArray(req.body?.userIds)?req.body.userIds.map(String):[];
    const valid=ids.filter(id=>allowed.some(u=>String(u._id||u.id)===id));
    if(!valid.length)return res.status(400).json({success:false,message:'No eligible users selected for this admin scope'});
    const body={...(req.body||{}),target:'selected',userIds:valid};
    const r=await fetch(BACKEND_URL+'/api/admin/notifications',{method:'POST',headers,body:JSON.stringify(body)});
    const rawResult=await r.text();let result={};try{result=JSON.parse(rawResult)}catch{}
    return res.status(r.status).json(result);
  }catch(e){console.error('Admin notification proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; notification was not sent'});}
});

app.get('/api/admin/bonuses',auth,async(req,res)=>{
  return proxyBackend(req,res,'/api/admin/bonuses');
});
app.post('/api/admin/bonuses',auth,async(req,res)=>{
  try{
    const headers={'Content-Type':'application/json'};if(req.headers.authorization)headers.Authorization=req.headers.authorization;
    const response=await fetch(BACKEND_URL+'/api/admin/users',{method:'GET',headers});
    const raw=await response.text();let data={};try{data=JSON.parse(raw)}catch{}
    if(!response.ok||data.success!==true||!Array.isArray(data.users))return res.status(response.status||502).json({success:false,message:data.message||'Unable to verify bonus recipients'});
    let allowed=data.users.filter(u=>u.role==='user');
    if(!isSuperAdmin(req))allowed=allowed.filter(u=>String(u.ownerAdminId||'')===String(req.admin.id));
    const requested=String(req.body?.target||'all');
    const ids=requested==='all'?allowed.map(u=>String(u._id||u.id)):Array.isArray(req.body?.userIds)?req.body.userIds.map(String):[];
    const valid=ids.filter(id=>allowed.some(u=>String(u._id||u.id)===id));
    if(!valid.length)return res.status(400).json({success:false,message:'No eligible users selected for this admin scope'});
    const body={...(req.body||{}),target:'selected',userIds:valid};
    const r=await fetch(BACKEND_URL+'/api/admin/bonuses',{method:'POST',headers,body:JSON.stringify(body)});
    const rawResult=await r.text();let result={};try{result=JSON.parse(rawResult)}catch{}
    return res.status(r.status).json(result);
  }catch(e){console.error('Bonus admin proxy:',e.message);return res.status(502).json({success:false,message:'Main backend unavailable; bonus was not sent'});}
});

app.get('/api/admin/users', auth, async (req, res) => {
  try {
    // User accounts and their balances are authoritative in the platform backend.
    // Never display the admin server's potentially stale local copy as the balance source.
    const headers = { 'Content-Type': 'application/json' };
    if (req.headers.authorization) headers.Authorization = req.headers.authorization;
    const remote = await fetch(BACKEND_URL + '/api/admin/users', { method: 'GET', headers });
    const rawText = await remote.text();
    let result;
    try { result = JSON.parse(rawText); }
    catch { result = { success: false, message: 'Backend returned non-JSON response' }; }
    if (!remote.ok || result.success !== true || !Array.isArray(result.users)) {
      return res.status(remote.status || 502).json({
        success: false,
        message: result.message || 'Unable to load authoritative users from platform backend'
      });
    }
    let users = result.users.filter(user =>
      user.role === 'user' &&
      (isSuperAdmin(req) || String(user.ownerAdminId || '') === String(req.admin.id))
    );
    // Only Main Admin receives the originating Second Admin name.
    if (isSuperAdmin(req)) {
      const ownerIds = [...new Set(users.map(u => String(u.ownerAdminId || '')).filter(Boolean))];
      const owners = ownerIds.length
        ? await AdminAccount.find({ _id: { $in: ownerIds } }).select('username').lean()
        : [];
      const ownerNames = new Map(owners.map(a => [String(a._id), a.username]));
      users = users.map(user => ({
        ...user,
        secondAdminName: ownerNames.get(String(user.ownerAdminId || '')) || user.ownerAdminUsername || ''
      }));
    }
    return res.json({ success: true, users, source: 'platform-backend' });
  } catch (error) {
    console.error('Load users from platform backend:', error.message);
    return res.status(502).json({ success: false, message: 'Main backend unavailable; user balances were not loaded from a stale copy' });
  }
});

const ADMIN_CURRENCY_RATES={USDT:1,USD:1,MXN:18.5,EUR:0.86,GBP:0.75,CAD:1.38,AUD:1.51,JPY:148,CNY:7.1,SGD:1.28,THB:32.5,MYR:4.25,BRL:5.35,INR:88,EGP:51.75};
function adminCurrency(v){const c=String(v||'USDT').trim().toUpperCase();return Object.prototype.hasOwnProperty.call(ADMIN_CURRENCY_RATES,c)?c:'USDT'}
function toUSDT(amount,currency){const c=adminCurrency(currency);return Number(amount||0)/(ADMIN_CURRENCY_RATES[c]||1)}
async function adjustBalance(req, res) {
  try {
    const rawDelta = Number(req.body.amount ?? req.body.delta);
    if (!Number.isFinite(rawDelta) || rawDelta === 0) {
      return res.status(400).json({ success: false, message: 'Enter a non-zero balance change' });
    }
    const inputCurrency = adminCurrency(req.body.currency || 'USDT');
    const headers = { 'Content-Type': 'application/json' };
    if (req.headers.authorization) headers.Authorization = req.headers.authorization;

    // Confirm the selected account exists in the authoritative backend and
    // enforce the second-admin ownership boundary before changing its balance.
    const listResponse = await fetch(BACKEND_URL + '/api/admin/users', { method: 'GET', headers });
    const listText = await listResponse.text();
    let listResult;
    try { listResult = JSON.parse(listText); }
    catch { listResult = { success: false, message: 'Backend returned non-JSON response' }; }
    if (!listResponse.ok || listResult.success !== true || !Array.isArray(listResult.users)) {
      return res.status(listResponse.status || 502).json({
        success: false,
        message: listResult.message || 'Unable to verify user in platform backend; balance was not changed'
      });
    }
    const target = listResult.users.find(user => String(user._id || user.id) === String(req.params.id) && user.role === 'user');
    if (!target) return res.status(404).json({ success: false, message: 'User not found in platform backend' });
    if (!isSuperAdmin(req) && String(target.ownerAdminId || '') !== String(req.admin.id)) {
      return res.status(403).json({ success: false, message: 'This user is outside your invite-code scope' });
    }

    const remote = await fetch(BACKEND_URL + '/api/admin/users/' + encodeURIComponent(req.params.id) + '/balance', {
      method: 'POST',
      headers,
      body: JSON.stringify({ amount: rawDelta, currency: inputCurrency })
    });
    const rawText = await remote.text();
    let result;
    try { result = JSON.parse(rawText); }
    catch { result = { success: false, message: 'Backend returned non-JSON response' }; }

    if (!remote.ok || result.success !== true) {
      return res.status(remote.status || 502).json({
        success: false,
        message: result.message || 'The platform backend did not confirm the balance update. No balance was changed by the admin server.'
      });
    }

    const usdtDelta = Number(result.amount ?? result.conversion?.usdtAmount ?? toUSDT(rawDelta, inputCurrency));
    const newBalance = Number(result.newBalance ?? result.balances?.USDT ?? result.user?.balances?.USDT ?? result.user?.balance ?? 0);
    const targetId = result.user?.id || result.user?._id || target._id;
    await audit(req.admin, usdtDelta > 0 ? 'BALANCE_ADD' : 'BALANCE_SUBTRACT',
      `${usdtDelta > 0 ? '+' : ''}${usdtDelta.toFixed(2)} USDT primary balance; input ${rawDelta.toFixed(2)} ${inputCurrency}; backend-confirmed balance ${newBalance.toFixed(2)} USDT`,
      { targetUserId: targetId });

    return res.json({
      ...result,
      success: true,
      conversion: { inputAmount: rawDelta, inputCurrency, usdtAmount: usdtDelta },
      source: 'platform-backend'
    });
  } catch (error) {
    console.error('Balance update proxy:', error.message);
    return res.status(502).json({
      success: false,
      message: 'Main backend unavailable. The balance was not changed by the admin server; check the user account before retrying.'
    });
  }
}
app.post('/api/admin/users/:id/balance-adjust', auth, adjustBalance);
app.post('/api/admin/users/:id/balance', auth, adjustBalance);

app.get('/api/admin/users/:id/insufficient-balance', auth, async (req, res) => {
  try {
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    res.json({ success: true, rule: { enabled: Boolean(user.insufficientBalanceEnabled), taskNumber: Number(user.insufficientBalanceTaskNumber || 0), requiredAmount: Number(user.insufficientBalanceRequiredAmount || 0), commissionMultiplier: Number(user.insufficientBalanceCommissionMultiplier || 1) } });
  } catch (error) {
    console.error('Read user insufficient-balance rule:', error.message);
    res.status(500).json({ success: false, message: 'Failed to load user insufficient-balance rule' });
  }
});

app.post('/api/admin/users/:id/insufficient-balance', auth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid user id' });
    const enabled = req.body.enabled === true || String(req.body.enabled).toLowerCase() === 'true';
    const taskNumber = Number(req.body.taskNumber || 0);
    const requiredAmount = Number(req.body.requiredAmount || 0);
    const commissionMultiplier = Number(req.body.commissionMultiplier || 1);
    if (enabled && (!Number.isInteger(taskNumber) || taskNumber < 1 || taskNumber > 5)) return res.status(400).json({ success: false, message: 'Task number must be between 1 and 5' });
    if (enabled && (!Number.isFinite(requiredAmount) || requiredAmount <= 0)) return res.status(400).json({ success: false, message: 'Required amount must be greater than 0' });
    if (enabled && (!Number.isFinite(commissionMultiplier) || commissionMultiplier < 1 || commissionMultiplier > 20)) return res.status(400).json({ success: false, message: 'Commission multiplier must be between 1 and 20x' });
    const set = { insufficientBalanceEnabled: enabled, insufficientBalanceTaskNumber: enabled ? taskNumber : 0, insufficientBalanceRequiredAmount: enabled ? Number(requiredAmount.toFixed(2)) : 0, insufficientBalanceCommissionMultiplier: enabled ? Number(commissionMultiplier) : 1 };
    const user = await User.findOneAndUpdate({ ...scopedUserFilter(req), _id: req.params.id }, { $set: set }, { new: true, runValidators: true });
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    await audit(req.admin, 'USER_INSUFFICIENT_BALANCE_RULE', enabled ? `user=${user.username}; task=${taskNumber}; required=${requiredAmount}; commission=${commissionMultiplier}x` : `user=${user.username}; disabled`, { targetUserId: user._id });
    res.json({ success: true, message: enabled ? `Insufficient-balance rule enabled for ${user.username} — Task ${taskNumber}` : 'Insufficient-balance rule disabled for this user', user: cleanUser(user) });
  } catch (error) {
    console.error('User insufficient-balance rule:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'User insufficient-balance rule update failed' });
  }
});

app.post('/api/admin/users/:id/financial-settings', auth, async (req, res) => {
  try {
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    const frozenAmount = Number(req.body.frozenAmount);
    const creditScore = Number(req.body.creditScore);
    if (!Number.isFinite(frozenAmount) || frozenAmount < 0)
      return res.status(400).json({ success: false, message: 'Frozen amount must be 0 or greater' });
    if (!Number.isFinite(creditScore) || creditScore < 0 || creditScore > 100)
      return res.status(400).json({ success: false, message: 'Credit score must be between 0 and 100' });
    user.frozenAmount = Number(frozenAmount.toFixed(2));
    user.creditScore = Number(creditScore.toFixed(0));
    await user.save();
    await audit(req.admin, 'FINANCIAL_SETTINGS_UPDATE',
      `Frozen Amount=${user.frozenAmount}; Credit Score=${user.creditScore}`, { targetUserId: user._id });
    res.json({ success: true, message: 'Financial settings updated', user: cleanUser(user) });
  } catch (error) {
    console.error('Financial settings:', error.message);
    res.status(500).json({ success: false, message: 'Financial settings update failed' });
  }
});

app.post('/api/admin/users/:id/currency', auth, async (req, res) => {
  try {
    const currency = String(req.body?.currency || 'USDT').trim().toUpperCase();
    if (!['USDT','BTC','ETH'].includes(currency))
      return res.status(400).json({ success:false, message:'Currency must be USDT, BTC or ETH' });
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success:false, message:'User not found' });
    user.currency = currency;
    await user.save();
    await audit(req.admin, 'USER_CURRENCY_UPDATE', 'Currency changed to ' + currency, { targetUserId:user._id });
    res.json({ success:true, user:cleanUser(user) });
  } catch (error) {
    console.error('Currency update:', error.message);
    res.status(500).json({ success:false, message:'Currency update failed' });
  }
});

app.post('/api/admin/users/:id/vip', auth, async (req, res) => {
  try {
    const level = Number(req.body.vipLevel);
    if (!Number.isInteger(level) || level < 0 || level > 3)
      return res.status(400).json({ success: false, message: 'VIP level must be 0, 1, 2 or 3' });
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    user.vipLevel = level;
    await user.save();
    await TaskProgress.deleteOne({ userId: user._id });
    await audit(req.admin, 'VIP_UPDATE', `VIP level changed to ${level}; task reset to 0`, { targetUserId: user._id });
    res.json({ success: true, user: cleanUser(user) });
  } catch (error) {
    console.error('VIP update:', error.message);
    res.status(500).json({ success: false, message: 'VIP update failed' });
  }
});

app.post('/api/admin/users/:id/task-reset', auth, async (req, res) => {
  try {
    const user = await findScopedUser(req, req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    await TaskProgress.deleteOne({ userId: user._id });
    await audit(req.admin, 'TASK_RESET', 'Task progress reset to 0; previous orders, balance and profits preserved.', { targetUserId: user._id });
    res.json({ success: true, message: 'Task reset to 0. Previous orders and profits were preserved.' });
  } catch (error) {
    console.error('Task reset:', error.message);
    res.status(500).json({ success: false, message: 'Task reset failed' });
  }
});

app.get('/api/admin/users/:id/history', auth, async (req,res)=>{
 try{
  const user=await findScopedUser(req,req.params.id);
  if(!user)return res.status(404).json({success:false,message:'User not found'});
  const [txs,audits,activity]=await Promise.all([
   Transaction.find({userId:user._id}).sort({createdAt:-1}).limit(500).lean(),
   Audit.find({targetUserId:user._id}).sort({createdAt:-1}).limit(500).lean(),
   AdminActivity.find({userId:user._id,eventType:{$in:['register','login']}}).sort({createdAt:-1}).limit(500).lean()
  ]);
  const history=[...txs.map(t=>({createdAt:t.createdAt,type:t.type,amount:t.amount,status:t.status,note:t.note||''})),...audits.map(x=>({createdAt:x.createdAt,type:x.action,amount:0,status:'audit',details:x.details||''}))].sort((x,y)=>new Date(y.createdAt)-new Date(x.createdAt));
  const registrations=activity.filter(x=>x.eventType==='register').sort((x,y)=>new Date(x.createdAt)-new Date(y.createdAt));
  const logins=activity.filter(x=>x.eventType==='login');
  const latestLogin=logins[0]||null;
  const registration=registrations[0]||null;
  res.set('Cache-Control','no-store');
  res.json({success:true,user:{id:user._id,username:user.username,balance:Number(user.balance||0)},history,
   accessInfo:{register:{date:registration?.createdAt||null,ip:registration?.ip||null,device:registration?.device||null},
    latestLogin:latestLogin?{date:latestLogin.createdAt,ip:latestLogin.ip||null,device:latestLogin.device||null}:null,
    loginHistory:logins.map(x=>({date:x.createdAt,ip:x.ip||null,device:x.device||null}))}});
 }catch(e){console.error('User history:',e.message);res.status(500).json({success:false,message:'Failed to load user history'})}
});

app.get('/api/admin/dashboard/income', auth, async (req, res) => {
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (req.headers.authorization) headers.Authorization = req.headers.authorization;
    const remote = await fetch(BACKEND_URL + '/api/admin/dashboard/income', { method: 'GET', headers });
    const rawText = await remote.text();
    let result;
    try { result = JSON.parse(rawText); }
    catch { result = { success: false, message: 'Backend returned non-JSON response' }; }
    if (!remote.ok || result.success !== true) {
      return res.status(remote.status || 502).json({
        success: false,
        message: result.message || 'Unable to load dashboard summary from platform backend'
      });
    }
    const scopedIds = await getScopedUserIds(req);
    const allowed = scopedIds ? new Set(scopedIds.map(id => String(id))) : null;
    const scopedRows = rows => (Array.isArray(rows) ? rows : []).filter(row =>
      !allowed || allowed.has(String(row.userId || ''))
    );
    const sumRows = (rows, predicate = () => true) => scopedRows(rows).reduce((sum, row) => {
      if (!predicate(row)) return sum;
      const amount = Number(row.amountUSDT || 0);
      return sum + (Number.isFinite(amount) && amount > 0 ? amount : 0);
    }, 0);
    const allTime = scopedRows(result.allTimeTransactionsByUser);
    const monthly = scopedRows(result.monthlyTransactionsByUser);
    const dailyMap = new Map();
    for (const row of scopedRows(result.dailyDepositsByUser)) {
      const amount = Number(row.amountUSDT || 0);
      if (Number.isFinite(amount) && amount > 0) dailyMap.set(row.day, (dailyMap.get(row.day) || 0) + amount);
    }
    const typeIs = (row, type) => String(row.type || '').toLowerCase() === type;
    res.set('Cache-Control', 'no-store');
    return res.json({
      success: true,
      currentMonthIncomeUSDT: Number(sumRows(result.currentMonthByUser).toFixed(2)),
      previousMonthIncomeUSDT: Number(sumRows(result.previousMonthByUser).toFixed(2)),
      totalDepositUSDT: Number(sumRows(allTime, row => typeIs(row, 'deposit')).toFixed(2)),
      totalWithdrawalUSDT: Number(sumRows(allTime, row => ['withdrawal', 'withdraw'].some(type => typeIs(row, type))).toFixed(2)),
      currentMonthDepositUSDT: Number(sumRows(monthly, row => typeIs(row, 'deposit') && row.period === 'current').toFixed(2)),
      previousMonthDepositUSDT: Number(sumRows(monthly, row => typeIs(row, 'deposit') && row.period === 'previous').toFixed(2)),
      currentMonthWithdrawalUSDT: Number(sumRows(monthly, row => ['withdrawal', 'withdraw'].some(type => typeIs(row, type)) && row.period === 'current').toFixed(2)),
      previousMonthWithdrawalUSDT: Number(sumRows(monthly, row => ['withdrawal', 'withdraw'].some(type => typeIs(row, type)) && row.period === 'previous').toFixed(2)),
      dailyDeposits: [...dailyMap.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([day, amountUSDT]) => ({ day, amountUSDT: Number(amountUSDT.toFixed(2)) })),
      estimatedLegacyOrders: isSuperAdmin(req) ? Number(result.estimatedLegacyOrders || 0) : null,
      currentMonthStart: result.currentMonthStart || null,
      previousMonthStart: result.previousMonthStart || null
    });
  } catch (error) {
    console.error('Dashboard financial summary proxy:', error.message);
    return res.status(502).json({ success: false, message: 'Unable to load dashboard financial summary' });
  }
});

app.get('/api/admin/transactions', auth, async (req, res) => {
  try {
    const userIds = await getScopedUserIds(req);
    const filter = userIds ? { userId: { $in: userIds } } : {};
    const transactions = await Transaction.find(filter).sort({ createdAt: -1 }).limit(500);
    res.json({ success: true, transactions });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to load transactions' });
  }
});

app.post('/api/admin/transactions/:id/approve', auth, async (req, res) => {
  try {
    const transaction = await Transaction.findById(req.params.id);
    if (!transaction || transaction.status !== 'pending')
      return res.status(400).json({ success: false, message: 'Transaction is not pending' });
    const user = await findScopedUser(req, transaction.userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found or not assigned to this admin' });

    const amount = Number(transaction.amount || 0);
    const currency = adminCurrency(transaction.currency || 'USDT');
    const type = String(transaction.type || '').toLowerCase();
    if (!Number.isFinite(amount) || amount <= 0)
      return res.status(400).json({ success: false, message: 'Invalid transaction amount' });

    if (!user.balances || typeof user.balances !== 'object' || Array.isArray(user.balances)) user.balances = {};

    if (type === 'deposit') {
      const current = Number(user.balances[currency] || 0);
      user.balances[currency] = Number((current + amount).toFixed(2));
    } else if (type === 'withdraw' || type === 'withdrawal') {
      // New withdrawals are already reserved/debited when the user submits.
      // Approve must NOT deduct again.
      if (!transaction.reserved) {
        const debitCurrency = adminCurrency(transaction.debitedCurrency || currency);
        const debitAmount = Number(transaction.debitedAmount || amount);
        const current = Number(user.balances[debitCurrency] || 0);
        if (current < debitAmount)
          return res.status(400).json({ success: false, message: 'User balance is insufficient', currency: debitCurrency });
        user.balances[debitCurrency] = Number((current - debitAmount).toFixed(2));
      }
    } else {
      return res.status(400).json({ success: false, message: 'Unsupported transaction type' });
    }

    if (type === 'deposit') {
      // Keep the primary legacy field synchronized only for USDT deposits.
      if (currency === 'USDT') user.balance = Number(user.balances.USDT || 0);
    } else if ((transaction.debitedCurrency || currency) === 'USDT') {
      user.balance = Number(user.balances.USDT || 0);
    }

    transaction.status = 'approved';
    transaction.reviewedAt = new Date();
    await user.save();
    await transaction.save();

    const label = amount.toFixed(2) + ' ' + currency;
    await Message.create({
      userId: user._id, subject: 'Customer Service', sender: 'admin',
      text: type === 'deposit'
        ? 'Deposit request approved: ' + label + ' was added to your balance.'
        : 'Withdrawal request approved: ' + label + ' was processed.',
      read: false
    });
    await audit(req.admin, 'TRANSACTION_APPROVE',
      type + ' ' + label + (transaction.reserved ? ' (withdrawal already reserved)' : ''),
      { targetUserId: user._id, targetTransactionId: transaction._id });
    res.json({ success: true, message: 'Transaction approved', currency, amount });
  } catch (error) {
    console.error('Approve transaction:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Transaction approval failed' });
  }
});

app.post('/api/admin/transactions/:id/reject', auth, async (req, res) => {
  try {
    const transaction = await Transaction.findById(req.params.id);
    if (!transaction || transaction.status !== 'pending')
      return res.status(400).json({ success: false, message: 'Transaction is not pending' });
    const user = await findScopedUser(req, transaction.userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found or not assigned to this admin' });

    const reason = String(req.body.reason ?? req.body.note ?? '').trim();
    if (!reason) return res.status(400).json({ success: false, message: 'Rejection reason is required' });

    const type = String(transaction.type || '').toLowerCase();
    const currency = adminCurrency(transaction.currency || 'USDT');
    const amount = Number(transaction.amount || 0);

    if (!user.balances || typeof user.balances !== 'object' || Array.isArray(user.balances)) user.balances = {};

    if ((type === 'withdraw' || type === 'withdrawal') && transaction.reserved) {
      const refundCurrency = adminCurrency(transaction.debitedCurrency || currency);
      const refundAmount = Number(transaction.debitedAmount || amount);
      user.balances[refundCurrency] = Number((Number(user.balances[refundCurrency] || 0) + refundAmount).toFixed(2));
      if (refundCurrency === 'USDT') user.balance = Number(user.balances.USDT || 0);
    }

    transaction.status = 'rejected';
    transaction.rejectionReason = reason;
    transaction.note = reason;
    transaction.reviewedAt = new Date();
    await user.save();
    await transaction.save();

    const refundText = (type === 'withdraw' || type === 'withdrawal') && transaction.reserved
      ? ' Your submitted amount was returned to your ' + adminCurrency(transaction.debitedCurrency || currency) + ' balance.'
      : '';
    await Message.create({
      userId: user._id, subject: 'Customer Service', sender: 'admin',
      text: (type === 'deposit' ? 'Deposit request rejected.' : 'Withdrawal request rejected.') +
        ' Reason: ' + reason + refundText,
      read: false
    });
    await audit(req.admin, 'TRANSACTION_REJECT',
      type + ' ' + amount.toFixed(2) + ' ' + currency + ' - ' + reason,
      { targetUserId: user._id, targetTransactionId: transaction._id });
    res.json({ success: true, message: 'Transaction rejected', reason, refunded: type === 'withdraw' || type === 'withdrawal' ? Boolean(transaction.reserved) : false });
  } catch (error) {
    console.error('Reject transaction:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Transaction rejection failed' });
  }
});

app.get('/api/admin/products', auth, async (req, res) => {
  try {
    const products = await Product.find().sort({ price: 1 });
    res.json({ success: true, products });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to load products' });
  }
});

app.post('/api/admin/products', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const name = String(req.body.name || '').trim();
    const category = String(req.body.category || 'General').trim();
    const price = Number(req.body.price);
    const profitRate = Number(req.body.profitRate);
    if (!name || !Number.isFinite(price) || price <= 0 || !Number.isFinite(profitRate) || profitRate < 0)
      return res.status(400).json({ success: false, message: 'Invalid product data' });
    const product = await Product.create({
      name, category, price, profitRate,
      requiredVip: Number(req.body.requiredVip || 0),
      balanceGuardEnabled: Boolean(req.body.balanceGuardEnabled),
      active: true
    });
    await audit(req.admin, 'PRODUCT_CREATE', name);
    res.status(201).json({ success: true, product });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Product creation failed' });
  }
});

async function updateProduct(req, res) {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const update = {};
    if (req.body.name !== undefined) update.name = String(req.body.name).trim();
    if (req.body.category !== undefined) update.category = String(req.body.category).trim();
    if (req.body.price !== undefined) update.price = Number(req.body.price);
    if (req.body.profitRate !== undefined) update.profitRate = Number(req.body.profitRate);
    if (req.body.requiredVip !== undefined) update.requiredVip = Number(req.body.requiredVip);
    if (req.body.balanceGuardEnabled !== undefined) update.balanceGuardEnabled = Boolean(req.body.balanceGuardEnabled);
    if (req.body.active !== undefined) update.active = Boolean(req.body.active);
    const product = await Product.findByIdAndUpdate(req.params.id, update, { new: true });
    if (!product) return res.status(404).json({ success: false, message: 'Product not found' });
    await audit(req.admin, 'PRODUCT_UPDATE', product.name);
    res.json({ success: true, product });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Product update failed' });
  }
}
app.patch('/api/admin/products/:id', auth, updateProduct);
app.put('/api/admin/products/:id', auth, updateProduct);

/* Insufficient-balance rule: safe block, never create a negative balance. */
async function saveInsufficientBalanceRule(req, res) {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ success: false, message: 'Product not found' });

    const enabled = Boolean(req.body.enabled);
    const taskNumber = Number(req.body.taskNumber || 0);
    const requiredAmount = Number(req.body.requiredAmount || 0);
    const multiplier = Number(req.body.commissionMultiplier || 1);

    if (enabled && (!Number.isInteger(taskNumber) || taskNumber < 1 || taskNumber > 5))
      return res.status(400).json({ success: false, message: 'Task number must be 1-5' });
    if (enabled && (!Number.isFinite(requiredAmount) || requiredAmount <= 0))
      return res.status(400).json({ success: false, message: 'Required amount must be greater than 0' });
    if (!Number.isFinite(multiplier) || multiplier < 1 || multiplier > 20)
      return res.status(400).json({ success: false, message: 'Commission multiplier must be between 1 and 20x' });

    product.specialTask = enabled;
    product.specialTaskNumber = enabled ? taskNumber : 0;
    product.specialRequiredAmount = enabled ? Number(requiredAmount.toFixed(2)) : 0;
    product.specialCommissionMultiplier = enabled ? multiplier : 1;
    await product.save();

    await audit(req.admin, 'INSUFFICIENT_BALANCE_RULE_UPDATE',
      `enabled=${enabled}; task=${taskNumber}; required=${requiredAmount}; commission=${multiplier}x`,
      { details: product.name });

    res.json({
      success: true,
      message: enabled
        ? `Task ${taskNumber} insufficient-balance rule saved`
        : 'Insufficient-balance rule disabled',
      product
    });
  } catch (error) {
    console.error('Insufficient-balance rule:', error.message);
    res.status(500).json({ success: false, message: 'Insufficient-balance rule update failed' });
  }
}

app.post('/api/admin/products/:id/special-task', auth, saveInsufficientBalanceRule);
app.post('/api/admin/products/:id/insufficient-balance', auth, saveInsufficientBalanceRule);

app.delete('/api/admin/products/:id', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const product = await Product.findByIdAndDelete(req.params.id);
    if (!product) return res.status(404).json({ success: false, message: 'Product not found' });
    await audit(req.admin, 'PRODUCT_DELETE', product.name);
    res.json({ success: true, message: 'Product deleted' });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Product deletion failed' });
  }
});

app.post('/api/admin/messages', auth, async (req, res) => {
  try {
    const userId = String(req.body.userId || '');
    const text = String(req.body.text || '').trim();
    if (!mongoose.isValidObjectId(userId) || !text)
      return res.status(400).json({ success: false, message: 'User and message are required' });
    if (text.length > 2000)
      return res.status(400).json({ success: false, message: 'Message is too long' });
    const user = await findScopedUser(req, userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    const message = await Message.create({ userId, subject: 'Customer Service', sender: 'admin', text, read: false });
    await audit(req.admin, 'MESSAGE_SEND', text, { targetUserId: user._id });
    res.status(201).json({ success: true, message });
  } catch (error) {
    console.error('Admin message:', error.message);
    res.status(500).json({ success: false, message: 'Message sending failed' });
  }
});

app.get('/api/admin/chat/:userId', auth, async (req, res) => {
  try {
    const user = await findScopedUser(req, req.params.userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    const messages = await Message.find({
      userId: req.params.userId,
      $or: [{ subject: 'Customer Service' }, { sender: 'admin' }, { sender: 'user' }]
    }).sort({ createdAt: 1 });
    res.json({
      success: true,
      user: {
        id: user._id, username: user.username, email: user.email || '', phone: user.phone || '',
        balance: Number(user.balance || 0), frozenAmount: Number(user.frozenAmount || 0),
        creditScore: Number(user.creditScore ?? 100), creditPoints: Number(user.creditPoints || 0),
        currency: user.currency || 'USDT'
      },
      messages
    });
  } catch (error) {
    console.error('Load chat:', error.message);
    res.status(500).json({ success: false, message: 'Failed to load chat' });
  }
});

app.post('/api/admin/chat/:userId/reply', auth, async (req, res) => {
  try {
    const text = String(req.body?.text || '').trim();
    if (!text) return res.status(400).json({ success: false, message: 'Reply is required' });
    if (text.length > 2000) return res.status(400).json({ success: false, message: 'Reply is too long' });
    const user = await findScopedUser(req, req.params.userId);
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    const message = await Message.create({
      userId: user._id, subject: 'Customer Service', sender: 'admin', text, read: false
    });
    await audit(req.admin, 'CHAT_REPLY', text, { targetUserId: user._id });
    res.status(201).json({ success: true, message });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Reply sending failed' });
  }
});

app.get('/api/admin/config', auth, async (req, res) => {
  res.json({
    success: true,
    controls: {
      balanceAdjustment: true,
      vipLevels: [0, 1, 2, 3],
      creditScoreRange: [0, 100],
      frozenAmountMin: 0,
      taskResetPreservesHistory: true,
      insufficientBalanceRule: 'safe-block',
      negativeBalances: false,
      insufficientBalanceEndpoint: '/api/admin/products/:id/insufficient-balance'
    }
  });
});

app.get('/api/admin/audits', auth, async (req, res) => {
  try {
    const userIds = await getScopedUserIds(req);
    const filter = userIds ? { $or: [{ targetUserId: { $in: userIds } }, { targetUserId: { $exists: false } }] } : {};
    const audits = await Audit.find(filter).sort({ createdAt: -1 }).limit(500);
    res.json({ success: true, audits });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Failed to load audit logs' });
  }
});


const liveActivityItemSchema = new mongoose.Schema({
  phone: { type: String, required: true, trim: true, maxlength: 40 },
  message: { type: String, required: true, trim: true, maxlength: 180 },
  amountText: { type: String, required: true, trim: true, maxlength: 50 },
  active: { type: Boolean, default: true, index: true },
  createdAt: { type: Date, default: Date.now }
}, { collection: 'live_activity_items', strict: false });
const AdminLiveActivityItem = mongoose.model('AdminLiveActivityItem', liveActivityItemSchema);
const liveActivitySettingsSchema = new mongoose.Schema({
  key: { type: String, default: 'global', unique: true },
  enabled: { type: Boolean, default: true },
  speedSeconds: { type: Number, default: 120, min: 30, max: 300 },
  updatedAt: { type: Date, default: Date.now }
}, { collection: 'live_activity_settings', strict: false });
const AdminLiveActivitySettings = mongoose.model('AdminLiveActivitySettings', liveActivitySettingsSchema);

app.get('/api/admin/live-activities', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const [items, setting, total, activeCount] = await Promise.all([
      AdminLiveActivityItem.find().sort({ createdAt: -1 }).limit(500).lean(),
      AdminLiveActivitySettings.findOne({ key: 'global' }).lean(),
      AdminLiveActivityItem.countDocuments(),
      AdminLiveActivityItem.countDocuments({ active: { $ne: false } })
    ]);
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, items, settings: { enabled: setting?.enabled !== false, speedSeconds: Math.max(30, Math.min(300, Number(setting?.speedSeconds || 120))) }, total, activeCount });
  } catch (error) {
    console.error('List live activities:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to load live activities' });
  }
});

app.patch('/api/admin/live-activities/settings', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const enabled = req.body?.enabled;
    const speedSeconds = Number(req.body?.speedSeconds);
    if (typeof enabled !== 'boolean' || !Number.isInteger(speedSeconds) || speedSeconds < 30 || speedSeconds > 300)
      return res.status(400).json({ success: false, message: 'Invalid ticker settings' });
    const settings = await AdminLiveActivitySettings.findOneAndUpdate(
      { key: 'global' },
      { $set: { enabled, speedSeconds, updatedAt: new Date() }, $setOnInsert: { key: 'global' } },
      { upsert: true, new: true, runValidators: true }
    ).lean();
    await audit(req.admin, 'LIVE_ACTIVITY_SETTINGS_UPDATE', 'Updated live activity ticker settings');
    res.json({ success: true, settings });
  } catch (error) {
    console.error('Save live activity settings:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to save live activity settings' });
  }
});

app.post('/api/admin/live-activities', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const phone = String(req.body?.phone || '').trim();
    const message = String(req.body?.message || '').trim();
    const amountText = String(req.body?.amountText || '').trim();
    if (!phone || !message || !amountText)
      return res.status(400).json({ success: false, message: 'Phone number, display text and amount are required' });
    if (phone.length > 40 || message.length > 180 || amountText.length > 50)
      return res.status(400).json({ success: false, message: 'Live activity fields exceed the allowed length' });
    const item = await AdminLiveActivityItem.create({ phone, message, amountText, active: true });
    await audit(req.admin, 'LIVE_ACTIVITY_CREATE', 'Created PROMO live activity item');
    res.status(201).json({ success: true, item });
  } catch (error) {
    console.error('Create live activity:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to create live activity item' });
  }
});

app.patch('/api/admin/live-activities/:id', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid live activity id' });
    const updates = {};
    for (const key of ['phone', 'message', 'amountText']) {
      if (req.body?.[key] !== undefined) {
        updates[key] = String(req.body[key]).trim();
        const max = key === 'phone' ? 40 : key === 'message' ? 180 : 50;
        if (!updates[key] || updates[key].length > max) return res.status(400).json({ success: false, message: 'Invalid ' + key });
      }
    }
    if (req.body?.active !== undefined) {
      if (typeof req.body.active !== 'boolean') return res.status(400).json({ success: false, message: 'Active must be true or false' });
      updates.active = req.body.active;
    }
    if (!Object.keys(updates).length) return res.status(400).json({ success: false, message: 'No changes supplied' });
    const item = await AdminLiveActivityItem.findByIdAndUpdate(req.params.id, { $set: updates }, { new: true, runValidators: true });
    if (!item) return res.status(404).json({ success: false, message: 'Live activity item not found' });
    await audit(req.admin, 'LIVE_ACTIVITY_UPDATE', 'Updated PROMO live activity item');
    res.json({ success: true, item });
  } catch (error) {
    console.error('Update live activity:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to update live activity item' });
  }
});

app.delete('/api/admin/live-activities/:id', auth, async (req, res) => {
  try {
    if (!isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ success: false, message: 'Invalid live activity id' });
    const item = await AdminLiveActivityItem.findByIdAndDelete(req.params.id);
    if (!item) return res.status(404).json({ success: false, message: 'Live activity item not found' });
    await audit(req.admin, 'LIVE_ACTIVITY_DELETE', 'Deleted PROMO live activity item');
    res.json({ success: true });
  } catch (error) {
    console.error('Delete live activity:', error.stack || error.message);
    res.status(500).json({ success: false, message: 'Unable to delete live activity item' });
  }
});



// VIP Channel operations: isolated to VIP Channel users and shared platform records.
function vipChannelUserFilterForMain() {
  return { role: 'user', $or: [{ vipChannelOwnerAdminId: { $ne: null } }, { vipChannelJoinedAt: { $ne: null } }] };
}
async function vipChannelScopedUser(req, userId, isMain) {
  if (!mongoose.isValidObjectId(userId)) return null;
  const filter = isMain
    ? vipChannelUserFilterForMain()
    : { role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
  return User.findOne({ ...filter, _id: userId }).select('_id username email phone vipChannelOwnerAdminId vipChannelProfitRate').lean();
}
async function vipChannelSetProfitRate(req, res, userId, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const user = await vipChannelScopedUser(req, userId, isMain);
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    const raw = req.body?.profitRate;
    let rate = null;
    if (raw !== null && raw !== '' && raw !== undefined) {
      rate = Number(raw);
      if (!Number.isFinite(rate) || rate < 0 || rate > 100)
        return res.status(400).json({ success: false, message: 'Profit rate must be between 0 and 100 percent' });
    }
    await User.updateOne({ _id: user._id }, { $set: { vipChannelProfitRate: rate } });
    await audit(isMain ? req.admin : req.vipChannelAdmin, 'VIP_CHANNEL_USER_PROFIT_RATE', rate === null
      ? 'Reset VIP Channel user profit rate to assigned-admin default for ' + user.username
      : 'Set VIP Channel user profit rate to ' + rate + '% for ' + user.username, { targetUserId: user._id });
    return res.json({ success: true, userId: String(user._id), profitRate: rate, message: rate === null ? 'User profit rate reset to default' : 'User profit rate saved' });
  } catch (error) {
    console.error('VIP Channel user profit rate:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to save user profit rate' });
  }
}
app.post('/api/main-admin/vip-channel/users/:id/profit-rate', auth, (req, res) => vipChannelSetProfitRate(req, res, req.params.id, true));
app.post('/api/vip-channel-admin/users/:id/profit-rate', vipChannelAdminAuth, (req, res) => vipChannelSetProfitRate(req, res, req.params.id, false));

async function vipChannelListUsers(isMain, req) {
  const filter = isMain ? vipChannelUserFilterForMain() : { role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id };
  return User.find(filter).select('_id username email phone vipChannelOwnerAdminId vipChannelOwnerAdminUsername vipChannelProfitRate createdAt').sort({ createdAt: -1 }).limit(5000).lean();
}
async function vipChannelChatList(req, res, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const users = await vipChannelListUsers(isMain, req);
    const ids = users.map(u => u._id);
    const messages = ids.length ? await Message.find({ userId: { $in: ids }, $or: [{ subject: 'Customer Service' }, { sender: 'admin' }, { sender: 'user' }] }).sort({ createdAt: -1 }).limit(20000).lean() : [];
    const latest = new Map(), unread = new Map();
    for (const m of messages) {
      const id = String(m.userId);
      if (!latest.has(id)) latest.set(id, m);
      if (m.sender === 'user' && !m.read) unread.set(id, (unread.get(id) || 0) + 1);
    }
    return res.json({ success: true, chats: users.map(u => ({
      userId: String(u._id), username: u.username || '', email: u.email || '', phone: u.phone || '',
      vipAdmin: u.vipChannelOwnerAdminUsername || '', latestMessage: latest.get(String(u._id)) || null,
      unread: unread.get(String(u._id)) || 0
    })) });
  } catch (error) {
    console.error('VIP Channel chat inbox:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to load VIP Channel chats' });
  }
}
async function vipChannelChatThread(req, res, userId, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const user = await vipChannelScopedUser(req, userId, isMain);
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    await Message.updateMany({ userId: user._id, sender: 'user', read: false }, { $set: { read: true } });
    const messages = await Message.find({ userId: user._id, $or: [{ subject: 'Customer Service' }, { sender: 'admin' }, { sender: 'user' }] }).sort({ createdAt: 1 }).limit(2000).lean();
    return res.json({ success: true, user, messages });
  } catch (error) {
    console.error('VIP Channel chat thread:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to load chat conversation' });
  }
}
async function vipChannelChatReply(req, res, userId, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const user = await vipChannelScopedUser(req, userId, isMain);
    if (!user) return res.status(404).json({ success: false, message: 'VIP Channel user not found' });
    const text = String(req.body?.text || '').trim();
    const image = String(req.body?.image || '').trim();
    if (!text && !image) return res.status(400).json({ success: false, message: 'Message or image is required' });
    if (text.length > 2000) return res.status(400).json({ success: false, message: 'Message is too long' });
    if (image && (!/^data:image\/(jpeg|jpg|png|webp);base64,/i.test(image) || image.length > 1600000))
      return res.status(400).json({ success: false, message: 'Invalid or oversized image' });
    const message = await Message.create({
      userId: user._id, subject: 'Customer Service', sender: 'admin',
      senderName: String((isMain ? req.admin : req.vipChannelAdmin).username || 'Customer Service'),
      text, image, read: false, createdAt: new Date()
    });
    await audit(isMain ? req.admin : req.vipChannelAdmin, 'VIP_CHANNEL_CHAT_REPLY', 'Replied to VIP Channel user ' + user.username, { targetUserId: user._id });
    return res.status(201).json({ success: true, message });
  } catch (error) {
    console.error('VIP Channel chat reply:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to send chat reply' });
  }
}
app.get('/api/main-admin/vip-channel/chats', auth, (req, res) => vipChannelChatList(req, res, true));
app.get('/api/vip-channel-admin/chats', vipChannelAdminAuth, (req, res) => vipChannelChatList(req, res, false));
app.get('/api/main-admin/vip-channel/chats/:userId', auth, (req, res) => vipChannelChatThread(req, res, req.params.userId, true));
app.get('/api/vip-channel-admin/chats/:userId', vipChannelAdminAuth, (req, res) => vipChannelChatThread(req, res, req.params.userId, false));
app.post('/api/main-admin/vip-channel/chats/:userId/reply', auth, (req, res) => vipChannelChatReply(req, res, req.params.userId, true));
app.post('/api/vip-channel-admin/chats/:userId/reply', vipChannelAdminAuth, (req, res) => vipChannelChatReply(req, res, req.params.userId, false));

async function vipChannelTransactions(req, res, isMain) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const users = await vipChannelListUsers(isMain, req);
    const ids = users.map(u => u._id);
    const transactions = ids.length ? await Transaction.find({ userId: { $in: ids } }).sort({ createdAt: -1 }).limit(5000).lean() : [];
    const names = new Map(users.map(u => [String(u._id), u]));
    return res.json({ success: true, transactions: transactions.map(t => ({
      ...t, username: names.get(String(t.userId))?.username || '',
      email: names.get(String(t.userId))?.email || '',
      vipAdmin: names.get(String(t.userId))?.vipChannelOwnerAdminUsername || ''
    })) });
  } catch (error) {
    console.error('VIP Channel transactions:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to load VIP Channel transactions' });
  }
}

async function reviewVipChannelTransaction(req, res, isMain, decision) {
  try {
    if (isMain && !isSuperAdmin(req)) return res.status(403).json({ success: false, message: 'Main admin only' });
    const transactionId = String(req.params.id || '');
    if (!mongoose.isValidObjectId(transactionId)) return res.status(400).json({ success: false, message: 'Invalid transaction id' });
    const tx = await Transaction.findById(transactionId).select('userId type status').lean();
    if (!tx || !['deposit','withdrawal'].includes(String(tx.type))) return res.status(404).json({ success: false, message: 'VIP Channel transaction not found' });
    const user = await User.findOne({ _id: tx.userId, ...(isMain ? vipChannelUserFilterForMain() : { role: 'user', vipChannelOwnerAdminId: req.vipChannelAdmin.id }) }).select('_id username vipChannelOwnerAdminId').lean();
    if (!user) return res.status(404).json({ success: false, message: 'Transaction is outside your VIP Channel users' });
    if (tx.status !== 'pending') return res.status(409).json({ success: false, message: 'Transaction already reviewed' });
    const actor = isMain ? req.admin : req.vipChannelAdmin;
    const backendToken = jwt.sign({ id: String(actor.id), username: String(actor.username || 'VIP Channel Admin'), role: 'admin', adminType: isMain ? 'superadmin' : 'vip_channel_admin' }, JWT_SECRET, { expiresIn: '2m' });
    const remote = await fetch(BACKEND_URL + '/api/admin/transactions/' + transactionId + '/' + decision, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + backendToken },
      body: JSON.stringify({ reason: String(req.body?.reason || '').slice(0, 1000), note: String(req.body?.note || '').slice(0, 1000) })
    });
    const raw = await remote.text();
    let result; try { result = JSON.parse(raw); } catch { result = { success: false, message: 'Platform backend returned invalid JSON' }; }
    if (!remote.ok || result.success !== true) return res.status(remote.status || 502).json({ success: false, message: result.message || 'Transaction review was not confirmed' });
    await audit({ id: actor.id, username: actor.username }, 'VIP_CHANNEL_TRANSACTION_' + decision.toUpperCase(), decision + 'd VIP Channel ' + tx.type + ' for ' + user.username, { targetUserId: user._id, targetTransactionId: tx._id });
    return res.json({ success: true, transaction: result.transaction || null, message: 'Transaction ' + decision + 'd successfully' });
  } catch (error) {
    console.error('VIP Channel transaction review:', error.message);
    return res.status(500).json({ success: false, message: 'Unable to review VIP Channel transaction' });
  }
}
app.post('/api/main-admin/vip-channel/transactions/:id/approve', auth, (req, res) => reviewVipChannelTransaction(req, res, true, 'approve'));
app.post('/api/main-admin/vip-channel/transactions/:id/reject', auth, (req, res) => reviewVipChannelTransaction(req, res, true, 'reject'));
app.post('/api/vip-channel-admin/transactions/:id/approve', vipChannelAdminAuth, (req, res) => reviewVipChannelTransaction(req, res, false, 'approve'));
app.post('/api/vip-channel-admin/transactions/:id/reject', vipChannelAdminAuth, (req, res) => reviewVipChannelTransaction(req, res, false, 'reject'));

app.get('/api/main-admin/vip-channel/transactions', auth, (req, res) => vipChannelTransactions(req, res, true));
app.get('/api/vip-channel-admin/transactions', vipChannelAdminAuth, (req, res) => vipChannelTransactions(req, res, false));


// Start HTTP immediately so Render health checks can succeed even while MongoDB connects.
const server = app.listen(PORT, () => console.log(`Sweet admin server running on port ${PORT}`));

mongoose.connect(MONGO_URL)
  .then(() => {
    console.log('MongoDB connected successfully');
  })
  .catch(error => {
    console.error('MongoDB connection failed:', error.message);
    // Keep the HTTP server alive for Render health checks; database-dependent
    // requests will return their normal error responses until MongoDB recovers.
  });

process.on('SIGTERM', () => {
  server.close(() => process.exit(0));
});
