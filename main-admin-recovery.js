'use strict';
const crypto=require('crypto');
const nodemailer=require('nodemailer');
module.exports=function register(app,{mongoose,auth,isSuperAdmin,JWT_SECRET,hashPassword,verifyPassword,audit}){
 const S=mongoose.models.MainAdminRecoverySetting||mongoose.model('MainAdminRecoverySetting',new mongoose.Schema({key:String,value:mongoose.Schema.Types.Mixed,updatedAt:Date},{collection:'main_admin_recovery_settings'}));
 const O=mongoose.models.MainAdminRecoveryOtp||mongoose.model('MainAdminRecoveryOtp',new mongoose.Schema({email:String,purpose:String,hash:String,expiresAt:Date,attempts:Number,createdAt:Date,usedAt:Date},{collection:'main_admin_recovery_otps'}));
 const emailOK=e=>/^[^\s@]+@gmail\.com$/i.test(String(e||'').trim());
 const hash=c=>crypto.createHash('sha256').update(c).digest('hex');
 const sender=()=>String(process.env.GMAIL_SMTP_USER||'').trim().toLowerCase();
 async function send(email,purpose){
  const recent=await O.findOne({email,purpose,createdAt:{$gt:new Date(Date.now()-60000)},usedAt:null}).lean();
  if(recent)throw Error('Please wait 60 seconds before requesting another code.');
  if(!sender()||!process.env.GMAIL_SMTP_APP_PASSWORD)throw Error('Gmail SMTP is not configured on the Admin API.');
  const code=String(crypto.randomInt(0,1000000)).padStart(6,'0');
  await O.create({email,purpose,hash:hash(code),expiresAt:new Date(Date.now()+300000),attempts:0,createdAt:new Date(),usedAt:null});
  const port=Number(process.env.GMAIL_SMTP_PORT||465);
  const transport=nodemailer.createTransport({host:process.env.GMAIL_SMTP_HOST||'smtp.gmail.com',port,secure:port===465,auth:{user:sender(),pass:String(process.env.GMAIL_SMTP_APP_PASSWORD).replace(/\s/g,'')}});
  await transport.sendMail({from:process.env.GMAIL_SMTP_FROM||sender(),to:email,subject:'Sweet Main Admin verification code',text:'Your verification code is '+code+'. It expires in 5 minutes. If you did not request it, ignore this email.'});
 }
 async function verify(email,purpose,code){
  const row=await O.findOne({email,purpose,usedAt:null}).sort({createdAt:-1});
  if(!row||row.expiresAt<=new Date()||row.attempts>=5)return false;
  row.attempts+=1;
  const good=crypto.timingSafeEqual(Buffer.from(row.hash,'hex'),Buffer.from(hash(code),'hex'));
  if(good)row.usedAt=new Date();
  await row.save();return good;
 }
 async function setting(key){return S.findOne({key}).lean();}
 app.get('/api/main-admin/recovery/status',auth,async(req,res)=>{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const x=await setting('email');res.set('Cache-Control','no-store');res.json({success:true,email:x?.value||''});});
 app.post('/api/main-admin/recovery/email/request',auth,async(req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const email=String(req.body.email||'').trim().toLowerCase();if(!emailOK(email))return res.status(400).json({success:false,message:'Enter a valid Gmail address'});if(!await verifyPassword(String(req.body.currentPassword||''),req.body.currentPasswordHash||'')){const p=String(req.body.currentPassword||'');if(p!==String(process.env.ADMIN_PASSWORD||''))return res.status(401).json({success:false,message:'Current password is incorrect'});}await send(email,'link');res.json({success:true,message:'Verification code sent'});}catch(e){res.status(400).json({success:false,message:e.message||'Unable to send code'});}});
 app.post('/api/main-admin/recovery/email/verify',auth,async(req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const email=String(req.body.email||'').trim().toLowerCase(),code=String(req.body.code||'').trim();if(!emailOK(email)||!/^[0-9]{6}$/.test(code))return res.status(400).json({success:false,message:'Enter Gmail and 6-digit code'});if(!await verify(email,'link',code))return res.status(400).json({success:false,message:'Invalid or expired code'});await S.updateOne({key:'email'},{$set:{value:email,updatedAt:new Date()}},{upsert:true});if(audit)await audit(req.admin,'MAIN_ADMIN_RECOVERY_EMAIL_CHANGED','Recovery Gmail verified: '+email);res.json({success:true,email});}catch(e){res.status(500).json({success:false,message:'Unable to save recovery Gmail'});}});
 app.post('/api/main-admin/recovery/password/request',async(req,res)=>{try{const x=await setting('email');if(x?.value)await send(String(x.value),'reset');res.json({success:true,message:'If a recovery email is linked, a code has been sent'});}catch(e){res.status(429).json({success:false,message:e.message});}});
 app.post('/api/main-admin/recovery/password/reset',async(req,res)=>{try{const x=await setting('email'),email=String(x?.value||''),code=String(req.body.code||''),password=String(req.body.newPassword||'');if(!email)return res.status(400).json({success:false,message:'No recovery Gmail linked'});if(password.length<12||!/^[0-9]{6}$/.test(code))return res.status(400).json({success:false,message:'Use a 6-digit code and password of at least 12 characters'});if(!await verify(email,'reset',code))return res.status(400).json({success:false,message:'Invalid or expired code'});await S.updateOne({key:'password_hash'},{$set:{value:await hashPassword(password),updatedAt:new Date()}},{upsert:true});res.json({success:true,message:'Password reset. Sign in again.'});}catch(e){res.status(500).json({success:false,message:'Unable to reset password'});}});
 return {getPasswordHash:async()=>{const x=await setting('password_hash');return x?.value||'';}};
};
