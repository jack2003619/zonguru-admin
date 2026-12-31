'use strict';
const crypto=require('crypto');
const nodemailer=require('nodemailer');
module.exports=function register(app,{mongoose,auth,isSuperAdmin,hashPassword,checkCurrentPassword,audit}){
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
  const expiresAt=new Date(Date.now()+300000);
  const port=Number(process.env.GMAIL_SMTP_PORT||465);
  const transport=nodemailer.createTransport({host:process.env.GMAIL_SMTP_HOST||'smtp.gmail.com',port,secure:port===465,auth:{user:sender(),pass:String(process.env.GMAIL_SMTP_APP_PASSWORD).replace(/\s/g,'')}});
  const purposeLabel=purpose==='reset'?'password reset':'recovery Gmail verification';
  const text='Sweet Main Admin\n\nYour verification code is: '+code+'\n\nThis code expires in 5 minutes and can only be used once. If you did not request this code, you can safely ignore this email.\n\nSweet Main Admin Security';
  const html='<!doctype html><html><body style="margin:0;padding:24px;background:#f5f7fb;font-family:Arial,Helvetica,sans-serif;color:#172033"><div style="max-width:480px;margin:0 auto;background:#fff;border:1px solid #e6eaf0;border-radius:14px;padding:28px"><div style="font-size:13px;font-weight:700;letter-spacing:1px;color:#64748b">SWEET MAIN ADMIN</div><h2 style="margin:18px 0 8px;font-size:22px">Your verification code</h2><p style="margin:0 0 20px;color:#475569;line-height:1.5">Use this code to complete your '+purposeLabel+'.</p><div style="padding:18px;background:#f1f5f9;border-radius:10px;text-align:center;font-size:32px;font-weight:700;letter-spacing:8px;color:#0f172a">'+code+'</div><p style="margin:20px 0 8px;color:#475569;line-height:1.5">This code expires in <strong>5 minutes</strong> and can only be used once.</p><p style="margin:0;color:#64748b;font-size:13px;line-height:1.5">If you did not request this code, you can safely ignore this email.</p><hr style="border:0;border-top:1px solid #e6eaf0;margin:24px 0 14px"><div style="font-size:12px;color:#94a3b8">Sweet Main Admin Security</div></div></body></html>';
  const record=await O.create({email,purpose,hash:hash(code),expiresAt,attempts:0,createdAt:new Date(),usedAt:null});
  try{
   await transport.sendMail({
    from:{name:'Sweet Main Admin',address:sender()},
    to:email,
    replyTo:sender(),
    envelope:{from:sender(),to:email},
    subject:'Your Sweet Main Admin verification code',
    text,
    html,
    headers:{'Auto-Submitted':'auto-generated','X-Auto-Response-Suppress':'All'}
   });
  }catch(err){
   await O.deleteOne({_id:record._id});
   throw Error('Gmail could not send the verification email. Please try again later.');
  }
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
 app.post('/api/main-admin/recovery/email/current/request',auth,async(req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const x=await setting('email'),currentEmail=String(x?.value||'');if(!emailOK(currentEmail))return res.status(400).json({success:false,message:'No valid current recovery Gmail is linked'});await send(currentEmail,'email_change_current');res.json({success:true,message:'A verification code has been sent to your CURRENT recovery Gmail.'});}catch(e){res.status(429).json({success:false,message:e.message||'Unable to send current Gmail code'});}});
 app.post('/api/main-admin/recovery/email/current/verify',auth,async(req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const x=await setting('email'),currentEmail=String(x?.value||''),code=String(req.body.code||'').trim();if(!currentEmail||!/^[0-9]{6}$/.test(code))return res.status(400).json({success:false,message:'Enter the 6-digit code sent to your current Gmail'});if(!await verify(currentEmail,'email_change_current',code))return res.status(400).json({success:false,message:'Current Gmail code is invalid or expired'});const approvalToken=crypto.randomBytes(32).toString('hex');await O.create({email:currentEmail,purpose:'email_change_authorized',hash:hash(approvalToken),expiresAt:new Date(Date.now()+600000),attempts:0,createdAt:new Date(),usedAt:null});res.json({success:true,approvalToken,message:'Current Gmail verified. You can now request a code for the new Gmail.'});}catch(e){res.status(500).json({success:false,message:'Unable to verify current Gmail'});}});
 app.post('/api/main-admin/recovery/email/request',auth,async(req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const email=String(req.body.email||'').trim().toLowerCase(),approvalToken=String(req.body.approvalToken||'').trim();if(!emailOK(email))return res.status(400).json({success:false,message:'Enter a valid new Gmail address'});if(!await checkCurrentPassword(String(req.body.currentPassword||'')))return res.status(401).json({success:false,message:'Current password is incorrect'});const x=await setting('email'),currentEmail=String(x?.value||'');if(currentEmail){if(email===currentEmail)return res.status(400).json({success:false,message:'Enter a different Gmail address'});if(!/^[a-f0-9]{64}$/i.test(approvalToken)||!await verify(currentEmail,'email_change_authorized',approvalToken))return res.status(401).json({success:false,message:'Verify your CURRENT recovery Gmail first'});}await send(email,'link');res.json({success:true,message:'Verification code sent to your NEW Gmail address.'});}catch(e){res.status(400).json({success:false,message:e.message||'Unable to send new Gmail code'});}});
 app.post('/api/main-admin/recovery/email/verify',auth,async(req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const email=String(req.body.email||'').trim().toLowerCase(),code=String(req.body.code||'').trim();if(!emailOK(email)||!/^[0-9]{6}$/.test(code))return res.status(400).json({success:false,message:'Enter Gmail and 6-digit code'});if(!await verify(email,'link',code))return res.status(400).json({success:false,message:'Invalid or expired code'});await S.updateOne({key:'email'},{$set:{value:email,updatedAt:new Date()}},{upsert:true});if(audit)await audit(req.admin,'MAIN_ADMIN_RECOVERY_EMAIL_CHANGED','Recovery Gmail verified: '+email);res.json({success:true,email});}catch(e){res.status(500).json({success:false,message:'Unable to save recovery Gmail'});}});
 app.post('/api/main-admin/recovery/password/change/request',auth,async(req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const x=await setting('email');if(!x?.value)return res.status(400).json({success:false,message:'Link a recovery Gmail first'});await send(String(x.value),'change');res.json({success:true,message:'A password-change code has been sent to your recovery Gmail.'});}catch(e){res.status(429).json({success:false,message:e.message||'Unable to send code'});}});
 app.post('/api/main-admin/recovery/password/change',auth,async(req,res)=>{try{if(!isSuperAdmin(req))return res.status(403).json({success:false,message:'Main Admin only'});const x=await setting('email'),email=String(x?.value||''),code=String(req.body.code||'').trim(),password=String(req.body.newPassword||''),confirm=String(req.body.confirmPassword||'');if(!email)return res.status(400).json({success:false,message:'No recovery Gmail linked'});if(password.length<12)return res.status(400).json({success:false,message:'Password must be at least 12 characters'});if(password!==confirm)return res.status(400).json({success:false,message:'New passwords do not match'});if(!/^[0-9]{6}$/.test(code))return res.status(400).json({success:false,message:'Enter the 6-digit Gmail code'});if(!await verify(email,'change',code))return res.status(400).json({success:false,message:'Invalid or expired code'});await S.updateOne({key:'password_hash'},{$set:{value:await hashPassword(password),updatedAt:new Date()}},{upsert:true});if(audit)await audit(req.admin,'MAIN_ADMIN_PASSWORD_CHANGED','Main Admin password changed using recovery Gmail OTP');res.json({success:true,message:'Main Admin password changed successfully.'});}catch(e){res.status(500).json({success:false,message:'Unable to change password'});}});
 app.post('/api/main-admin/recovery/password/request',async(req,res)=>{try{const x=await setting('email');if(x?.value)await send(String(x.value),'reset');res.json({success:true,message:'If a recovery email is linked, a code has been sent'});}catch(e){res.status(429).json({success:false,message:e.message});}});
 app.post('/api/main-admin/recovery/password/reset',async(req,res)=>{try{const x=await setting('email'),email=String(x?.value||''),code=String(req.body.code||''),password=String(req.body.newPassword||'');if(!email)return res.status(400).json({success:false,message:'No recovery Gmail linked'});if(password.length<12||!/^[0-9]{6}$/.test(code))return res.status(400).json({success:false,message:'Use a 6-digit code and password of at least 12 characters'});if(!await verify(email,'reset',code))return res.status(400).json({success:false,message:'Invalid or expired code'});await S.updateOne({key:'password_hash'},{$set:{value:await hashPassword(password),updatedAt:new Date()}},{upsert:true});res.json({success:true,message:'Password reset. Sign in again.'});}catch(e){res.status(500).json({success:false,message:'Unable to reset password'});}});
 return {getPasswordHash:async()=>{const x=await setting('password_hash');return x?.value||'';}};
};
