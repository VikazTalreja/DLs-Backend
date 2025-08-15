import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import jwt from 'jsonwebtoken';
import nodemailer from 'nodemailer';
import multer from 'multer';
import path from 'path';
import fs from 'fs';

dotenv.config();

const app = express();
app.use(cors({ origin: '*', credentials: true }));
app.use(express.json({ limit: '1mb' }));
app.use('/uploads', express.static('uploads'));

// MongoDB connection
const mongoUri = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/dlsstore';
await mongoose.connect(mongoUri);

// Schemas
const userSchema = new mongoose.Schema({
  email: { type: String, unique: true, index: true },
  phone: { type: String, index: true },
  name: String,
  referralCode: { type: String, unique: true, index: true },
  createdAt: { type: Date, default: Date.now }
});

const otpSchema = new mongoose.Schema({
  email: String,
  code: String,
  expiresAt: Date,
  createdAt: { type: Date, default: Date.now }
});

const bookingSchema = new mongoose.Schema({
  userId: mongoose.Schema.Types.ObjectId,
  productId: Number,
  category: String,
  mrp: Number,
  bookingAmount: Number,
  balance: Number,
  transactionId: String,
  paymentProofUrl: String,
  status: { type: String, enum: ['payment_pending', 'confirmed', 'delivered'], default: 'payment_pending' },
  deliveryFree: { type: Boolean, default: false },
  referralCodeUsed: String,
  createdAt: { type: Date, default: Date.now }
});

const referralUseSchema = new mongoose.Schema({
  referrerCode: String, // code of the referrer
  referredUserId: mongoose.Schema.Types.ObjectId,
  bookingId: mongoose.Schema.Types.ObjectId,
  status: { type: String, enum: ['pending', 'confirmed'], default: 'pending' },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Otp = mongoose.model('Otp', otpSchema);
const Booking = mongoose.model('Booking', bookingSchema);
const ReferralUse = mongoose.model('ReferralUse', referralUseSchema);

// Mailer (use environment variables)
const smtpPort = Number(process.env.SMTP_PORT || 587);
const smtpSecure = String(process.env.SMTP_SECURE || '').toLowerCase() === 'true' || smtpPort === 465;
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: smtpPort,
  secure: smtpSecure,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

// Helpers
function generateReferralCode() {
  return 'DLS-' + Math.random().toString(36).slice(2, 9).toUpperCase();
}

function signToken(payload) {
  return jwt.sign(payload, process.env.JWT_SECRET || 'dev_secret', { expiresIn: '7d' });
}

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET || 'dev_secret');
    next();
  } catch {
    return res.status(401).json({ error: 'Unauthorized' });
  }
}

// Routes
app.get('/health', (_req, res) => res.json({ ok: true }));
app.post('/admin/test-email', async (req, res) => {
  const { to } = req.body || {};
  try {
    const info = await transporter.sendMail({
      from: process.env.MAIL_FROM || 'no-reply@dlsstore.com',
      to: to || process.env.SMTP_USER,
      subject: 'SMTP Test',
      text: 'This is a test email from DLSStore backend.'
    });
    res.json({ ok: true, messageId: info.messageId });
  } catch (e) {
    console.error('Test email failed', e);
    res.status(500).json({ error: 'Failed', details: String(e?.response || e?.message || e) });
  }
});

// File upload (multer) setup
const uploadDir = path.resolve('uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
const storage = multer.diskStorage({
  destination: function (_req, _file, cb) { cb(null, uploadDir); },
  filename: function (_req, file, cb) {
    const ext = path.extname(file.originalname);
    const base = path.basename(file.originalname, ext).replace(/[^a-z0-9_-]/gi, '_');
    cb(null, `${Date.now()}_${base}${ext}`);
  }
});
const upload = multer({ storage });

// Request OTP
app.post('/auth/request-otp', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email required' });
  const code = Math.floor(1000 + Math.random() * 9000).toString();
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000);
  await Otp.deleteMany({ email });
  await Otp.create({ email, code, expiresAt });
  try {
    await transporter.sendMail({
      from: process.env.MAIL_FROM || 'no-reply@dlsstore.com',
      to: email,
      subject: 'Your DLSStore OTP',
      text: `Your OTP is ${code}. It expires in 10 minutes.`
    });
  } catch (e) {
    console.error('Email send failed', e);
    return res.status(500).json({ error: 'Failed to send OTP' });
  }
  return res.json({ ok: true });
});

// Verify OTP and login
app.post('/auth/verify-otp', async (req, res) => {
  const { email, code, name, phone } = req.body;
  if (!email || !code) return res.status(400).json({ error: 'Email and code required' });
  const otp = await Otp.findOne({ email, code });
  if (!otp || otp.expiresAt < new Date()) return res.status(400).json({ error: 'Invalid or expired OTP' });
  await Otp.deleteMany({ email });

  let user = await User.findOne({ email });
  if (!user) {
    let referralCode;
    // Ensure unique referral code
    do { referralCode = generateReferralCode(); } while (await User.exists({ referralCode }));
    user = await User.create({ email, name: name || '', phone: phone || '', referralCode });
  } else if ((name && !user.name) || (phone && !user.phone)) {
    user.name = user.name || name;
    user.phone = user.phone || phone;
    await user.save();
  }

  const token = signToken({ uid: user._id.toString(), email: user.email });
  return res.json({ token, user: { id: user._id, email: user.email, name: user.name, phone: user.phone, referralCode: user.referralCode } });
});

// Create booking
app.post('/bookings', auth, upload.single('paymentProof'), async (req, res) => {
  const { productId, category, mrp, bookingAmount, balance, transactionId, referrerCode } = req.body;
  if (!productId || !category || !mrp || !bookingAmount) {
    return res.status(400).json({ error: 'Missing required fields' });
  }
  const paymentProofUrl = req.file ? `/uploads/${req.file.filename}` : '';
  const booking = await Booking.create({
    userId: req.user.uid,
    productId: Number(productId),
    category,
    mrp: Number(mrp),
    bookingAmount: Number(bookingAmount),
    balance: Number(balance || 0),
    transactionId: transactionId || '',
    paymentProofUrl,
    referralCodeUsed: referrerCode || ''
  });

  if (referrerCode) {
    await ReferralUse.create({
      referrerCode,
      referredUserId: req.user.uid,
      bookingId: booking._id,
      status: 'pending'
    });
  }

  return res.json({ ok: true, bookingId: booking._id, paymentProofUrl });
});

// Simple admin confirm booking (to be protected better later)
// Simple admin protection via bearer token shared secret
function adminGuard(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token || token !== (process.env.ADMIN_API_TOKEN || '')) return res.status(401).json({ error: 'Unauthorized' });
  next();
}

// Admin login to exchange password for admin API token
app.post('/admin/login', (req, res) => {
  const { password } = req.body || {};
  if (!process.env.ADMIN_PASSWORD || !process.env.ADMIN_API_TOKEN) {
    return res.status(500).json({ error: 'Admin auth not configured' });
  }
  if (!password) return res.status(400).json({ error: 'Password required' });
  if (password !== process.env.ADMIN_PASSWORD) return res.status(401).json({ error: 'Invalid credentials' });
  return res.json({ token: process.env.ADMIN_API_TOKEN });
});

// Admin list bookings
app.get('/admin/bookings', adminGuard, async (req, res) => {
  const { status } = req.query;
  const filter = {};
  if (status) filter.status = status;
  const bookings = await Booking.find(filter).sort({ createdAt: -1 }).lean();
  const userIds = [...new Set(bookings.map(b => String(b.userId)))];
  const users = await User.find({ _id: { $in: userIds } }).lean();
  const userMap = new Map(users.map(u => [String(u._id), u]));
  const result = bookings.map(b => ({
    id: b._id,
    user: (() => { const u = userMap.get(String(b.userId)) || {}; return { id: u._id, email: u.email, name: u.name, phone: u.phone, referralCode: u.referralCode }; })(),
    productId: b.productId,
    category: b.category,
    mrp: b.mrp,
    bookingAmount: b.bookingAmount,
    balance: b.balance,
    transactionId: b.transactionId,
    paymentProofUrl: b.paymentProofUrl,
    referralCodeUsed: b.referralCodeUsed,
    status: b.status,
    deliveryFree: b.deliveryFree,
    createdAt: b.createdAt,
  }));
  return res.json({ items: result });
});

app.post('/admin/bookings/:id/confirm', adminGuard, async (req, res) => {
  const { id } = req.params;
  const booking = await Booking.findByIdAndUpdate(id, { status: 'confirmed' }, { new: true });
  if (!booking) return res.status(404).json({ error: 'Not found' });
  // Mark referral use as confirmed
  await ReferralUse.updateMany({ bookingId: booking._id }, { status: 'confirmed' });
  // Evaluate free delivery eligibility and mark on the user's bookings
  const goal = Number(process.env.REFERRAL_GOAL || 3);
  const minBooking = Number(process.env.MIN_BOOKING_AMOUNT || 10000);
  const user = await User.findById(booking.userId);
  if (user) {
    const successful = await ReferralUse.countDocuments({ referrerCode: user.referralCode, status: 'confirmed' });
    if (successful >= goal) {
      await Booking.updateMany({ userId: user._id, bookingAmount: { $gte: minBooking } }, { deliveryFree: true });
    }
  }
  return res.json({ ok: true });
});

app.post('/admin/bookings/:id/delivered', adminGuard, async (req, res) => {
  const { id } = req.params;
  const booking = await Booking.findByIdAndUpdate(id, { status: 'delivered' }, { new: true });
  if (!booking) return res.status(404).json({ error: 'Not found' });
  return res.json({ ok: true });
});

// Get referral progress for current user
app.get('/me/referrals/progress', auth, async (req, res) => {
  const me = await User.findById(req.user.uid);
  if (!me) return res.status(404).json({ error: 'User not found' });
  const successful = await ReferralUse.countDocuments({ referrerCode: me.referralCode, status: 'confirmed' });
  const pending = await ReferralUse.countDocuments({ referrerCode: me.referralCode, status: 'pending' });
  const goal = Number(process.env.REFERRAL_GOAL || 3);
  return res.json({ referralCode: me.referralCode, successful, pending, goal });
});

// Eligibility for free delivery based on goal and minimum booking amount
app.get('/me/eligibility', auth, async (req, res) => {
  const goal = Number(process.env.REFERRAL_GOAL || 3);
  const minBooking = Number(process.env.MIN_BOOKING_AMOUNT || 10000);
  const me = await User.findById(req.user.uid);
  if (!me) return res.status(404).json({ error: 'User not found' });
  const successful = await ReferralUse.countDocuments({ referrerCode: me.referralCode, status: 'confirmed' });
  const qualifyingBookings = await Booking.countDocuments({ userId: req.user.uid, bookingAmount: { $gte: minBooking } });
  const eligible = successful >= goal && qualifyingBookings > 0;
  return res.json({ eligible, successful, goal, minBooking, qualifyingBookings });
});

const port = Number(process.env.PORT || 4000);
app.listen(port, () => console.log(`API listening on :${port}`));


