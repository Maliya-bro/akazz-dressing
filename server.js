
require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const mongoSanitize = require('express-mongo-sanitize');
const xss = require('xss-clean');
const hpp = require('hpp');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const multer = require('multer');
const ImageKit = require('imagekit');

const app = express();
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

// Trust Railway proxy for accurate IP rate limiting & secure cookies
app.set('trust proxy', 1);

// 1. High-Level Security Middlewares
app.use(helmet({
crossOriginResourcePolicy: { policy: "cross-origin" }
}));
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));
app.use(cookieParser());
app.use(mongoSanitize()); // Block NoSQL Injection
app.use(xss());           // Block XSS Attacks
app.use(hpp());           // Block HTTP Parameter Pollution

// Strict CORS configuration
const allowedOrigins = [
process.env.FRONTEND_URL,
'http://localhost:5500',
'http://127.0.0.1:5500'
].filter(Boolean);

app.use(cors({
origin: (origin, callback) => {
if (!origin || allowedOrigins.includes(origin)) {
callback(null, true);
} else {
callback(new Error('Blocked by CORS security policy'));
}
},
credentials: true,
methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
allowedHeaders: ['Content-Type', 'Authorization']
}));

// Rate Limiting
const apiLimiter = rateLimit({
windowMs: 15 * 60 * 1000,
max: 200,
standardHeaders: true,
legacyHeaders: false,
message: { error: 'Too many requests from this IP, please try again later.' }
});
const authLimiter = rateLimit({
windowMs: 15 * 60 * 1000,
max: 25,
message: { error: 'Too many login attempts, please wait 15 minutes.' }
});
app.use('/api/', apiLimiter);
app.use('/api/auth/', authLimiter);

// 2. Database Connection
mongoose.connect(process.env.MONGO_URI)
.then(() => console.log('MongoDB Connected Securely'))
.catch(err => console.error('MongoDB Connection Error:', err));

// 3. ImageKit & Multer Setup (Images Only, Max 5MB each)
const imagekit = new ImageKit({
publicKey: process.env.IMAGEKIT_PUBLIC_KEY,
privateKey: process.env.IMAGEKIT_PRIVATE_KEY,
urlEndpoint: process.env.IMAGEKIT_URL_ENDPOINT
});

const upload = multer({
storage: multer.memoryStorage(),
limits: { fileSize: 5 * 1024 * 1024, files: 7 },
fileFilter: (req, file, cb) => {
if (file.mimetype.startsWith('image/')) {
cb(null, true);
} else {
cb(new Error('Only image files are allowed!'), false);
}
}
});

// 4. Mongoose Schemas
const UserSchema = new mongoose.Schema({
googleId: { type: String, required: true, unique: true },
name: { type: String, required: true },
email: { type: String, required: true, unique: true },
picture: String,
address: { type: String, default: '' },
phone: { type: String, default: '' },
role: { type: String, enum: ['user', 'admin'], default: 'user' },
createdAt: { type: Date, default: Date.now }
});
const User = mongoose.model('User', UserSchema);

const ProductSchema = new mongoose.Schema({
name: { type: String, required: true, trim: true },
shortDesc: { type: String, required: true, trim: true },
longDesc: { type: String, required: true, trim: true },
price: { type: Number, required: true, min: 0 },
discountPrice: { type: Number, required: true, min: 0 },
colors: [{ type: String, trim: true }],
sizes: [{ type: String, trim: true }],
stock: { type: Number, required: true, min: 0 },
images: [{ type: String }],
reviews: [{
userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
userName: String,
rating: { type: Number, min: 1, max: 5 },
comment: String,
date: { type: Date, default: Date.now }
}],
createdAt: { type: Date, default: Date.now }
});
const Product = mongoose.model('Product', ProductSchema);

const OrderSchema = new mongoose.Schema({
orderId: { type: String, required: true, unique: true },
userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
productId: { type: mongoose.Schema.Types.ObjectId, ref: 'Product', required: true },
productName: String,
productImage: String,
selectedColor: String,
selectedSize: String,
price: Number,
customerName: String,
address: String,
phone: String,
status: { type: String, default: 'Pending WhatsApp Confirmation' },
createdAt: { type: Date, default: Date.now }
});
const Order = mongoose.model('Order', OrderSchema);

// 5. Auth Middlewares
const verifyAuth = (req, res, next) => {
const token = req.cookies.auth_token || (req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.split(' ')[1] : null);
if (!token) return res.status(401).json({ error: 'Authentication required. Please sign in.' });
try {
req.user = jwt.verify(token, process.env.JWT_SECRET);
next();
} catch {
return res.status(403).json({ error: 'Invalid or expired session. Please sign in again.' });
}
};

const verifyAdmin = (req, res, next) => {
verifyAuth(req, res, () => {
if (req.user.email !== process.env.OWNER_EMAIL || req.user.role !== 'admin') {
return res.status(403).json({ error: 'Access denied. Store owner only.' });
}
next();
});
};

// Health Check
app.get('/', (req, res) => res.json({ status: 'ok', message: 'Winter Luxe Secure API Running' }));

// --- AUTH ROUTES ---
app.post('/api/auth/google', async (req, res) => {
try {
const { credential } = req.body;
if (!credential) return res.status(400).json({ error: 'Missing Google credential' });

const ticket = await googleClient.verifyIdToken({
  idToken: credential,
  audience: process.env.GOOGLE_CLIENT_ID
});
const { sub, name, email, picture } = ticket.getPayload();
const isAdmin = email === process.env.OWNER_EMAIL;

let user = await User.findOne({ email });
if (!user) {
  user = await User.create({
    googleId: sub,
    name,
    email,
    picture,
    role: isAdmin ? 'admin' : 'user'
  });
} else if (isAdmin && user.role !== 'admin') {
  user.role = 'admin';
  await user.save();
}

const token = jwt.sign(
  { id: user._id, email: user.email, name: user.name, role: user.role },
  process.env.JWT_SECRET,
  { expiresIn: '7d' }
);

const isProd = process.env.NODE_ENV === 'production';
res.cookie('auth_token', token, {
  httpOnly: true,
  secure: isProd,
  sameSite: isProd ? 'none' : 'lax',
  maxAge: 7 * 24 * 60 * 60 * 1000
});

res.json({ success: true, user, token });


} catch (err) {
res.status(400).json({ error: 'Google verification failed.' });
}
});

app.get('/api/auth/me', verifyAuth, async (req, res) => {
const user = await User.findById(req.user.id).select('-__v -googleId');
if (!user) return res.status(404).json({ error: 'User not found' });
res.json({ user });
});

app.post('/api/auth/logout', (req, res) => {
const isProd = process.env.NODE_ENV === 'production';
res.clearCookie('auth_token', {
httpOnly: true,
secure: isProd,
sameSite: isProd ? 'none' : 'lax'
});
res.json({ success: true });
});

// --- PRODUCT ROUTES ---
app.get('/api/products', async (req, res) => {
try {
const products = await Product.find().sort({ createdAt: -1 }).lean();
res.json(products);
} catch {
res.status(500).json({ error: 'Failed to load products' });
}
});

app.get('/api/products/:id', async (req, res) => {
try {
if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
return res.status(400).json({ error: 'Invalid product ID' });
}
const product = await Product.findById(req.params.id).lean();
if (!product) return res.status(404).json({ error: 'Product not found' });
res.json(product);
} catch {
res.status(500).json({ error: 'Failed to load product' });
}
});

// Add Review to Product
app.post('/api/products/:id/reviews', verifyAuth, async (req, res) => {
try {
const { rating, comment } = req.body;
const numRating = Number(rating);
if (!numRating || numRating < 1 || numRating > 5 || !comment?.trim()) {
return res.status(400).json({ error: 'Valid rating (1-5) and comment required.' });
}
const product = await Product.findById(req.params.id);
if (!product) return res.status(404).json({ error: 'Product not found' });

product.reviews.unshift({
  userId: req.user.id,
  userName: req.user.name,
  rating: numRating,
  comment: comment.trim().slice(0, 400)
});
await product.save();
res.json({ success: true, reviews: product.reviews });


} catch {
res.status(500).json({ error: 'Failed to submit review' });
}
});

// Owner Upload Product (Up to 7 Images)
app.post('/api/products', verifyAdmin, upload.array('images', 7), async (req, res) => {
try {
if (!req.files || req.files.length === 0) {
return res.status(400).json({ error: 'Please upload at least 1 image.' });
}
const imageUrls = [];
for (const file of req.files) {
const uploaded = await imagekit.upload({
file: file.buffer,
fileName: cloth_${Date.now()}_${Math.random().toString(36).slice(2, 8)},
folder: '/winter-luxe'
});
imageUrls.push(uploaded.url);
}

const { name, shortDesc, longDesc, price, discountPrice, colors, sizes, stock } = req.body;
const numPrice = Number(price);
const numDiscount = Number(discountPrice || price);

const product = await Product.create({
  name,
  shortDesc,
  longDesc,
  price: numPrice,
  discountPrice: numDiscount > 0 ? numDiscount : numPrice,
  colors: colors.split(',').map(c => c.trim()).filter(Boolean),
  sizes: sizes.split(',').map(s => s.trim()).filter(Boolean),
  stock: Number(stock || 0),
  images: imageUrls
});
res.status(201).json({ success: true, product });


} catch (err) {
res.status(500).json({ error: err.message || 'Failed to upload product' });
}
});

// Owner Delete Product
app.delete('/api/products/:id', verifyAdmin, async (req, res) => {
try {
await Product.findByIdAndDelete(req.params.id);
res.json({ success: true });
} catch {
res.status(500).json({ error: 'Delete failed' });
}
});

// --- ORDER ROUTES ---
app.post('/api/orders', verifyAuth, async (req, res) => {
try {
const { productId, selectedColor, selectedSize, customerName, address, phone } = req.body;
if (!productId || !customerName?.trim() || !address?.trim() || !phone?.trim()) {
return res.status(400).json({ error: 'All order details are required.' });
}

const product = await Product.findById(productId);
if (!product) return res.status(404).json({ error: 'Product not found' });

const orderId = 'ORD-' + Date.now().toString(36).toUpperCase();
const orderPrice = product.discountPrice || product.price;

const order = await Order.create({
  orderId,
  userId: req.user.id,
  productId: product._id,
  productName: product.name,
  productImage: product.images[0] || '',
  selectedColor: selectedColor || 'Default',
  selectedSize: selectedSize || 'Default',
  price: orderPrice,
  customerName: customerName.trim(),
  address: address.trim(),
  phone: phone.trim()
});

await User.findByIdAndUpdate(req.user.id, {
  address: address.trim(),
  phone: phone.trim()
});

const itemLink = `${process.env.FRONTEND_URL}/order.html?id=${product._id}&order=${orderId}`;
const msg =
  `🎄 *NEW ORDER: ${orderId}*\n\n` +
  `👕 *Item:* ${product.name}\n` +
  `🎨 *Color:* ${order.selectedColor}\n` +
  `📏 *Size:* ${order.selectedSize}\n` +
  `💰 *Price:* Rs. ${order.price}\n` +
  `📝 *Details:* ${product.shortDesc}\n` +
  `🖼️ *Image:* ${order.productImage}\n` +
  `🔗 *Direct Item Link:* ${itemLink}\n\n` +
  `👤 *Customer:* ${order.customerName}\n` +
  `📞 *Phone:* ${order.phone}\n` +
  `📍 *Address:* ${order.address}`;

const whatsappUrl = `https://wa.me/${process.env.OWNER_WHATSAPP}?text=${encodeURIComponent(msg)}`;
res.json({ success: true, order, whatsappUrl });


} catch {
res.status(500).json({ error: 'Order placement failed' });
}
});

app.get('/api/orders/my', verifyAuth, async (req, res) => {
try {
const orders = await Order.find({ userId: req.user.id }).sort({ createdAt: -1 }).lean();
res.json(orders);
} catch {
res.status(500).json({ error: 'Failed to load orders' });
}
});

// Global Error Handler
app.use((err, req, res, next) => {
res.status(400).json({ error: err.message || 'Bad request' });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(Secure Server listening on port ${PORT}));
