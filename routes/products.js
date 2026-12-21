
const express = require('express');
const router = express.Router();
const multer = require('multer');
const ImageKit = require('imagekit');
const Product = require('../models/Product');
const { protect, ownerOnly } = require('../middleware/auth');

const imagekit = new ImageKit({
  publicKey: process.env.IMAGEKIT_PUBLIC_KEY,
  privateKey: process.env.IMAGEKIT_PRIVATE_KEY,
  urlEndpoint: process.env.IMAGEKIT_URL_ENDPOINT
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 6 * 1024 * 1024, files: 7 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('image/')) cb(null, true);
    else cb(new Error('Only images allowed'));
  }
});

// GET all
router.get('/', async (req, res) => {
  try {
    const products = await Product.find().sort({ createdAt: -1 }).limit(200);
    res.json({ products });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// GET single
router.get('/:id', async (req, res) => {
  try {
    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ error: 'Not found' });
    res.json({ product });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// POST create (owner only)
router.post('/', protect, ownerOnly, upload.array('images', 7), async (req, res) => {
  try {
    const { name, shortDesc, longDesc, price, discountPrice, colors, sizes, stock } = req.body;
    if (!name || !shortDesc || !longDesc || !price) {
      return res.status(400).json({ error: 'Missing required fields' });
    }
    if (!req.files?.length) return res.status(400).json({ error: 'At least 1 image required' });

    const imageUrls = [];
    for (let i = 0; i < req.files.length; i++) {
      const file = req.files[i];
      const result = await imagekit.upload({
        file: file.buffer.toString('base64'),
        fileName: `product-${Date.now()}-${i}`,
        folder: '/products'
      });
      imageUrls.push(result.url);
    }

    const product = await Product.create({
      name: String(name).slice(0, 120),
      shortDesc: String(shortDesc).slice(0, 250),
      longDesc: String(longDesc).slice(0, 3000),
      price: Number(price),
      discountPrice: discountPrice ? Number(discountPrice) : undefined,
      colors: colors ? String(colors).split(',').map(c => c.trim()).filter(Boolean) : [],
      sizes: sizes ? String(sizes).split(',').map(s => s.trim()).filter(Boolean) : [],
      stock: Number(stock) || 0,
      images: imageUrls,
      createdBy: req.user._id
    });
    res.status(201).json({ product });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// DELETE (owner)
router.delete('/:id', protect, ownerOnly, async (req, res) => {
  try {
    await Product.findByIdAndDelete(req.params.id);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Add review
router.post('/:id/reviews', async (req, res) => {
  try {
    const { name, rating, comment } = req.body;
    if (!name || !rating) return res.status(400).json({ error: 'Name & rating required' });
    const product = await Product.findById(req.params.id);
    if (!product) return res.status(404).json({ error: 'Not found' });
    product.reviews.push({
      name: String(name).slice(0, 60),
      rating: Math.min(5, Math.max(1, Number(rating))),
      comment: String(comment || '').slice(0, 500)
    });
    await product.save();
    res.json({ product });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

module.exports = router;
