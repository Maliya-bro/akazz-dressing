
const express = require('express');
const router = express.Router();
const Order = require('../models/Order');
const Product = require('../models/Product');
const { protect } = require('../middleware/auth');

// Create order
router.post('/', protect, async (req, res) => {
  try {
    const { productId, color, size, quantity = 1, name, address, phone } = req.body;
    if (!productId || !name || !address || !phone) {
      return res.status(400).json({ error: 'Missing fields' });
    }
    const product = await Product.findById(productId);
    if (!product) return res.status(404).json({ error: 'Product not found' });

    const unitPrice = product.discountPrice || product.price;
    const total = unitPrice * Number(quantity);

    const order = await Order.create({
      user: req.user._id,
      product: product._id,
      color, size,
      quantity: Number(quantity),
      name: String(name).slice(0, 100),
      address: String(address).slice(0, 300),
      phone: String(phone).slice(0, 20),
      total
    });
    res.status(201).json({ order });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// My orders
router.get('/my', protect, async (req, res) => {
  try {
    const orders = await Order.find({ user: req.user._id })
      .populate('product', 'name images price discountPrice')
      .sort({ createdAt: -1 });
    res.json({ orders });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// View order via share token (owner / anyone with link)
router.get('/view/:id', async (req, res) => {
  try {
    const { token } = req.query;
    const order = await Order.findById(req.params.id).populate('product');
    if (!order || order.shareToken !== token) {
      return res.status(404).json({ error: 'Order not found' });
    }
    res.json({ order });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Confirm / Cancel
router.patch('/:id/status', protect, async (req, res) => {
  try {
    const { status } = req.body;
    if (!['confirmed', 'cancelled'].includes(status)) {
      return res.status(400).json({ error: 'Invalid status' });
    }
    const order = await Order.findOne({ _id: req.params.id, user: req.user._id });
    if (!order) return res.status(404).json({ error: 'Not found' });
    order.status = status;
    await order.save();
    res.json({ order });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

module.exports = router;
