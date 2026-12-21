
const mongoose = require('mongoose');
const crypto = require('crypto');

const orderSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  product: { type: mongoose.Schema.Types.ObjectId, ref: 'Product', required: true },
  color: String,
  size: String,
  quantity: { type: Number, default: 1, min: 1 },
  name: { type: String, required: true },
  address: { type: String, required: true },
  phone: { type: String, required: true },
  total: { type: Number, required: true },
  status: { type: String, enum: ['pending', 'confirmed', 'cancelled'], default: 'pending' },
  shareToken: { type: String, default: () => crypto.randomBytes(16).toString('hex') }
}, { timestamps: true });

module.exports = mongoose.model('Order', orderSchema);
