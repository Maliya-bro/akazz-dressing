
const mongoose = require('mongoose');

const productSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 120 },
  shortDesc: { type: String, required: true, maxlength: 250 },
  longDesc: { type: String, required: true, maxlength: 3000 },
  price: { type: Number, required: true, min: 0 },
  discountPrice: { type: Number, min: 0 },
  colors: [String],
  sizes: [String],
  stock: { type: Number, default: 0, min: 0 },
  images: [String],
  reviews: [{
    name: String,
    rating: { type: Number, min: 1, max: 5 },
    comment: String,
    createdAt: { type: Date, default: Date.now }
  }],
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }
}, { timestamps: true });

productSchema.virtual('avgRating').get(function () {
  if (!this.reviews.length) return 0;
  return (this.reviews.reduce((s, r) => s + r.rating, 0) / this.reviews.length).toFixed(1);
});

productSchema.set('toJSON', { virtuals: true });
productSchema.set('toObject', { virtuals: true });

module.exports = mongoose.model('Product', productSchema);
