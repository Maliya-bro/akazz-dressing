
const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
  googleId: { type: String, required: true, unique: true },
  email: { type: String, required: true, unique: true, lowercase: true },
  name: { type: String, required: true },
  picture: String,
  role: { type: String, enum: ['user', 'owner'], default: 'user' }
}, { timestamps: true });

module.exports = mongoose.model('User', userSchema);
