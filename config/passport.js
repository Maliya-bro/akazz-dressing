
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const User = require('../models/User');

module.exports = (passport) => {
  passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL
  }, async (accessToken, refreshToken, profile, done) => {
    try {
      let user = await User.findOne({ googleId: profile.id });
      if (user) return done(null, user);

      const email = profile.emails?.[0]?.value?.toLowerCase();
      const role = email === process.env.OWNER_EMAIL?.toLowerCase() ? 'owner' : 'user';

      user = await User.create({
        googleId: profile.id,
        email,
        name: profile.displayName,
        picture: profile.photos?.[0]?.value,
        role
      });
      done(null, user);
    } catch (err) { done(err, null); }
  }));
};
