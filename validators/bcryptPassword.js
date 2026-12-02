// bcrypt counts bytes, so a multibyte password can reach its limit early.
const passwordLengthMessage = 'Password must be at most 72 UTF-8 bytes';

function fitsBcrypt(password) {
  return typeof password === 'string' && Buffer.byteLength(password, 'utf8') <= 72;
}

module.exports = { fitsBcrypt, passwordLengthMessage };
