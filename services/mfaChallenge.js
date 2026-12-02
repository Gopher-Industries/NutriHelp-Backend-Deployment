const { randomInt } = require('node:crypto');
const { addMfaToken } = require('../model/addMfaToken');
const { sendMfaEmail } = require('../utils/emailService');
const { ServiceError } = require('./serviceError');

async function issueMfaChallenge(user) {
  const token = randomInt(100000, 1000000);
  try {
    // Keep the previous challenge usable if the mail provider rejects delivery.
    await sendMfaEmail(user.email, token);
    await addMfaToken(user.user_id, token);
  } catch {
    throw new ServiceError(503, 'Unable to issue a verification code. Please try again later.', {
      code: 'AUTH_MFA_UNAVAILABLE',
    });
  }
}

module.exports = { issueMfaChallenge };
