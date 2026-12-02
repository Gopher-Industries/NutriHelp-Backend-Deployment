const supabase = require('../dbConnection');

async function addMfaToken(userId, token) {
  const { error } = await supabase.rpc('issue_mfa_token', { p_user_id: userId, p_token: token });
  if (error) throw new Error('Could not persist MFA challenge');
}

async function verifyMfaToken(userId, token) {
  const { data, error } = await supabase.from('mfatokens')
    .select('id')
    .eq('user_id', userId)
    .eq('token', token)
    .eq('is_used', false)
    .limit(1);
  if (error) throw new Error('Could not read MFA challenge');
  if (!data?.length) return false;

  // Pin consumption to this issuance, even if a concurrent resend replaces it.
  const { data: consumed, error: consumeError } = await supabase.from('mfatokens')
    .update({ is_used: true })
    .eq('id', data[0].id)
    .eq('is_used', false)
    .gt('expiry', new Date().toISOString())
    .select('id');
  if (consumeError) throw new Error('Could not consume MFA challenge');
  return consumed?.length === 1;
}

module.exports = { addMfaToken, verifyMfaToken };
