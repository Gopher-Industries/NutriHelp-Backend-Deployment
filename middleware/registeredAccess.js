const { authenticateToken } = require('./authenticateToken');
const authorizeRoles = require('./authorizeRoles');

// Browser guest IDs, cookies and feature flags never grant API permissions.
// Match the registered roles already used by the meal-plan routes.
const registeredAccess = [authenticateToken, authorizeRoles('user', 'nutritionist', 'admin')];
const adminAccess = [authenticateToken, authorizeRoles('admin')];

// Older clients echo user_id or userId. Only the verified token selects the record.
function requireOwnUser(req, res, next) {
  const owner = String(req.user.userId);
  const supplied = [req.params, req.query, req.body].flatMap(
    source => [source?.user_id, source?.userId]
  );
  if (supplied.some(id => id !== undefined &&
      (!['string', 'number'].includes(typeof id) || String(id) !== owner))) {
    return res.status(403).json({ success: false, code: 'ACCESS_DENIED' });
  }
  return next();
}

module.exports = { registeredAccess, adminAccess, requireOwnUser };
