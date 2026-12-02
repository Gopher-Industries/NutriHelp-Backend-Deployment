const cors = require('cors');

module.exports = function browserCors(env = process.env) {
  const origins = new Set([env.FRONTEND_ORIGIN].filter(Boolean));
  if (env.NODE_ENV !== 'production') {
    for (const origin of (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean)) {
      origins.add(origin);
    }
  }
  if (env.ALLOW_LOCAL_FRONTEND === 'true') origins.add('http://localhost:3000');

  const allow = cors({
    origin: true,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token'],
  });
  return function checkOrigin(req, res, next) {
    const origin = req.get('Origin');
    if (origin && !origins.has(origin)) {
      res.vary('Origin');
      return res.status(403).json({ error: 'Browser origin is not allowed' });
    }
    return allow(req, res, next);
  };
};
