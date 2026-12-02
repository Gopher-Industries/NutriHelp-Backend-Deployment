const http = require('node:http');
const express = require('express');
const cors = require('cors');

module.exports = function startApi({ apiPort, webUrl, authPort, restPort }) {
  const app = express();
  app.use(cors({ origin: webUrl, credentials: true }));
  for (const [prefix, port] of [
    ['/auth/v1', authPort],
    ['/rest/v1', restPort],
  ]) {
    app.use(prefix, (req, res) => {
      const upstream = http.request(
        {
          hostname: '127.0.0.1',
          port,
          path: req.url,
          method: req.method,
          headers: { ...req.headers, host: '127.0.0.1:' + port },
        },
        (response) => {
          res.writeHead(response.statusCode, response.headers);
          response.pipe(res);
        }
      );
      upstream.on('error', () => res.sendStatus(502));
      req.pipe(upstream);
    });
  }
  app.use(express.json());
  app.use('/api/signup', require('../../routes/signup'));
  app.use('/api/login', require('../../routes/login'));
  const { authenticateToken } = require('../../middleware/authenticateToken');
  app.get(
    '/api/auth/profile',
    authenticateToken,
    require('../../controller/authController').getProfile
  );
  app.get(
    '/api/mealplan',
    authenticateToken,
    require('../../middleware/authorizeRoles')('user', 'nutritionist', 'admin'),
    require('../../controller/mealplanController').getMealPlan
  );
  app.listen(apiPort, '127.0.0.1');
};
