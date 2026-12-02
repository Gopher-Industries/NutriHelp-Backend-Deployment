const { it } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const browserCors = require('../middleware/browserCors');

const local = 'http://localhost:3000';
const web = 'https://web.example.test';
function app(env = {}) {
  const api = express();
  api.use(browserCors({ NODE_ENV: 'production', FRONTEND_ORIGIN: web, ...env }));
  api.post('/api/login', (_req, res) => res.sendStatus(200));
  return api;
}
const preflight = (api, origin) => request(api).options('/api/login')
  .set('Origin', origin).set('Access-Control-Request-Method', 'POST')
  .set('Access-Control-Request-Headers', 'content-type');

it('keeps the deployed web origin when opting into local frontend access', async () => {
  const api = app({ ALLOW_LOCAL_FRONTEND: 'true' });
  for (const origin of [local, web]) {
    const response = await preflight(api, origin).expect(204);
    assert.equal(response.headers['access-control-allow-origin'], origin);
    assert.equal(response.headers['access-control-allow-credentials'], 'true');
    assert.match(response.headers['access-control-allow-methods'], /POST/);
    assert.match(response.headers['access-control-allow-headers'], /content-type/i);
    await request(api).post('/api/login').set('Origin', origin).expect('Access-Control-Allow-Origin', origin).expect(200);
  }
});
it('keeps local access off by default and ignores development origins in production', async () => {
  const api = app({ ALLOWED_ORIGINS: local });
  const response = await preflight(api, local).expect(403);
  assert.equal(response.headers['access-control-allow-origin'], undefined);
  await preflight(api, web).expect(204);
});
it('does not extend the local exception to any other host, port or opaque origin', async () => {
  const api = app({ ALLOW_LOCAL_FRONTEND: 'true' });
  for (const origin of ['http://localhost:3001', 'http://localhost.example.test:3000', 'null']) {
    await preflight(api, origin).expect(403);
    await request(api).post('/api/login').set('Origin', origin).expect(403);
  }
});
it('preserves non-browser clients and the existing development allowlist', async () => {
  await request(app()).post('/api/login').expect(200);
  const dev = 'http://localhost:8888';
  await preflight(app({ NODE_ENV: 'development', ALLOWED_ORIGINS: ' ' + dev }), dev).expect(204);
});
