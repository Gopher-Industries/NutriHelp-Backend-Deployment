const { before, after, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const express = require('express');
const request = require('supertest');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const proxyquire = require('proxyquire').noCallThru();
const { startBackend } = require('./support/registrationBackend.cjs');

describe('web registration, password login and email MFA (local only)', () => {
  let backend, api;
  const mailbox = [];
  let rejectDelivery = false;
  const events = [];
  const form = {
    name: 'Example User',
    password: 'Example123!',
    contact_number: '0412345678',
    address: '123 Example Street',
  };
  const signup = (email, password = form.password) =>
    api.post('/api/signup').send({ ...form, email, password });
  const login = (email, password = form.password) =>
    api.post('/api/login').send({ email, password });
  const mfa = (email, code) =>
    api.post('/api/login/mfa').send({ email, password: form.password, mfa_token: code });
  before(async () => {
    backend = await startBackend();
    Object.assign(process.env, {
      NODE_ENV: 'test',
      SUPABASE_URL: backend.url,
      SUPABASE_ANON_KEY: 'fixture-anon',
      SUPABASE_SERVICE_ROLE_KEY: 'fixture-service',
      JWT_TOKEN: 'local-session-signing-fixture',
      ENCRYPTION_KEY_SOURCE: 'env',
      ENCRYPTION_KEY_ENV_NAME: 'ENCRYPTION_KEY',
      ENCRYPTION_KEY: randomBytes(32).toString('hex'),
      GMAIL_USER: 'fixture@example.invalid',
      GMAIL_CLIENT_ID: 'test',
      GMAIL_CLIENT_SECRET: 'test',
      GMAIL_REFRESH_TOKEN: 'test',
    });
    const logLoginEvent = async (event) => {
      events.push(event.eventType);
    };
    const signupService = proxyquire('../services/signupService', {
      '../Monitor_&_Logging/loginLogger': logLoginEvent,
    });
    const signupController = proxyquire('../controller/signupController', {
      '../services/signupService': signupService,
    });
    const emailService = proxyquire('../utils/emailService', {
      googleapis: {
        google: {
          auth: {
            OAuth2: class {
              setCredentials() {}
              on() {}
            },
          },
          gmail: () => ({
            users: {
              messages: {
                send: async ({ requestBody }) => {
                  if (rejectDelivery) throw new Error('synthetic-private-provider-detail');
                  mailbox.push(Buffer.from(requestBody.raw, 'base64url').toString());
                  return { data: { id: String(mailbox.length) } };
                },
              },
            },
          }),
        },
      },
    });
    const loginController = proxyquire('../controller/loginController', {
      '../services/mfaChallenge': proxyquire('../services/mfaChallenge', {
        '../utils/emailService': emailService,
      }),
      '../services/signupService': signupService,
      '../utils/emailService': emailService,
      '../Monitor_&_Logging/loginLogger': logLoginEvent,
      '../services/securityEventService': { logSecurityEvent: async () => {} },
      '../services/securityLogger': { createLog: () => ({}), log: () => {} },
      '../services/sessionLogService': { sessionHookOnLoginSuccess: async () => {} },
      '../utils/logger': { error: () => {}, warn: () => {} },
    });
    const app = express().use(express.json());
    // All cases share one loopback address. Rate limiting has its own suite.
    const pass = (_req, _res, next) => next();
    app.use(
      '/api/signup',
      proxyquire('../routes/signup', { '../controller/signupController.js': signupController,
        '../middleware/rateLimiter': { signupLimiter: pass } })
    );
    app.use(
      '/api/login',
      proxyquire('../routes/login', { '../controller/loginController.js': loginController,
        '../middleware/rateLimiter': { loginLimiter: pass, mfaResendLimiter: pass } })
    );
    api = request(app);
  });
  after(async () => {
    if (backend) await backend.close();
  });
  async function completeLogin(email) {
    const challenge = await login(email).expect(202);
    assert.equal(challenge.body.success, true);
    assert.equal(challenge.body.data.mfaRequired, true);
    assert.equal(challenge.body.data.email, email);
    assert.equal(typeof challenge.body.data.message, 'string');
    assert.equal(challenge.body.data.session, undefined);
    const message = mailbox.at(-1);
    assert.ok(message.includes('To: ' + email));
    const code = message.match(/<h2[^>]*>(\d{6})<\/h2>/)?.[1];
    assert.ok(code, 'MFA email contains the generated code');
    if (email === 'normal@example.invalid')
      await mfa(email, code === '111111' ? '222222' : '111111').expect(401);
    const result = await mfa(email, code).expect(200);
    assert.equal(result.body.data.user.email, email);
    assert.equal(result.body.data.user.password, undefined);
    assert.equal(
      jwt.verify(result.body.data.session.accessToken, process.env.JWT_TOKEN).userId,
      result.body.data.user.user_id
    );
    return code;
  }
  it('creates a usable login row, issues an MFA email and returns a signed session only after verification', async () => {
    const email = 'normal@example.invalid';
    await signup(email).expect(201);
    const {
      rows: [row],
    } = await backend.db.query('SELECT * FROM users WHERE email=$1', [email]);
    assert.ok(await bcrypt.compare(form.password, row.password));
    assert.equal(row.mfa_enabled, true);
    assert.ok(!row.contact_number.includes(form.contact_number));
    const code = await completeLogin(email);
    await mfa(email, code).expect(401);
    await signup(email, 'Different123!').expect(400);
  });
  it('does not report success on write failure; the original owner can recover and complete MFA', async () => {
    const email = 'orphan@example.invalid';
    const count = events.filter((e) => e === 'SIGNUP_SUCCESS').length;
    backend.options.failNextInsert = true;
    await signup(email).expect(500);
    assert.equal(events.filter((e) => e === 'SIGNUP_SUCCESS').length, count);
    assert.ok(backend.identities.has(email));
    await login(email, 'Different123!').expect(404);
    assert.equal(
      (await backend.db.query('SELECT * FROM users WHERE email=$1', [email])).rows.length,
      0
    );
    await completeLogin(email);
  });
  it('waits for email confirmation when signup returns no session', async () => {
    const email = 'pending@example.invalid';
    backend.options.confirmFirst = true;
    try {
      assert.equal((await signup(email).expect(409)).body.code, 'SIGNUP_PENDING');
    } finally {
      backend.options.confirmFirst = false;
    }
    assert.equal((await login(email).expect(403)).body.code, 'EMAIL_CONFIRMATION_REQUIRED');
    backend.identities.get(email).user.email_confirmed_at = new Date().toISOString();
    await completeLogin(email);
  });
  it('recovers an older Auth identity without profile metadata via explicit registration and original password', async () => {
    const email = 'legacy@example.invalid';
    backend.identities.set(email, {
      password: form.password,
      user: {
        id: '9f754dd0-68c8-4c71-991d-acbc019e099b',
        email,
        email_confirmed_at: new Date().toISOString(),
        user_metadata: {},
      },
    });
    assert.equal((await login(email).expect(409)).body.code, 'SIGNUP_PROFILE_REQUIRED');
    await signup(email, 'Different123!').expect(409);
    assert.equal(
      (await backend.db.query('SELECT * FROM users WHERE email=$1', [email])).rows.length,
      0
    );
    await signup(email).expect(201);
    await completeLogin(email);
  });
  it('creates at most one login row when registration is retried concurrently', async () => {
    const email = 'parallel@example.invalid';
    const result = await Promise.all([signup(email), signup(email)]);
    assert.deepEqual(result.map((r) => r.status).sort(), [201, 400]);
    assert.equal(
      (await backend.db.query('SELECT * FROM users WHERE email=$1', [email])).rows.length,
      1
    );
  });
  it('surfaces database read errors and refuses to claim an unsent MFA email', async () => {
    backend.options.failNextRead = true;
    await login('normal@example.invalid').expect(500);
    const count = mailbox.length;
    delete process.env.GMAIL_REFRESH_TOKEN;
    try {
      const response = await login('normal@example.invalid').expect(503);
      assert.equal(response.body.success, false);
      assert.equal(response.body.code, 'AUTH_MFA_UNAVAILABLE');
      assert.equal(typeof response.body.error, 'string');
      assert.equal(response.body.data, undefined);
      const active = await backend.db.query(
        'SELECT id FROM mfatokens JOIN users USING (user_id) WHERE email=$1 AND NOT is_used',
        ['normal@example.invalid']
      );
      assert.equal(active.rows.length, 0);
    } finally {
      process.env.GMAIL_REFRESH_TOKEN = 'test';
    }
    assert.equal(mailbox.length, count);
  });
  it('handles concurrent login, resend and verification without multiple active challenges or sessions', async () => {
    const email = 'race@example.invalid';
    await signup(email).expect(201);
    await Promise.all([
      login(email).expect(202),
      api.post('/api/login/resend-mfa').send({ email }).expect(200),
    ]);
    const active = await backend.db.query(
      'SELECT token FROM mfatokens JOIN users USING (user_id) WHERE email=$1 AND NOT is_used', [email]
    );
    assert.equal(active.rows.length, 1);
    const code = String(active.rows[0].token);
    const deliveries = mailbox.filter(msg => msg.includes('To: ' + email));
    assert.equal(deliveries.length, 2);
    assert.ok(deliveries.some(msg => msg.includes('>' + code + '<')));
    const attempts = await Promise.all([mfa(email, code), mfa(email, code)]);
    assert.deepEqual(attempts.map(r => r.status).sort(), [200, 401]);
    assert.ok(attempts.find(r => r.status === 200).body.data.session.accessToken);
    const rejected = attempts.find(r => r.status === 401).body;
    assert.equal(rejected.code, 'AUTH_MFA_INVALID');
    assert.equal(rejected.data, undefined);
    await mfa(email, code).expect(401);
  });
  it('keeps the last delivered code usable when a resend fails, without disclosing provider details', async () => {
    const email = 'retrymail@example.invalid';
    await signup(email).expect(201);
    await login(email).expect(202);
    const code = mailbox.at(-1).match(/<h2[^>]*>(\d{6})<\/h2>/)[1];
    rejectDelivery = true;
    try {
      const res = await api.post('/api/login/resend-mfa').send({ email }).expect(503);
      assert.equal(res.body.code, 'AUTH_MFA_UNAVAILABLE');
      assert.equal(res.body.data, undefined);
      assert.ok(!JSON.stringify(res.body).includes('synthetic-private-provider-detail'));
    } finally {
      rejectDelivery = false;
    }
    await mfa(email, code).expect(200);
    await mfa(email, code).expect(401);
  });
  it('accepts exactly 72 UTF-8 bytes and rejects a longer password without creating an identity', async () => {
    const base = 'Ab1!' + 'é'.repeat(34);
    assert.equal(Buffer.byteLength(base), 72);
    await signup('boundary@example.invalid', base).expect(201);
    const email = 'toolong@example.invalid';
    const invalid = await signup(email, base + 'x').expect(400);
    assert.equal(invalid.body.code, 'VALIDATION_ERROR');
    assert.ok(invalid.body.errors.some(e => e.field === 'password' && e.message.includes('72')));
    assert.ok(!JSON.stringify(invalid.body).includes(base));
    assert.equal(backend.identities.has(email), false);
    const identity = backend.identities.get('boundary@example.invalid');
    backend.identities.set(email, { password: base + 'x', user: { ...identity.user, email } });
    assert.equal((await login(email, base + 'x').expect(400)).body.code, 'VALIDATION_ERROR');
    await login('boundary@example.invalid', base + 'x').expect(400);
    await login('boundary@example.invalid', base).expect(202);
    assert.equal((await backend.db.query('SELECT user_id FROM users WHERE email=$1', [email])).rows.length, 0);
  });
  it('registers and logs in a new account alongside 56 historical rows and rejects all occupied addresses', async () => {
    const sql = file => readFileSync(path.join(__dirname, '../database', file), 'utf8');
    const preflight = sql('preflight/registration_email.sql');
    const migration = sql('migrations/006_registration_email_uniqueness.sql');
    const oldRows = async () => (await backend.db.query(
      'SELECT user_id,email,password,registration_email_key FROM users WHERE user_id <= 56 ORDER BY user_id'
    )).rows;
    const before = await oldRows();
    assert.equal(before.length, 56);
    const { rows: [counts] } = await backend.db.query(preflight);
    assert.equal(Number(counts.conflicting_email_groups), 12);
    await assert.rejects(backend.db.exec(migration), /Email preflight failed/);
    for (const email of ['archived0@example.invalid', 'mixed@example.invalid']) {
      const response = await signup(email).expect(400);
      assert.equal(response.body.errors[0].field, 'email');
      assert.equal(backend.identities.has(email), false);
    }
    const email = 'signup-after-upgrade@example.invalid';
    await signup(email).expect(201);
    await completeLogin(email);
    assert.deepEqual(await oldRows(), before);
    assert.deepEqual((await backend.db.query('SELECT user_id FROM meal_plans ORDER BY user_id')).rows,
      [{ user_id: 1 }, { user_id: 2 }]);
  });
});
