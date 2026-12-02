const { test } = require('node:test');
const assert = require('node:assert/strict');
const nodemailer = require('nodemailer');

const servicePath = require.resolve('../utils/emailService');

for (const scenario of [
  {
    name: 'local development captures MFA mail',
    mode: 'development',
    url: 'http://127.0.0.1:55420',
    enabled: true,
  },
  {
    name: 'production ignores the Mailpit port',
    mode: 'production',
    url: 'http://127.0.0.1:55420',
    enabled: false,
  },
  {
    name: 'development with a hosted database ignores the Mailpit port',
    mode: 'development',
    url: 'https://example.invalid',
    enabled: false,
  },
]) {
  test(scenario.name, async (t) => {
    const settings = {
      NODE_ENV: scenario.mode,
      SUPABASE_URL: scenario.url,
      LOCAL_AUTH_SMTP_PORT: '1025',
      GMAIL_CLIENT_ID: '',
      GMAIL_CLIENT_SECRET: '',
      GMAIL_REFRESH_TOKEN: '',
      GMAIL_USER: '',
    };
    const previous = Object.fromEntries(
      Object.keys(settings).map((key) => [key, process.env[key]])
    );
    t.after(() => {
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
      delete require.cache[servicePath];
    });
    Object.assign(process.env, settings);
    delete require.cache[servicePath];
    const sendMail = t.mock.fn(async () => ({}));
    const transport = t.mock.method(nodemailer, 'createTransport', () => ({ sendMail }));
    const { sendMfaEmail } = require(servicePath);
    if (scenario.enabled) {
      await sendMfaEmail('local@example.test', '123456');
      assert.equal(transport.mock.calls[0].arguments[0].host, '127.0.0.1');
      assert.equal(transport.mock.calls[0].arguments[0].port, 1025);
      assert.equal(sendMail.mock.calls[0].arguments[0].to, 'local@example.test');
    } else {
      await assert.rejects(sendMfaEmail('local@example.test', '123456'), /not configured/);
      assert.equal(transport.mock.callCount(), 0);
    }
  });
}
