'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createSessions, LIFETIME_MS } = require('./session.cjs');

// Deterministic command double. An optional separate test uses live loopback Redis.
function fixture() {
  let time = 1800000000000;
  const data = new Map();
  const redis = {
    async sendCommand([op, key, value, condition, ttl, at]) {
      if (data.get(key)?.at <= time) data.delete(key);
      if (op === 'GET') return data.get(key)?.value ?? null;
      if (op === 'DEL') return Number(data.delete(key));
      assert.equal(op, 'SET');
      if (condition === 'NX') {
        assert.equal(ttl, 'PXAT');
        if (data.has(key)) return null;
        data.set(key, { value, at: Number(at) });
      } else {
        assert.deepEqual([condition, ttl], ['XX', 'KEEPTTL']);
        if (!data.has(key)) return null;
        data.get(key).value = value;
      }
      return 'OK';
    },
  };
  return { data, redis, api: createSessions(redis, () => time), advance: ms => { time += ms; } };
}

const sample = { mealIds: ['demo-02'] };

test('two guests stay separate and only opaque handles leave the service', async () => {
  const { api, data } = fixture();
  const a = await api.start();
  const b = await api.start();
  assert.notEqual(a.token, b.token);
  await api.replace(a.token, sample);
  assert.deepEqual((await api.read(b.token)).mealIds, []);
  assert.deepEqual((await api.read(a.token)).mealIds, sample.mealIds);
  assert.equal(JSON.stringify([...data]).includes(a.token), false);
  assert.deepEqual(Object.keys(await api.read(a.token)).sort(), ['expiresAt', 'mealIds']);
});

test('last-millisecond save and reload do not extend 24 hours', async () => {
  const { api, data, advance } = fixture();
  assert.equal(LIFETIME_MS, 86400000);
  const { token, session } = await api.start();
  advance(LIFETIME_MS - 1);
  assert.equal((await api.replace(token, sample)).expiresAt, session.expiresAt);
  assert.equal([...data.values()][0].at, session.expiresAt);
  assert.deepEqual((await api.read(token)).mealIds, sample.mealIds);
  advance(1);
  assert.equal(await api.read(token), null);
  assert.equal(await api.replace(token, sample), null);
  assert.equal(data.size, 0);
});

test('exit is idempotent and another tab cannot reuse the old session', async () => {
  const { api } = fixture();
  const { token } = await api.start();
  await api.replace(token, sample);
  await api.end(token);
  await api.end(token);
  assert.equal(await api.read(token), null);
  assert.equal(await api.replace(token, sample), null);
  assert.deepEqual((await api.start()).session.mealIds, []);
});

for (const cause of ['exit', 'expiry']) {
  test('in-flight save cannot undo ' + cause, async () => {
    const { api, redis, advance, data } = fixture();
    const { token } = await api.start();
    const original = redis.sendCommand;
    redis.sendCommand = async args => {
      if (args[0] === 'SET') {
        if (cause === 'exit') await api.end(token);
        else advance(LIFETIME_MS);
      }
      return original(args);
    };
    assert.equal(await api.replace(token, sample), null);
    assert.equal(data.size, 0);
  });
}

test('only synthetic catalogue IDs pass, no health fields or client identities', async () => {
  const { api } = fixture();
  const { token } = await api.start();
  for (const invalid of [null, {}, { mealIds: ['free text'] }, { mealIds: ['demo-01', 'demo-01'] },
    ...['healthConditions', 'allergies', 'email', 'user_id', 'expiresAt', 'notes', 'token']
      .map(field => ({ ...sample, [field]: 'synthetic' }))]) {
    await assert.rejects(api.replace(token, invalid), /INVALID_SELECTION/);
  }
  assert.deepEqual((await api.read(token)).mealIds, []);
});

test('no identity from local guest IDs, missing cookies or unknown handles', async () => {
  const { api } = fixture();
  await api.start();
  for (const token of [undefined, '', 'guest-abc', '0'.repeat(64)]) {
    assert.equal(await api.read(token), null);
    assert.equal(await api.replace(token, sample), null);
  }
});

test('store errors fail closed and redact details, including deletion failures', async () => {
  const { redis, api } = fixture();
  const { token } = await api.start();
  redis.sendCommand = async () => { throw new Error('private detail'); };
  for (const fn of [() => api.start(), () => api.read(token),
    () => api.replace(token, sample), () => api.end(token)]) {
    await assert.rejects(fn(), { message: 'STORE_UNAVAILABLE' });
  }
});

test('loopback Redis integration (opt-in, disposable empty test instance only)',
  { skip: process.env.NUTRIHELP_GUEST_TEST_REDIS !== '1' }, async t => {
    const { createClient } = require('@redis/client');
    const client = createClient({ socket: { host: '127.0.0.1', port: 16379, reconnectStrategy: false } });
    client.on('error', () => {});
    await client.connect();
    t.after(() => client.destroy());
    assert.equal(await client.dbSize(), 0, 'Use a fresh disposable instance');
    const api = createSessions(client);
    const { token } = await api.start();
    try {
      const [key] = await client.keys('nutrihelp:guest-demo:v1:*');
      const first = await client.pTTL(key);
      assert.ok(first > 86390000 && first <= LIFETIME_MS);
      await api.replace(token, sample);
      assert.deepEqual((await api.read(token)).mealIds, sample.mealIds);
      assert.ok(await client.pTTL(key) <= first);
      await client.pExpire(key, 1);
      await new Promise(resolve => setTimeout(resolve, 20));
      assert.equal(await api.read(token), null);
      assert.equal(await api.replace(token, sample), null);
    } finally {
      await api.end(token);
    }
  });
