'use strict';

// Standalone design spike. No production route, environment loader or network client.
const { randomBytes, createHash } = require('node:crypto');

const LIFETIME_MS = 24 * 60 * 60 * 1000;
const CATALOGUE = new Set(['demo-01', 'demo-02', 'demo-03']);
const PREFIX = 'nutrihelp:guest-demo:v1:';

function keyOf(token) {
  if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) return null;
  return PREFIX + createHash('sha256').update(token).digest('hex');
}

function validSelection(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data) ||
      Object.keys(data).length !== 1 || !Object.hasOwn(data, 'mealIds')) return false;
  const ids = data.mealIds;
  return Array.isArray(ids) && ids.length <= CATALOGUE.size &&
    new Set(ids).size === ids.length && Array.from(ids).every(id => CATALOGUE.has(id));
}

// Inject a Redis 6.2+ client. SET XX KEEPTTL cannot recreate a deleted session.
// Callers must provide JSON-decoded request bodies and the server's clock.
function createSessions(redis, now = Date.now) {
  async function run(args) {
    try {
      return await redis.sendCommand(args);
    } catch {
      throw new Error('STORE_UNAVAILABLE');
    }
  }

  async function read(token) {
    const key = keyOf(token);
    if (!key) return null;
    const value = await run(['GET', key]);
    if (value === null) return null;
    let record;
    try { record = JSON.parse(value); } catch { return null; }
    const time = now();
    if (!record || !Number.isSafeInteger(record.expiresAt) ||
        record.expiresAt <= time || record.expiresAt > time + LIFETIME_MS ||
        !validSelection({ mealIds: record.mealIds })) return null;
    return { expiresAt: record.expiresAt, mealIds: record.mealIds };
  }

  return {
    async start() {
      const token = randomBytes(32).toString('hex');
      const session = { expiresAt: now() + LIFETIME_MS, mealIds: [] };
      const result = await run(['SET', keyOf(token), JSON.stringify(session),
        'NX', 'PXAT', String(session.expiresAt)]);
      if (result !== 'OK') throw new Error('STORE_UNAVAILABLE');
      // Private adapter result. Only the HTTP cookie writer may consume token.
      return { token, session };
    },
    read,
    async replace(token, body) {
      if (!validSelection(body)) throw new Error('INVALID_SELECTION');
      const mealIds = [...body.mealIds];
      const previous = await read(token);
      if (!previous) return null;
      const next = { expiresAt: previous.expiresAt, mealIds };
      const result = await run(['SET', keyOf(token), JSON.stringify(next), 'XX', 'KEEPTTL']);
      return result === 'OK' && now() < next.expiresAt ? next : null;
    },
    async end(token) {
      const key = keyOf(token);
      if (key) await run(['DEL', key]);
    },
  };
}

module.exports = { createSessions, LIFETIME_MS };
