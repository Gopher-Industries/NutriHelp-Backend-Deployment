// Only the randomly named Docker project created by this suite receives requests.
const { before, after, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash, generateKeyPairSync, randomBytes, randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const express = require('express');
const request = require('supertest');
const proxyquire = require('proxyquire').noCallThru();
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
const auditRouter = require('../routes/mcpAudit');
const { skipOauthRouter } = require('../middleware/oauthRateLimiters');

const project = 'audit-test-' + randomUUID();
const env = { ...process.env, AUDIT_TEST_SECRET: randomBytes(32).toString('hex'),
  AUDIT_TEST_PASSWORD: randomBytes(24).toString('hex') };
const endpoint = '/api/security-events/mcp';
const serviceId = 'https://mcp.example.test/client';
const audience = 'https://backend.example.test' + endpoint;
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

function compose(args, input) {
  return execFileSync('docker', ['compose', '-p', project, '-f',
    path.join(__dirname, 'support/audit-stack.yaml'), ...args],
  { env, encoding: 'utf8', input, timeout: 180000 });
}
const sql = statement => compose(['exec', '-T', 'db', 'psql', '-XqAt', '-v',
  'ON_ERROR_STOP=1', '-U', 'postgres'], statement).trim();

function started() {
  return { event_id: randomUUID(), phase: 'started', timestamp: new Date().toISOString(),
    schema_version: 1, correlation_id: randomUUID(), grant_id: randomUUID(), user_id: '42',
    client_id: 'https://assistant.example.test/client', argument_hash: 'a'.repeat(64),
    tool: 'nutrition_lookup', scope: 'nutrition:read', confirmation: 'not_required', introspection: 'active' };
}
const bodyOf = (...events) => JSON.stringify({ events }, null, 2) + '\n';
function sign(body) {
  return jwt.sign({ body_sha256: createHash('sha256').update(body).digest('hex') }, privateKey,
    { algorithm: 'RS256', issuer: serviceId, subject: serviceId, audience, jwtid: randomUUID(), expiresIn: 120 });
}

describe('signed HTTP audit requests with PostgreSQL and PostgREST', () => {
  const app = express();
  const previousAudience = process.env.MCP_AUDIT_INGEST_URL;
  const post = (body, assertion = sign(body), url = endpoint) => request(app).post(url)
    .set('Authorization', 'Bearer ' + assertion).type('json').send(body);
  let db;
  before(async () => {
    compose(['up', '-d', '--wait']);
    const binding = compose(['port', 'rest', '3000']).trim();
    assert.match(binding, /^127\.0\.0\.1:\d+$/);
    const base = 'http://' + binding;
    const key = jwt.sign({ role: 'service_role' }, env.AUDIT_TEST_SECRET, { expiresIn: '10m' });
    // Standalone PostgREST exposes the same Supabase API at / instead of /rest/v1.
    db = createClient(base, key, { auth: { persistSession: false, autoRefreshToken: false },
      global: { fetch: (url, options) => {
        const target = new URL(url);
        assert.equal(target.origin, base);
        target.pathname = target.pathname.replace(/^\/rest\/v1\//, '/');
        return fetch(target, options);
      } } });
    for (let attempt = 0; attempt < 50; attempt++) {
      const { error } = await db.from('oauth_clients').select('client_id').limit(1);
      if (!error) break;
      if (attempt === 49) throw new Error('Local PostgREST did not become ready');
      await delay(200);
    }
    const client = await db.from('oauth_clients').insert({ client_id: serviceId,
      client_type: 'service_confidential', token_endpoint_auth_method: 'private_key_jwt', display_name: 'Test' });
    assert.equal(client.error, null);
    const keyRow = await db.from('oauth_client_keys').insert({ id: 1, client_id: serviceId, slot: 1, alg: 'RS256',
      public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }),
      not_after: new Date(Date.now() + 3600000).toISOString() });
    assert.equal(keyRow.error, null);
    process.env.MCP_AUDIT_INGEST_URL = audience;
    app.use(skipOauthRouter(express.json({ limit: '50mb' })));
    app.use(skipOauthRouter(express.urlencoded({ limit: '50mb', extended: true })));
    app.use(endpoint, auditRouter({ db, serviceId }));
    app.post('/api/example', (req, res) => res.json(req.body));
  });
  after(() => {
    if (previousAudience === undefined) delete process.env.MCP_AUDIT_INGEST_URL;
    else process.env.MCP_AUDIT_INGEST_URL = previousAudience;
    compose(['down', '--volumes']);
  });
  it('preserves signed whitespace, rejects a reused assertion and accepts a freshly signed retry', async () => {
    const event = started();
    const body = bodyOf(event);
    const assertion = sign(body);
    await post(body, assertion, endpoint.toUpperCase() + '/').expect(200);
    await post(body, assertion).expect(401);
    await post(body.trimEnd(), sign(body)).expect(401);
    const retry = await post(body).expect(200);
    assert.deepEqual(retry.body.data.acknowledged, [{ event_id: event.event_id, phase: 'started' }]);
    await request(app).post('/api/example').send({ json: true }).expect(200, { json: true });
  });
  it('acknowledges parallel reversed batches and stores just one copy of each distinct phase', async () => {
    const a = started(), b = started();
    const done = { ...a, phase: 'completion', exchange: 'not_required', outcome: 'success',
      upstream_status_class: '2xx', latency_ms: 4 };
    const batches = [[a, b], [b, a], [b, a], [a, b]];
    await Promise.all(batches.map(async events => {
      const result = await post(bodyOf(...events)).expect(200);
      assert.deepEqual(result.body.data.acknowledged, events.map(({ event_id, phase }) => ({ event_id, phase })));
    }));
    await Promise.all([post(bodyOf(done)).expect(200), post(bodyOf(done)).expect(200)]);
    const result = await db.from('mcp_audit_events').select('event_id,phase').in('event_id', [a.event_id, b.event_id]);
    assert.equal(result.error, null);
    assert.equal(result.data.length, 3);
    await post(bodyOf({ ...a, user_id: '43' })).expect(409);
  });
  it('admits a single concurrent use of an assertion and one winner for conflicting fresh submissions', async () => {
    const event = started();
    const body = bodyOf(event), assertion = sign(body);
    const attempts = await Promise.all([post(body, assertion), post(body, assertion)]);
    assert.deepEqual(attempts.map(res => res.status).sort(), [200, 401]);
    const a = started(), b = { ...a, argument_hash: 'b'.repeat(64) };
    const contenders = [a, b];
    const results = await Promise.all(contenders.map(value => post(bodyOf(value))));
    assert.deepEqual(results.map(res => res.status).sort(), [200, 409]);
    const stored = await db.from('mcp_audit_events').select('envelope').eq('event_id', a.event_id).single();
    assert.equal(stored.error, null);
    assert.deepEqual(stored.data.envelope, contenders[results.findIndex(res => res.status === 200)]);
  });
  it('retains a completion received before its start and acknowledges each phase separately', async () => {
    const first = started();
    const last = { ...first, phase: 'completion', outcome: 'failure', exchange: 'failed',
      latency_ms: 4, upstream_status_class: null };
    for (const event of [last, first]) {
      const result = await post(bodyOf(event)).expect(200);
      assert.deepEqual(result.body.data.acknowledged, [{ event_id: first.event_id, phase: event.phase }]);
    }
    const before = sql('SELECT count(*) FROM public.mcp_audit_events');
    sql(readFileSync(path.join(__dirname, '../database/migrations/005_mcp_audit_events.sql'), 'utf8'));
    assert.equal(sql('SELECT count(*) FROM public.mcp_audit_events'), before);
  });
  it('checks rollback and grants, then expires old records without an ingest request', () => {
    sql(readFileSync(path.join(__dirname, 'sql/mcp_audit_ingest.sql'), 'utf8'));
    const counts = sql(`BEGIN;
      INSERT INTO public.mcp_audit_events VALUES
        (gen_random_uuid(),'started','{}',now()-interval '90 days 1 second'),
        (gen_random_uuid(),'started','{}',now()-interval '90 days');
      SET LOCAL ROLE service_role;
      SELECT public.purge_expired_mcp_audit_events();
      SELECT count(*) FROM public.mcp_audit_events WHERE envelope = '{}';
      ROLLBACK;`);
    assert.equal(counts, '1');
  });
  it('reads every MCP phase from PostgREST across its three-row response limit', async () => {
    const from = new Date();
    const events = Array.from({ length: 4 }, started).flatMap(start => [
      start, { ...start, phase: 'completion', exchange: 'not_required', outcome: 'success',
        upstream_status_class: '2xx', latency_ms: 1 },
    ]);
    await post(bodyOf(...events)).expect(200);
    const ids = new Set(events.map(event => event.event_id));
    const capped = await db.from('mcp_audit_events').select('event_id').in('event_id', [...ids]);
    assert.equal(capped.error, null);
    assert.equal(capped.data.length, 3);

    // Other security-event tables do not belong to the isolated MCP database.
    const empty = { select: () => empty, gte: () => empty, lte: () => ({ data: [] }) };
    const service = proxyquire('../services/securityEvents/securityEventsService', {
      '../../dbConnection': { from: table => table === 'mcp_audit_events' ? db.from(table) : empty },
    });
    const previousFlag = process.env.OAUTH_ROUTES_ENABLED;
    process.env.OAUTH_ROUTES_ENABLED = 'true';
    try {
      const result = await service.getSecurityEvents(new Date(from.getTime() - 60_000), new Date(Date.now() + 60_000));
      assert.equal(result.unavailableSources, undefined);
      const exported = result.events.filter(event => ids.has(event.source.recordId)).map(event => event.id);
      assert.deepEqual(exported.sort(), events.map(event => `mcp_${event.event_id}_${event.phase}`).sort());
    } finally {
      if (previousFlag === undefined) delete process.env.OAUTH_ROUTES_ENABLED;
      else process.env.OAUTH_ROUTES_ENABLED = previousFlag;
    }
  });
});
