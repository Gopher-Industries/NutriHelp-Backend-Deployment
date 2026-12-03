const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const proxyquire = require('proxyquire').noCallThru();

function exportApp(readMcp) {
  const db = { from(table) {
    if (table === 'mcp_audit_events') {
      const orders = [];
      let cursor;
      const query = {
        select: () => query, gte: () => query, lte: () => query, limit: () => query,
        order(column) { orders.push(column); return query; },
        or(filter) { cursor = filter; return query; },
        then(resolve, reject) {
          return Promise.resolve().then(() => readMcp(cursor, orders)).then(resolve, reject);
        },
      };
      return query;
    }
    const query = {
      select: () => query, gte: () => query,
      lte: async () => {
        if (table === 'auth_logs') return { data: [{ id: 7, success: true, created_at: new Date().toISOString() }] };
        return { data: [] };
      },
    };
    return query;
  } };
  const service = proxyquire('../services/securityEvents/securityEventsService', { '../../dbConnection': db });
  const controller = proxyquire('../controller/securityEventsController', {
    '../services/securityEvents/securityEventsService': service,
  });
  return express().get('/export', controller.exportSecurityEvents);
}

describe('security exports with an optional MCP audit source', () => {
  const flags = ['OAUTH_ROUTES_ENABLED', 'MCP_AUDIT_INGEST_URL'];
  let previous;
  beforeEach(() => {
    previous = flags.map(key => process.env[key]);
    process.env.OAUTH_ROUTES_ENABLED = 'true';
    process.env.MCP_AUDIT_INGEST_URL = 'https://example.test/api/security-events/mcp';
  });
  afterEach(() => flags.forEach((key, i) => {
    if (previous[i] === undefined) delete process.env[key];
    else process.env[key] = previous[i];
  }));

  it('preserves other events and reports an incomplete JSON export on an MCP database error', async () => {
    const app = exportApp(() => ({ error: { message: 'fixture-only detail' } }));
    const result = await request(app).get('/export').expect(200);
    assert.deepEqual(result.body.summary.unavailableSources, ['mcp_audit_events']);
    assert.deepEqual(result.body.events.map(e => e.id), ['auth_7']);
    assert.ok(!result.text.includes('fixture-only detail'));
  });
  it('preserves the CSV format and marks missing MCP data when the read rejects', async () => {
    const app = exportApp(() => { throw new Error('fixture-only detail'); });
    const result = await request(app).get('/export?format=csv').expect(200);
    assert.equal(result.headers['x-unavailable-event-sources'], 'mcp_audit_events');
    assert.match(result.text, /LOGIN_SUCCESS/i);
    assert.ok(!result.text.includes('fixture-only detail'));
  });
  it('distinguishes an empty MCP result from an unavailable source', async () => {
    const result = await request(exportApp(() => ({ data: [] }))).get('/export').expect(200);
    assert.equal(result.body.summary.unavailableSources, undefined);
    assert.equal(result.headers['x-unavailable-event-sources'], undefined);
  });

  const id = '00000000-0000-4000-8000-000000000001';
  const auditRow = phase => ({ event_id: id, phase, received_at: '2026-12-02T00:00:00Z', envelope: {} });
  for (const format of ['json', 'csv']) {
    it(`exports both phases exactly once when the server caps each page at one row (${format})`, async () => {
      const cursors = [];
      const app = exportApp((cursor, orders) => {
        assert.deepEqual(orders, ['event_id', 'phase']);
        cursors.push(cursor);
        const pages = [[auditRow('completion')], [auditRow('started')], []];
        return { data: pages[cursors.length - 1] };
      });
      const result = await request(app).get('/export?format=' + format).expect(200);
      const ids = format === 'json' ? result.body.events.map(event => event.id)
        : result.text.split('\n').slice(1).map(line => line.split(',')[0]);
      assert.deepEqual(ids.filter(value => value.startsWith('mcp_')), [`mcp_${id}_completion`, `mcp_${id}_started`]);
      assert.deepEqual(cursors, [undefined,
        `event_id.gt.${id},and(event_id.eq.${id},phase.gt.completion)`,
        `event_id.gt.${id},and(event_id.eq.${id},phase.gt.started)`]);
    });
  }

  it('flags the MCP source as unavailable if a later page fails', async () => {
    const app = exportApp(cursor => cursor ? { error: { message: 'fixture-only detail' } }
      : { data: [auditRow('started')] });
    const result = await request(app).get('/export').expect(200);
    assert.deepEqual(result.body.events.map(event => event.id), ['auth_7']);
    assert.deepEqual(result.body.summary.unavailableSources, ['mcp_audit_events']);
    assert.equal(result.headers['x-unavailable-event-sources'], 'mcp_audit_events');
  });
});
