# MCP audit ingest v1 (Ticket 34)

POST /api/security-events/mcp is mounted with the existing OAuth route flag. Configure
MCP_AUDIT_INGEST_URL to this absolute endpoint and MCP_CLIENT_ID to the registered
confidential MCP service. Apply migration 005 in the target database before enabling it.

Send application/json with one property, events (1–32 records, 16 KiB total).
Use Authorization: Bearer followed by a short-lived service-signed private_key_jwt.
Its sole audience is MCP_AUDIT_INGEST_URL. Include body_sha256 as lowercase hex SHA-256
of the exact UTF-8 body bytes. Reuse the existing assertion verifier and replay store.
Each retry needs a fresh assertion/JTI and the same immutable event payload.

The v1 fields and accepted values are defined in services/mcpAuditEvents.js. See
test/mcpAuditIngest.test.js for a synthetic started/completion pair. A successful
response contains data.acknowledged, an array of event_id and phase pairs. The sender
must find the matching started acknowledgement before exchange or business dispatch.
Treat timeouts and missing/malformed acknowledgements as unconfirmed. An identical
retry succeeds, conflicting content under the same key returns 409, and a persistence
failure returns 503. Never log the assertion, request body, or raw tool inputs.

### Event lifecycle

The sender creates one `event_id` per tool call. It sends `started` first and waits for
its acknowledgement before exchanging credentials or dispatching the call. Once it
has an outcome, it sends `completion` with the same event, correlation, grant,
user, client, tool, scope and argument hash. The completion records success or failure.
Its timestamp and confirmation state can differ from the start.

Storage keeps at most one immutable envelope per `(event_id, phase)`. It accepts the
phases independently so a late or out-of-order delivery can still be investigated.
It does not validate cross-phase field equality. Join on `event_id` and check the
shared fields when reconstructing a call. A start alone means the final outcome is
unknown. A completion alone is an incomplete audit trail. An acknowledgement
confirms storage of the specific phase only.

### Retention and export

The retention clock starts at database receipt. Successful ingest removes rows older
than 90 days. Quiet periods require an independent schedule. After applying migration
005, enable Supabase Cron in the target database and run
`database/maintenance/schedule_mcp_audit_retention.sql` as the job owner. If the
earlier PR version of 005 was applied, reapply the updated 005 first. Existing rows
are preserved. The job checks every minute while the database and scheduler are
running. Deletion occurs on the next successful run after expiry. Verify a successful
run in Cron History before enabling staging ingestion. [Supabase Cron setup](https://supabase.com/docs/guides/cron/quickstart)

Both JSON and CSV read all matching MCP phases in pages ordered by `(event_id, phase)`.
If any MCP page fails, the admin security export returns the other available sources with HTTP
200. JSON lists `mcp_audit_events` in `summary.unavailableSources`. CSV and JSON
also carry `X-Unavailable-Event-Sources`. An empty successful read omits the warning.
Ingestion still requires database confirmation before it acknowledges any event.

### Local verification

- `npm run test:mcp-audit` runs route, export, OAuth assertion and rate-limit tests.
- `npm run test:mcp-audit:e2e` requires Docker Compose. It starts temporary
  PostgreSQL and PostgREST services, applies migrations 002 and 005, signs requests
  with a fresh local key, and removes the stack afterward. It exercises the global
  parser wrappers, the real audit route, the replay store, concurrent retries, and
  the idle-cleanup SQL. It does not install the staging Cron job.
