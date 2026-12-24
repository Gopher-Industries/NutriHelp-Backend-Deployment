# Guest sessions | Proposed backend contract

21 December 2026 · Local prototype only · No endpoints mounted

FE-53 can ship its restricted preview independently once the privacy issues in [the access review](README.md) are resolved. Consider server storage only when a stakeholder needs server-backed recovery or an approved integration. This proposal does not change registered accounts, issue OAuth grants or accept browser-generated guest IDs.

## Proposed contract

Assume a same-origin HTTPS frontend and backend through a reverse proxy. If the actual web and Render origins differ, decide the deployment topology first. Do not loosen cross-origin cookies or CORS just to make the preview work.

| Method and path | Input | Success | Failure |
|---|---|---|---|
| POST `/api/guest/session` | Explicit acceptance of the current server-storage notice, e.g. `{"noticeVersion":"guest-v1","accepted":true}` | 201 with an opaque cookie and an empty selection. If a valid session already exists, return it with 200 and unchanged expiry. | 400 for missing or stale acceptance. 409 when already signed in. |
| GET `/api/guest/session` | Cookie only | 200 with selection and original expiry | 401 when absent, invalid or expired. Never create a session on read. |
| PUT `/api/guest/session/meals` | `{"mealIds":["demo-01","demo-03"]}` | 200 with the replacement selection and original expiry | 400 for unapproved fields, duplicates or unknown IDs. 401 for a missing or ended session. |
| DELETE `/api/guest/session` | Cookie only | 204 after removing the record and clearing the cookie. Repetition is safe. | On store failure return 503 and offer retry. Do not claim successful deletion. |

Example success body with an illustrative Unix timestamp in milliseconds

```json
{"expiresAt":1800086400000,"mealIds":["demo-01","demo-03"]}
```

Use only the synthetic catalogue `demo-01`, `demo-02`, `demo-03`. An empty array clears choices. There is no account ID, date of birth, health information, notes or client-specified expiry. Treat simultaneous edits as last completed write wins. Use generic errors, e.g. `{"code":"GUEST_SESSION_EXPIRED"}`. Never echo the cookie or guest payload in logs.

## Responsibilities

**Implemented by the local service prototype**

- Generate a 32-byte opaque random credential. The server-side adapter receives it once to write the cookie. The JSON response contains only the session object. Redis keys have the prefix `nutrihelp:guest-demo:v1:` followed by a SHA-256 digest of the credential.
- Record only allowlisted meal IDs and an absolute expiry. Use a trusted clock synchronised with Redis. Create with `SET NX PXAT` at creation plus 86,400,000 ms. Updates use `SET XX KEEPTTL`. A late update cannot recreate a deleted key or renew the session. Reject expired records on read.
- Delete the exact key on exit. Reject unknown credentials. When storage fails, decline the operation with a generic error. No fallback to real users or local guest IDs.

**Required before HTTP integration**

- Keep the feature disabled by default. Validate notice acceptance, handle existing sessions without renewal and reject mixed guest and registered identities. Never turn guest IDs into registered tokens. Clear the guest session and browser state before account switching. Never silently copy data into an account.
- Set a dedicated `__Host-nh-demo` cookie with Secure, HttpOnly, SameSite=Lax and Path=/, no Domain, and a lifetime capped by the original expiry. Require exact trusted origin and CSRF protection on mutations. Reject unknown body keys and oversized requests. Rate-limit creation and writes. Use Cache-Control: no-store. Audit request logging, error monitoring and session middleware before mounting.
- Communicate exit to all tabs. Revalidate on resume, clear guest-only UI state and prevent stale responses from repopulating an ended session. Do not save the cookie or sensitive content in Web Storage.
- Use an isolated Redis service with restricted access. Establish encryption, eviction, persistence and backup policies. The 24-hour deadline governs access. Verify any claim of physical deletion across replicas and backups separately.
- If MCP is approved later, require separate consent and a scoped grant. Check both grant and guest lifetime on every request. Deny access on exit, expiry or revocation. Never pass the browser cookie to ChatGPT. No MCP access to this store is implemented.

## Verification

Run `node --test session.test.cjs` on Node 22. The default test suite needs no packages, credentials, database, server or network. It checks isolation, exact expiry, deletion, delayed writes, input restrictions, unknown credentials and store failure.

The optional integration case requires an isolated, disposable, empty Redis 6.2+ on loopback port 16379 and a locally available `@redis/client` v6. Only in that test environment, set `NUTRIHELP_GUEST_TEST_REDIS=1` and rerun the suite. It shortens a test key's lifetime to exercise real expiry. Do not reuse a staging, production or MCP instance.

On 21 December the command-double suite passed 8/8 under Node 22. The live Redis case was skipped because the local Docker engine was unavailable. Node could not open the checkout directly in the runner, so the two source files were read by PowerShell and supplied to Node via standard input. No HTTP, live browser, OAuth or deployment test is implied.

References: [Redis SET options](https://redis.io/docs/latest/commands/set/) and [OWASP session management guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).
