# Guest session prototype

This directory is a standalone backend design for a 24-hour guest demo. There are no changes to the running server, database migrations, deployment configuration, registered login or MFA.

## Continue on a new machine

From the root of a checkout of the prototype branch, run the following with Node.js 22. The default tests use an in-memory Redis command double, so no installation, credentials or database are needed.

```sh
node --test docs/guest-demo/session.test.cjs
```

- [session.cjs](session.cjs) implements creation, read, replacement and deletion for synthetic meal IDs.
- [session.test.cjs](session.test.cjs) covers isolation, expiry, deletion, racing writes, input limits and storage failure. The opt-in loopback Redis test is separate.
- [session-contract.md](session-contract.md) describes the proposed API, what the HTTP layer would still need to do and how to test a disposable Redis instance.
- [check-web.mjs](check-web.mjs) is a separate compatibility check for the FE-53 Web helper modules. It requires a trusted local checkout of that frontend branch and uses only synthetic records. Run `node docs/guest-demo/check-web.mjs <web-checkout-path>`. It is independent of backend unit tests and does not simulate the browser UI.

## Scope for the first demo

Keep guest access off by default. Use fictional choices in the browser for the initial preview. Introducing server storage requires a revised notice and review. Server expiry is an absolute deadline. Activity must never extend it.

## Proposed access matrix

These are proposed demo defaults. Cyber Security and the project owner have not approved production access.

| Surface | Guest demo | Data boundary | Owner and check |
|---|---|---|---|
| Home, FAQ and navigation | Allow static content | No contact form, newsletter, user notifications or account controls | FE checks the global layout as well as page routes |
| Meal selection, weekly plan, recipe search and detail | Allow local examples | Only demo catalogue IDs, no user-specific data, live searches, uploads or exports | FE checks same-browser recovery and a clean second guest |
| Private recipes, reviews, sharing and deletion | Block or replace with examples | Never load personal IndexedDB or use a registered token | FE and BE check guest navigation and requests |
| AI plan, chat, microphone, emergency contacts and health pages | Block, including overlays | No health inputs, free text, voice, contact records or external AI calls | FE checks all entry points including keyboard and deep links |
| Guest account and persistence | Local only for FE-53 | Fixed 24 hours from entry, explicit deletion, no automatic transfer into accounts | FE tests reload, close/reopen, expiry, switching accounts and tabs |
| Registered profile, admin, MFA and MCP grants | Keep existing authentication | A local Guest ID confers no API access | BE checks existing authentication regression tests on isolated fixtures |
| Future Redis session or MCP | Off pending a separate decision | No user data or guest handle sent to ChatGPT | BE and AI provide data flow and revocation tests before enabling |

## Before integration

### Frontend acceptance checks

- Restore default-off behaviour. Enable only for a demo build with `REACT_APP_GUEST_MODE=true`. Confirm the button is absent when unset or false.
- Verify reload just before expiry, browser restart, background tabs, second-tab exit, back navigation and guest-to-account switching. Do not let a stale tab restore deleted data. Preserve unrelated account data.
- Use a browser network recording with synthetic choices. Check that the demo makes no requests containing guest inputs to production, Supabase or third parties. Verify no tokens are borrowed from a registered session and no hidden panel mounts.
- Verify registered login and MFA on a test fixture. No change to Gmail, MFA or OAuth is required for this frontend demo.

### Cyber Security decisions to record

| Question | Proposed answer until confirmed |
|---|---|
| Who may use the demo and where? | Named testers on an isolated preview. Keep production off. Agree rate limits and abuse controls before any public launch. |
| Which fields and purposes are approved? | Only fictional meal IDs for a temporary demonstration. Exclude identifiers, health details, allergies, uploads and free text. Confirm the notice and consent process before changing scope. |
| Can another person resume on a shared device? | Anyone with the same browser profile may be able to resume. Warn users, offer immediate exit and consider disabling persistence on shared devices. |
| What must expire and what can be retained? | Access ends at 24 hours. Review browser cleanup, server deletion, backups, support access, telemetry, IP logs and documented retention separately. Avoid raw inputs and credentials in logs. |
| Can any data leave the device? | No external processing of demo inputs in FE-53. A Redis pilot requires an updated notice and decisions on hosting, encryption, retention and access. |
| May ChatGPT use guest data later? | Disabled. Review the exact tool, read scope, consent, recipient, retention and revocation before authorising any transfer. |

### Suggested wording for a browser-only demo

> Use sample information only. Anyone using this browser profile may be able to resume your demo. Your session expires 24 hours after you start. If the browser is closed, the site clears expired demo data when you next open it. Select "Delete my data and exit" before leaving a shared device.
