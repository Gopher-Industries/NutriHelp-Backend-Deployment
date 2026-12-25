# Guest demo and registered access

The 24-hour session experiment in this folder remains unmounted. The accompanying backend update enforces registered access to the routes below, regardless of the Web flag. It makes no changes to password login, MFA, MCP, deployment or database schema.

## Backend behaviour

| Route under review | Access after this update |
|---|---|
| `/api/account`, `/api/recipe/user/:user_id` | Signed-in owner only. A conflicting ID is rejected. |
| `/api/chatbot` and `/ai-model/chatbot` | Sign-in required, including history and transcription. Chat identity comes from the token. Knowledge-base writes require admin. |
| `/api/meal-plan` | Authenticated AI generation and feedback on the caller's own plan only. Old plans with no owner cannot receive feedback. |
| `/api/medical-report`, `/ai-model/medical-report/plan`, `/api/health-tools/bmi` | Sign-in required. BMI uses personal measurements and is outside the generic food calculator exception. |
| `/api/health-news` | Public reads only. Admin required for writes. |
| `/api/appointments`, `/api/water-intake` | Sign-in required. The token determines the user. Appointment updates and deletes also filter by owner. |
| `/api/shopping-list`, `/api/barcode/scan` | Sign-in required. Reject conflicting user IDs before handling shopping data or checking allergens. |
| `/api/imageClassification`, `/api/recipeImageClassification`, `/api/upload` | Require sign-in before processing images. Restrict generic uploads to admins in line with the existing upload policy. |

The registered roles follow the existing meal-plan policy. Tests use synthetic identities and substitute external services. They exercise the Express routers, not any separately hosted AI server. Before release, verify the actual API hosts and all signed-in callers, especially AI generation, feedback, voice and medical features. These calls need a valid NutriHelp access token on the trusted backend. Never forward it to unrelated third-party hosts. Do not enable guest mode to work around a missing token.

From the repository root after installing dependencies, run `node --test test/guestAccess.test.cjs`. Legacy tests which send unauthenticated writes to a separately running server are not proof of authenticated access.

### Release checks still required

- Verify the updated Web and mobile clients supply a valid access token on every protected request. Coordinate the rollout because these checks apply even when the Web demo is disabled.
- Check signed-in chat and shopping flows separately. In this checkout, the chat service exports a class while its controller expects service methods. The shopping service also lacks several methods used by its controller. Verify item ownership in the implementation used by the deployment before enabling those operations. The route tests cover guest rejection and do not establish that signed-in services work end to end.
- Confirm direct requests without credentials are rejected on the deployed API and on any independent AI service. Review legacy tests expecting anonymous success against isolated data. Keep demo features unavailable if the associated checks fail.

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

Leave the flag unset or false in development, previews, tests and forks. The Web release owner may enable it explicitly on the approved live site only. New guest pages and actions stay locked until agreed. Use fictional choices in the browser. Introducing server storage requires a revised notice and review. Server expiry is an absolute deadline. Activity must never extend it.

## Proposed access matrix

The access rules below follow the Cyber Security feedback. Storage policy and release verification are separate decisions.

| Surface | Guest demo | Data boundary | Owner and check |
|---|---|---|---|
| Home, FAQ and navigation | Allow static content | No contact form, newsletter, user notifications or account controls | FE checks the global layout as well as page routes |
| Meal selection, weekly plan, recipe search and detail | Allow local examples | Only demo catalogue IDs, no user-specific data, live searches, uploads or exports | FE checks same-browser recovery and a clean second guest |
| Private recipes, reviews, sharing and deletion | Block or replace with examples | Never load personal IndexedDB or use a registered token | FE and BE check guest navigation and requests |
| Health news and nutrition calculator | Conditional | Only public content and calculations that neither request nor save personal information | FE checks inputs, storage and network traffic before enabling either feature |
| AI plan, chat, microphone, emergency contacts and personal health pages | Block, including overlays | No health inputs, free text, voice, contact records or external AI calls | FE checks all entry points including keyboard and deep links |
| Demo session and persistence | Proposed browser-only storage for FE-53, pending retention review | Fixed 24 hours from entry, explicit deletion, no automatic transfer into accounts | FE tests reload, close/reopen, expiry, switching accounts and tabs |
| Registered profile, admin, MFA and MCP grants | Keep existing authentication | A local Guest ID confers no API access | BE checks existing authentication regression tests on isolated fixtures |
| Future Redis session or MCP | Off pending a separate decision | No user data or guest handle sent to ChatGPT | BE and AI provide data flow and revocation tests before enabling |

## Before integration

### Frontend acceptance checks

- Require `process.env.REACT_APP_GUEST_MODE === "true"` and scope the build setting to the live site only. Never commit the enabled value. Confirm all other builds hide the button.
- Before every demo, verify the deployed URL in a fresh browser with no prior login. Confirm guest entry, recipes and a fictional sample plan work without email or a local server. Verify that chat, global overlays, AI plan forms and direct links to private pages remain inaccessible. Record the build and result. Disable the flag and rebuild if the check fails.
- Prepare a separate presenter-owned test account with synthetic data. Verify actual sign-in including any required MFA before relying on it for locked features.
- Verify reload just before expiry, browser restart, background tabs, second-tab exit, back navigation and guest-to-account switching. Do not let a stale tab restore deleted data. Preserve unrelated account data.
- Use a browser network recording with synthetic choices. Check that the demo makes no requests containing guest inputs to production, Supabase or third parties. Verify no tokens are borrowed from a registered session and no hidden panel mounts.
- Verify registered login and MFA on a test fixture. No change to Gmail, MFA or OAuth is required for this frontend demo.

### Cyber Security decisions to record

| Question | Proposed answer until confirmed |
|---|---|
| Where may the flag be enabled? | Approved live Web deployment only. Check that the setting is not inherited by previews, tests or forks. |
| Which fields and purposes are approved? | Only fictional meal IDs for a temporary demonstration. Exclude identifiers, health details, allergies, uploads and free text. Confirm the notice and consent process before changing scope. |
| Can another person resume on a shared device? | Anyone with the same browser profile may be able to resume. Warn users, offer immediate exit and consider disabling persistence on shared devices. |
| What must expire and what can be retained? | Access ends at 24 hours. Review browser cleanup, server deletion, backups, support access, telemetry, IP logs and documented retention separately. Avoid raw inputs and credentials in logs. |
| Can any data leave the device? | No external processing of demo inputs in FE-53. A Redis pilot requires an updated notice and decisions on hosting, encryption, retention and access. |
| May ChatGPT use guest data later? | Disabled. Review the exact tool, read scope, consent, recipient, retention and revocation before authorising any transfer. |

### Suggested wording for a browser-only demo

> Use sample information only. Anyone using this browser profile may be able to resume your demo. Your session expires 24 hours after you start. If the browser is closed, the site clears expired demo data when you next open it. Select "Delete my data and exit" before leaving a shared device.
