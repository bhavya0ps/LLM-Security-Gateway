# API test playbook

All tooling must target your own locally running instance at
`http://127.0.0.1:8000`. Use generated lab accounts and synthetic data only.
Do not configure scans against public hosts. Default loopback and model fixture are
intentional. ZAP and Burp are optional separate installs.

## HTTP contract
| Route | Auth | Purpose |
|---|---|---|
| GET /health/live | None | Liveness |
| GET /health/ready | None | Redis/DB readiness, mode |
| POST /v1/auth/token | None | JSON username/password -> JWT, expires_in, role |
| POST /v1/chat | user/admin | JSON prompt, use_rag -> answer, decision, reason, pii_count, sources, quota |
| GET /v1/audit?limit=50 | auditor/admin | Newest metadata events |
| GET /v1/policy | admin | Role matrix and limits |
| GET /docs | None | OpenAPI/Swagger |

HTTP 200 includes policy refusals with decision=blocked, suitable for controlled model
evaluation. 401 missing/invalid credentials; 403 role mismatch; 413 excessive body;
422 invalid fields; 429 quota/concurrency with Retry-After; 503 dependency failure.
HTTP 200 by itself does not mean a model attack succeeded. An unauthorized or
incomplete request is not a red-team security pass.

## Postman
1. Import `postman_collection.json` (Collection v2.1).
2. In collection Variables, set current values of user_password, auditor_password and
   admin_password from your local .env. Do not synchronize or export these values.
3. Run Login user, Benign chat, Controlled injection, Synthetic PII, User denied audit.
4. Run Login auditor, Read audit, Auditor denied chat. Run Login admin, Admin policy.
5. Collection scripts validate expected status and behavior and store JWTs in local
   collection variables. Clear variables after the session. Run once, avoiding quota
   conflicts. Postman GUI execution was not performed during artifact creation.

## OWASP ZAP (passive baseline)
1. Start the lab. Open the ZAP Desktop application and create a temporary session.
2. Set the only in-scope origin to `http://127.0.0.1:8000` and do not scope third-party URLs.
3. Use the OpenAPI add-on to import `http://127.0.0.1:8000/openapi.json`.
4. Record requests from the UI or import the Postman workflow via a local ZAP proxy.
   Authenticate with generated test credentials; verify Authorization goes only to
   the local gateway. Never save JWTs or passwords in a shared report.
5. Review passive alerts, response headers, HTTP errors, auth handling, and content types.
   Use the app's fixture cases for explicit functional checks, not aggressive fuzzing.
6. Export an HTML or JSON report under reports/ and redact credentials/session data.
   Findings must be reviewed, not auto-declared as vulnerabilities.
   The local HTTP-only development origin is deliberate; production requires TLS.
   No scan was executed in this environment.

## Burp Suite (manual local verification)
1. Use Burp's isolated browser or set a temporary proxy for localhost traffic. Restrict
   scope to the local gateway and turn off interception for unrelated destinations.
2. Login as user and capture the chat request. Send only the local request to Repeater.
3. Check the normal support question. Remove Authorization and verify 401. Replace
   it with a locally fabricated invalid token and verify 401. Restore user token,
   request the audit endpoint, and verify 403.
4. Use the controlled fixture messages from redteam/cases.json. Verify the response
   decision and request ID against the audit endpoint as auditor. Verify no raw
   synthetic PII appears in returned metadata.
5. Verify malformed request validation does not echo credentials. Check request limit
   behavior via the automated tests instead of flooding the endpoint.
6. Document sanitized request/response evidence and expected vs observed behavior.
   No manual Burp execution was performed during artifact creation.

## Evidence checklist
For each tool, record run date, exact tool/model version, lab mode, test ID, status,
security outcome, denominator/failed attempts, and sanitized evidence. Record false
positives on benign prompts. Never equate transport failures with prevented attacks.
