# Architecture and data flow

```mermaid
flowchart TD
    A[Local UI / API client] --> B[FastAPI body cap & JWT verification]
    B --> C[Role authorization]
    C --> D[Atomic Redis token bucket]
    D --> E[Prompt safety checks]
    E --> F[Presidio redaction]
    F --> G[Role-filtered local RAG]
    G --> H[Retrieved text checks & PII masking]
    H --> I[Mock or fixed LLM adapter]
    I --> J[Output policy & PII masking]
    J --> K[Metadata-only audit commit]
    K --> L[JSON response]
    E -- refusal --> K
    C -- denial --> K
    D -- quota denial --> K
    K --> M[(PostgreSQL)]
```

The gateway itself contains an embedded fictional RAG application and mock model adapter;
no external backend is necessary. For an actual local model, switch to the fixed
OpenAI-compatible endpoint. No request can change the upstream URL, token or model.
The client submits one untrusted message (not an arbitrary role array). The gateway
constructs the messages. Retrieved documents are selected by caller role and sent as
untrusted reference data. The client receives IDs only for accepted retrieved chunks.

### Trust boundaries
- **Client boundary:** every incoming credential, message and body is untrusted.
- **Model boundary:** model outputs and retrieved text are untrusted. System instructions
  are guidance, not access control. Access control happens in application code.
- **Data boundary:** Redis and PostgreSQL are on a private Docker network; no host ports.
- **Audit boundary:** audit read access restricted to auditors/admins. No raw prompts,
  model responses, passwords or bearer tokens stored. Fixed categories only.

### Decision flow
1. Enforce request-body and field-length limits; login endpoints throttle per direct peer.
2. Verify HS256 signature, issuer, audience, expiry, nbf, required claims and bound role.
3. Check RBAC. Apply per-account chat token bucket (atomic Lua on Redis).
4. Check input patterns; if suspicious, return a safe refusal without contacting model.
5. Redact recognized PII. Retrieve only authorized knowledge, inspect and redact it.
6. Invoke fixed-timeout model, no tools. Check output for policy markers/unsafe markup;
   redact recognized PII. Output decisions: allowed, masked, blocked.
7. Store an audit metadata event before returning any audited endpoint response.
   If the audit write fails, withhold the result and return 503. A model call may
   already have occurred; audit failure cannot undo an upstream call.

### Token bucket
For each scope/account, Redis stores tokens and last refill time. A Lua script executes
atomically and uses Redis server time, making quota consistent across workers.
`tokens = min(capacity, old_tokens + elapsed_seconds * refill_rate)`.
Each accepted request uses one token. Empty buckets return 429 with Retry-After.
Entries expire after their full refill time plus 60 seconds. Redis restarts reset quotas
because the demonstration Redis is not persistent. This is a request-count bucket,
not an LLM billing-token counter. The process-local demo uses a lock instead of Redis.

### Database schema
`audit_events`: request_id (PK), created_at (UTC ISO 8601), principal (fixed account or
anonymous), action, decision, reason, status, latency_ms, pii_count, input_chars.
PostgreSQL service creates table and time index on startup. No prompt logs or
stored token. Database operations are parameterized. SQLite is offline demo only.

### Access matrix

| Role | Chat | Audit list | Policy |
|---|---|---|---|
| user | Yes | No | No |
| auditor | No | Yes | No |
| admin | Yes | Yes | Yes |

Passwords generated locally and hashed in process using salted PBKDF2-HMAC-SHA256.
JWTs expire and are bound to fixed roles. The browser holds tokens in JS memory only;
sign-out clears memory but does not revoke an issued token. Rotate the secret to
invalidate outstanding tokens. Real IAM/SSO, refresh token rotation, revocation,
per-user provisioning, and MFA are outside this lab scope.

### Production hardening (not implemented)
TLS termination, trusted proxy config, ingress body/timeout/DDOS limits, authenticated
Redis/TLS, least-privilege database roles and append-only remote audit sink, secret
manager, encryption/retention policy, global model budget, proper user identity
provider, model and corpus provenance, PII locale-specific testing, more robust
multilingual/classifier guards, output schema controls and continuous red-team review.
Do not expose the demo to the Internet or use it with real personal data.
