# @absolutejs/secrets

Host-side secret broker for multi-tenant Bun runtimes. Three jobs, kept narrow:

1. **Resolve** secrets through a pluggable adapter. The broker caches the
   value, returns a `{ value, fingerprint }` pair where the fingerprint is
   a sha256 prefix safe to log, and fires an audit event per call.
2. **Redact** known cached secrets out of arbitrary strings (an error
   message, a stdout line, a stack trace) before the text lands in any
   log sink. Replacement: `[REDACTED:NAME]`.
3. **Rotate** through the adapter, invalidate the cache, return the new
   value.

Pure logic, zero Bun / Elysia surface. The intended consumers inside the
SB-6 substrate are `@absolutejs/sync`'s `bridgeFetch.authorization()` hook
(host-side credential injection for sandboxed mutations) and `unsafeHost`
declarations (per-customer host functions like Stripe charge, Slack ping,
queue push).

## Agent credential operations

Agents should not call `resolve()` and should never receive a bearer token.
`createCredentialOperationBroker()` instead gives them bounded capabilities:
an exact tenant, organization, agent and user, provider, operation scopes, URL origins, expiry, and
maximum use count. The host reserves a use before provider delivery and checks the live grant again. Only projected results are returned.

Agency is a required host peer (`>=0.8.0 <0.9.0`) and is externalized from the
Secrets build. The credential broker therefore uses the host's one approval
ledger instead of embedding a second enforcement runtime. This package tests
against exactly `0.8.0` with its Drizzle peer; a new Agency minor requires an explicit compatibility
release.

```ts
import {
  createCredentialOperationBroker,
  createMemoryCredentialGrantStore,
} from "@absolutejs/secrets/agent";

const grants = createMemoryCredentialGrantStore();
await grants.put({
  tenantId: "tenant_1",
  organizationId: "org_1",
  agentId: "research-agent",
  allowedOrigins: ["https://api.example.com"],
  createdAt: Date.now(),
  expiresAt: Date.now() + 60_000,
  grantId: "grant_123",
  maximumUses: 1,
  provider: "example",
  scopes: ["create-report"],
  secretName: "EXAMPLE_API_KEY",
  used: 0,
  userId: "user_123",
});

const operations = createCredentialOperationBroker({
  agency,
  providers: [
    {
      provider: "example",
      project: (result) => ({ ok: result === true }),
      operations: {
        "create-report": ({
          credential,
          destination,
          input,
          signal,
          idempotencyKey,
        }) =>
          fetch(new URL("/reports", destination), {
            body: JSON.stringify(input),
            redirect: "error",
            headers: {
              "Idempotency-Key": idempotencyKey,
              authorization: `Bearer ${credential}`,
            },
            method: "POST",
            signal,
          }).then((response) => {
            if (!response.ok) throw Error("Delivery failed");
            return true;
          }),
      },
    },
  ],
  secrets: broker,
  store: grants,
});
```

Use a durable `CredentialGrantStore` in production. Passing an `agency` adds
policy, approval, single-use execution lease, and receipt enforcement.
Requestable denials can be resumed after approval with
`operations.resume(actionId, {actor,tenantId})`.

```ts
import {
  createSecretBroker,
  envAdapter,
  inMemoryAdapter,
  compositeAdapter,
} from "@absolutejs/secrets/broker";

const broker = createSecretBroker({
  adapter: compositeAdapter([
    inMemoryAdapter({ initial: { TEST_KEY: "sk_test_local_value" } }),
    envAdapter({ prefix: "ABS_SECRET_" }),
  ]),
  audit: (event) => observabilitySink.write(event),
  cacheTtlMs: 60_000,
});

// In bridgeFetch.authorization():
const { value, fingerprint } = (await broker.resolve("STRIPE_KEY"))!;
logger.info("charging", { tenant, fingerprint }); // safe — no plaintext
return { Authorization: `Bearer ${value}` };

// In a log sink, before text leaves the host:
const sanitized = broker.redact(line); // [REDACTED:STRIPE_KEY] replaces plaintext
sinkToCustomerVisibleLog(sanitized);

// Rotate:
const next = await broker.rotate("STRIPE_KEY");
notifyDependents(next.fingerprint); // tell consumers a new key is in cache
```

## v0.0.1 surface

| API                           | Purpose                                                                                                                                     |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| `createSecretBroker(options)` | Factory. Returns a `SecretBroker`.                                                                                                          |
| `broker.resolve(name)`        | Returns `{ value, fingerprint }                                                                                                             | null`. Uses cache within `cacheTtlMs`. |
| `broker.fingerprint(value)`   | Pure helper — sha256 prefix of any string. No adapter call.                                                                                 |
| `broker.redact(text)`         | Rewrite arbitrary text, replacing every cached value (longer-first) with `[REDACTED:NAME]`. Skips values shorter than `redactionMinLength`. |
| `broker.rotate(name)`         | Calls `adapter.rotate?`, caches the result, returns it. Throws if the adapter doesn't support rotation.                                     |
| `broker.invalidate(name?)`    | Clear one entry or the whole cache.                                                                                                         |
| `broker.dispose()`            | Tear down — clears cache; subsequent resolves return `null`.                                                                                |

### Bundled adapters

| Adapter                                  | Use                                                                                                                       |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `inMemoryAdapter({ initial?, rotate? })` | Tests, dev, and starter templates. Supports every operation. Default rotate = random base36.                              |
| `envAdapter({ prefix?, env? })`          | Reads `process.env` (or any injected `env` map). Prefix-scoped to avoid leaking unrelated env vars via `list`. Read-only. |
| `compositeAdapter([...])`                | Fan-out / fallback. `fetch` falls through; writes require an unambiguous owner.                                           |

AWS Secrets Manager / HashiCorp Vault / Doppler / Infisical / GCP Secret
Manager / Azure Key Vault adapters ship later as siblings — they're the
ones with real auth surface, so they don't belong in v0.0.1.

## Migrating to 0.11

Stop old writers first. Apply `credentialGrantsPostgresSchemaSql()` to create
the separate v2 tables. Old rows remain inactive. Review each active grant,
assign tenant and organization from authenticated records and copy the
credential into the exact path returned by `credentialSecretPath(grant)`.
For example, tenant `team`, organization `org` and secretName `mail` map to
`tenants/team/organizations/org/mail`. Never fall back to unqualified names.
Give each reviewed grant a fresh ID, preserve used counts and original
expiry, and obtain new approvals for outstanding requests. Keep revoked,
expired and ambiguous grants disabled. A grant ID cannot be overwritten
or recycled. Only the host should have access to the store or raw broker.

```ts
const result = await operations.request({
  actor, // authenticated agentId, userId, organizationId and scopes
  tenantId: "tenant_1",
  grantId: "grant_123",
  destination: "https://api.example.com/reports",
  operation: "create-report",
  idempotencyKey: stableRequestId,
  input: { reportId },
});
```

Pass plain JSON. The provider must enforce endpoint paths, refuse unapproved
redirects, send the supplied stable provider key and project a minimal JSON
response. The broker rejects direct credential echoes in nested keys and
values, including Base64, Base64URL and URI-encoded forms. These checks are a
backstop. Only run trusted provider code. Keep credentials out of input,
identifiers, approval notes and event metadata. Approval resume now takes
`operations.resume(actionId, {actor, tenantId})`.

### Delivery review

Use `store.inspect(grantId)` to find the attempt. A started or uncertain
attempt blocks further deliveries on the grant. This includes a crash before
the completion write. Ensure the old worker has stopped and reconcile the
provider by its original key before making an operator decision. A store
inspection includes request keys and digests, never the provider response.
A repeated completed request is rejected. Retain the projected response in
the host if it is needed again.

```ts
await store.review({
  grantId,
  attempt,
  operator,
  reason,
  at: Date.now(),
  decision: "retry", // or "confirm" if already delivered
});
```

Restrict review and `store.revoke(grantId)` to authorized host operators.
Only retry when the provider confirms the operation did not take effect.
Resubmit the identical request with the same key. The reserved use and
provider key carry forward. Agency evaluates a fresh action for a reviewed
retry. Revocation blocks new work and preserves delivery history. It cannot
cancel an external operation already sent. Keep grants small and short lived.
The PostgreSQL store updates a versioned journal per grant. Custom stores
must implement atomic reservation, fenced completion, durable revocation,
immutable approvals and review. The memory store is for tests.

### Adapters and rotation

Composite reads retain precedence. Writes require a unique writable owner.
For missing names supply one writer. Broker exceptions and telemetry report
generic adapter failures. Invalidation fences pending work. Redaction retains
one prior value per name for up to 60 seconds across 256 names. Keep the
minimum length and configured encodings in mind when logging. Dispose the
broker at shutdown. After rotation invalidate other broker instances.

The built-in file writer uses a sibling lock directory, a private temporary
file and atomic rename. Ensure the parent is private and writable. Reads
refresh changed files. Stale writes fail. Re-read before applying an update.
Verify no writer remains before removing a stale .lock directory. Custom
I/O must serialize concurrent writers externally. Use rotateMasterKey to
change passphrase settings, then reopen adapters. Overlap proof must arrive
strictly before expiry. Supply the trusted clock to candidate selection
when testing. Run `absolute-doctor --secrets --production` with Doctor 0.46.

### Versioned overlap rotation

`defineSecretOverlapRotation`, `secretOverlapCandidateVersions`,
`verifySecretOverlapVersion`, and `secretOverlapDisposition` provide the pure
host-side state machine for zero-downtime credential changes. During overlap the current
version is tried first, proof from the retained version cannot verify
the replacement, a proven replacement retires the old version at the deadline,
and an unproven replacement restores the known-good version. Storage adapters
retain and remove the encrypted material; these helpers keep that policy
consistent without handling plaintext.

### Audit

Every `resolve`, `rotate`, and `invalidate` fires the `audit` hook with
one of:

- `{ event: 'resolve.hit', name, fingerprint, at }`
- `{ event: 'resolve.miss', name, fingerprint?, at }` — fingerprint present when the miss turned into a cache write
- `{ event: 'resolve.error', name, error, at }` — adapter threw
- `{ event: 'rotate', name, fingerprint, at }`
- `{ event: 'invalidate', name, at }` — `name` is `null` for a full clear

A throwing or rejecting hook is logged + discarded. The broker is on the
hot path for every credential lookup — one broken audit sink must not
take everything down.

### Why fingerprints

`broker.fingerprint(value)` is a deterministic sha256 prefix. Two purposes:

- **Logs.** Trace records can say "served credentials/abc12345" without
  leaking the secret; if the same fingerprint shows up across two requests
  you know they used the same key.
- **Webhook verification.** Compare an inbound HMAC hex against
  `fingerprint(expectedSecret)` to confirm rotation propagation without
  ever putting the secret next to the comparison.

It is NOT a security construct — 8 hex chars has only 32 bits of entropy.
Treat it as a tag, not a token.

## Health checks

`@absolutejs/secrets/health` gives a status page its checks, for
[`@absolutejs/health`](https://github.com/absolutejs/health):

```ts
import { createHealthChecker } from "@absolutejs/health";
import { createSecretsHealthChecks } from "@absolutejs/secrets/health";

const checker = createHealthChecker({
  checks: createSecretsHealthChecks({
    // Secrets the app can't work without.
    required: ["DATABASE_URL", "STRIPE_SECRET_KEY"],
  }),
});
```

| Check                      | Warns                                                                                             | Fails                                                                              |
| -------------------------- | ------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `secrets_lookup`           | a lookup failed or hasn't finished for a minute, or some names are refused while others are read  | 3 in a row or half of them; at once for a refused credential                       |
| `secrets_required`         | never                                                                                             | a name in `required` had no value when last looked up. Left out without `required` |
| `secrets_file_reading`     | the encrypted file couldn't be opened once                                                        | at once for a wrong master key, a damaged file or one that disappeared; 3 in a row |
| `secrets_file_saving`      | a save failed, for example on a locked file                                                       | at once when the disk is full or the file can't be written; 3 in a row             |
| `secrets_rotation`         | `rotate()` failed or gave no new value                                                            | 3 in a row or half of them                                                         |
| `secrets_listeners`        | an `onRotate` listener failed, until it takes a new value, unsubscribes or the broker is disposed | 3 in a row or half of them                                                         |
| `secrets_audit`            | 1% of the calls to the `audit` hook failed                                                        | never: secrets are still read                                                      |
| `secrets_grants`           | reading or saving a grant or a delivery failed                                                    | 3 in a row or half of them                                                         |
| `secrets_operations`       | a provider failed, its credential isn't stored, or its answer held the credential                 | 3 in a row or half of them, per provider; at once for a refused credential         |
| `secrets_operation_events` | `emit` failed                                                                                     | 3 in a row or half of them: agents can't use credentials without it                |
| `secrets_reviews`          | a delivery is uncertain, or started 10 minutes ago and never finished                             | never                                                                              |

A process that stops while saving leaves `<file>.lock` behind, and every later
save fails. `secrets_file_saving` says so: if nothing is saving, remove it.

Everything records as it runs, and quiet is never broken. A check never looks a
secret up itself. Lookups that find nothing, requests a grant refuses, and work
the app cancelled aren't failures. All checks are for the team; `describe` can
make one public. Messages never hold a value, a name, a path, a tenant or a
grant; `observed.missing` lists the names you gave in `required`.

Options: `required`, `windowMs` (15 min), `failAfter` (3), `warnShare` (0.01, for
the `audit` hook; anything else warns at one), `stuckAfterMs` (1 min),
`abandonedAfterMs` (10 min), `reviews` (read the deliveries to review from your
own store), `graceMs` (2 min after start, while a failing check passes with
`observed.wouldBe`), `exclude`, `describe` and `group`. The log is per process:
each instance reports what it saw itself.

## What v0.0.1 does NOT include

- Vendored AWS / Vault / Doppler / Infisical adapters (siblings, later).
- Encrypted on-disk cache.
- Cross-process secret sharing.
- Streaming key-rotation propagation to downstream sandboxes (caller wires that on top of `rotate`'s return).

## Architectural role

- **`@absolutejs/sync`** — `bridgeFetch.authorization()` and `unsafeHost` host functions ask the broker for credentials per call. The plaintext never crosses the sandbox boundary.
- **`@absolutejs/runtime`** — passes the broker into the per-tenant process via the `env` it injects (or via a side-channel; the broker doesn't care).
- **`@absolutejs/router`** — no direct relationship; runs upstream of the broker.
- **`@absolutejs/metering`** — `audit` can sink directly into the metering pipeline so credential lookups are billable observability events.

## Apps that may not create schemas

On a shared database an app usually owns one schema and may not make more. Pass
a prefix instead of a schema name, to the SQL and to every store:

```ts
const tables = { prefix: "secrets" };

credentialGrantsPostgresSchemaSql(tables);
// and `namespace: tables` when you create a store
```

The tables are then made in the connection's own schema, as `secrets_…`. A prefix
is at most 16 lowercase letters, digits and underscores.

## License

BSL 1.1 with a named carveout for the hosted secrets-management / credential-broker / runtime-secrets-injection category (AWS Secrets Manager, HashiCorp Vault Cloud, Doppler, 1Password Secrets, Infisical, GCP Secret Manager, Azure Key Vault, Akeyless, Cloudflare Workers Secrets, Vercel Environment Variables as a product). See [LICENSE](./LICENSE). Change Date: 4 years from first release; Change License: Apache 2.0.

## Migration to 0.13.0

Use Agency 0.9 with a tenant-bound instance, operation authorization, trusted live policy revision and protected results. Review legacy pending actions offline and reissue approvals. Reuse a stable business key and exact inputs. Never automatically resubmit uncertain work.
