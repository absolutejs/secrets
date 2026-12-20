import type {
  CredentialGrant,
  CredentialGrantStore,
  PendingCredentialOperation,
  CredentialOperationInput,
} from "./operations";
import { digest } from "@absolutejs/agency";
import {
  recordDeliveries,
  recordSecretsProblem,
  secretsPartId,
  watchSecrets,
} from "./healthLog";

export type Delivery = {
  key: string;
  binding: string;
  attempt: string;
  status: "started" | "uncertain" | "retry" | "confirmed" | "completed";
  startedAt: number;
  resultDigest?: string;
  reviews: {
    operator: string;
    reason: string;
    decision: "retry" | "confirm";
    attempt: string;
    at: number;
  }[];
};
export type State = {
  revision: number;
  grant: CredentialGrant;
  revoked: boolean;
  deliveries: Delivery[];
};
export type Persistence = {
  insert: (state: State) => Promise<void>;
  read: (id: string) => Promise<State | undefined>;
  replace: (id: string, expected: number, state: State) => Promise<boolean>;
  getPending: CredentialGrantStore["getPending"];
  putPending: CredentialGrantStore["putPending"];
};
export function check(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(message);
}
export const id = (v: unknown) =>
  typeof v === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/.test(v);
export const time = (v: number) => Number.isSafeInteger(v) && v >= 0;
export const destination = (value: string) => {
  check(
    typeof value === "string" &&
      /^https:\/\/[^/\\?#@\s]+(?:[/?][^\\#\s]*)?$/i.test(value) &&
      URL.canParse(value),
    "Invalid HTTPS destination",
  );
  const parsed = new URL(value);
  check(
    !parsed.username && !parsed.password && parsed.protocol === "https:",
    "Invalid HTTPS destination",
  );
  return parsed;
};
export function credentialSecretPath(
  scope: Pick<CredentialGrant, "tenantId" | "organizationId" | "secretName">,
) {
  const { tenantId, organizationId, secretName } = scope;
  check(
    [tenantId, organizationId, secretName].every(id),
    "Invalid credential path",
  );
  return (
    "tenants/" +
    tenantId +
    "/organizations/" +
    organizationId +
    "/" +
    secretName
  );
}
export function validate(grant: CredentialGrant) {
  credentialSecretPath(grant);
  check(
    [grant.grantId, grant.agentId, grant.userId, grant.provider].every(id) &&
      Array.isArray(grant.scopes) &&
      grant.scopes.length > 0 &&
      grant.scopes.every(id),
    "Invalid credential grant",
  );
  check(
    Array.isArray(grant.allowedOrigins) &&
      grant.allowedOrigins.length > 0 &&
      grant.allowedOrigins.every((v) => {
        const u = destination(v);
        return u.pathname === "/" && !u.search && !v.includes("?");
      }),
    "Require HTTPS origins",
  );
  check(
    time(grant.createdAt) &&
      time(grant.expiresAt) &&
      grant.createdAt < grant.expiresAt &&
      Number.isSafeInteger(grant.maximumUses) &&
      grant.maximumUses > 0 &&
      time(grant.used) &&
      grant.used <= grant.maximumUses,
    "Invalid credential grant usage",
  );
}
export function authorize(
  g: CredentialGrant,
  q: CredentialOperationInput,
  now: number,
) {
  validate(g);
  check(
    g.grantId === q.grantId &&
      g.tenantId === q.tenantId &&
      g.organizationId === q.actor.organizationId &&
      g.agentId === q.actor.agentId &&
      g.userId === q.actor.userId,
    "Credential grant actor mismatch",
  );
  check(
    time(now) && g.createdAt <= now && now < g.expiresAt,
    "Credential grant has expired or is not active",
  );
  check(
    g.scopes.includes(q.operation),
    "Credential operation is outside grant scope",
  );
  const origin = destination(q.destination).origin;
  check(
    g.allowedOrigins.some((v) => destination(v).origin === origin),
    "Credential destination is outside grant scope",
  );
  return origin;
}
/** A second grant under one ID is the caller's mistake, not the store's. */
const isTaken = (error: unknown) =>
  error instanceof Error && error.message === "Grant ID already used";

const watched = (store: Persistence, part: string): Persistence => ({
  getPending: (actionId) =>
    watchSecrets("grants", part, () => store.getPending(actionId)),
  insert: (state) =>
    watchSecrets("grants", part, () => store.insert(state), isTaken),
  putPending: (pending) =>
    watchSecrets("grants", part, () => store.putPending(pending)),
  read: async (grantId) => {
    const state = await watchSecrets("grants", part, () => store.read(grantId));
    if (state) recordDeliveries(grantId, state.deliveries);
    return state;
  },
  replace: async (grantId, expected, state) => {
    const replaced = await watchSecrets("grants", part, () =>
      store.replace(grantId, expected, state),
    );
    if (replaced) recordDeliveries(grantId, state.deliveries);
    return replaced;
  },
});
export function grantStore(persistence: Persistence): CredentialGrantStore {
  const part = `${secretsPartId(persistence)}`;
  const db = watched(persistence, part);
  const mutate = async <T>(grantId: string, update: (s: State) => T) => {
    for (let tries = 0; tries < 16; tries++) {
      const state = await db.read(grantId);
      check(
        state && state.grant.grantId === grantId,
        "Unknown credential grant",
      );
      const result = update(state);
      const rev = state.revision++;
      if (await db.replace(grantId, rev, state)) return structuredClone(result);
    }
    recordSecretsProblem("grants", part, "busy");
    throw Error("Credential store busy");
  };
  return {
    getPending: db.getPending,
    putPending: db.putPending,
    put: async (value) => {
      const grant = structuredClone(value);
      validate(grant);
      await db.insert({ grant, revoked: false, revision: 0, deliveries: [] });
    },
    get: async (grantId) => {
      const state = await db.read(grantId);
      return state && !state.revoked ? state.grant : undefined;
    },
    revoke: async (grantId) => {
      if (!(await db.read(grantId))) return false;
      return mutate(grantId, (s) => {
        const active = !s.revoked;
        s.revoked = true;
        return active;
      });
    },
    inspect: async (grantId) => {
      const state = await db.read(grantId);
      return state?.deliveries ?? [];
    },
    begin: async (request, now, expected) => {
      const input = structuredClone(request);
      const binding = await digest(input);
      return mutate(input.grantId, (state) => {
        check(!state.revoked, "Revoked credential grant");
        authorize(state.grant, input, now);
        const prior = state.deliveries.find(
          (d) => d.key === input.idempotencyKey,
        );
        check(
          !prior || prior.binding === binding,
          "Conflicting idempotency key",
        );
        check(
          !state.deliveries.some(
            (d) => d.status === "started" || d.status === "uncertain",
          ),
          "Delivery requires review",
        );
        check(
          prior
            ? prior.status === "retry" && prior.attempt === expected
            : !expected,
          "Delivery already reserved",
        );
        if (!prior) {
          check(
            state.grant.used < state.grant.maximumUses,
            "Credential grant exhausted",
          );
          state.grant.used++;
        }
        const next: Delivery = {
          key: input.idempotencyKey,
          binding,
          attempt: crypto.randomUUID(),
          startedAt: now,
          status: "started",
          reviews: prior?.reviews ?? [],
        };
        if (prior) Object.assign(prior, next);
        else state.deliveries.push(next);
        return next;
      });
    },
    finish: async (grantId, attempt, resultDigest) =>
      mutate(grantId, (state) => {
        const d = state.deliveries.find((v) => v.attempt === attempt);
        check(d?.status === "started", "Stale delivery attempt");
        d.status = resultDigest ? "completed" : "uncertain";
        if (resultDigest) d.resultDigest = resultDigest;
      }),
    review: async (input) => {
      const { grantId, attempt, operator, reason, decision, at } =
        structuredClone(input);
      check(
        id(operator) &&
          typeof reason === "string" &&
          reason.trim() &&
          reason.length <= 500 &&
          (decision === "retry" || decision === "confirm"),
        "Invalid operator decision",
      );
      return mutate(grantId, (s) => {
        const d = s.deliveries.find((v) => v.attempt === attempt);
        check(
          d &&
            (d.status === "started" || d.status === "uncertain") &&
            time(at) &&
            at >= d.startedAt,
          "Stale delivery attempt",
        );
        if (decision === "retry")
          check(!s.revoked && at < s.grant.expiresAt, "Grant inactive");
        d.status = decision === "retry" ? "retry" : "confirmed";
        d.reviews.push({ attempt, operator, reason, decision, at });
      });
    },
  };
}
export function createMemoryCredentialGrantStore(): CredentialGrantStore {
  const grants = new Map<string, State>();
  const pending = new Map<string, PendingCredentialOperation>();
  return grantStore({
    insert: async (s) => {
      check(!grants.has(s.grant.grantId), "Grant ID already used");
      grants.set(s.grant.grantId, structuredClone(s));
    },
    read: async (id) => structuredClone(grants.get(id)),
    replace: async (id, rev, state) => {
      if (grants.get(id)?.revision !== rev) return false;
      grants.set(id, structuredClone(state));
      return true;
    },
    getPending: async (id) => structuredClone(pending.get(id)),
    putPending: async (p) => {
      if (!pending.has(p.actionId)) pending.set(p.actionId, structuredClone(p));
    },
  });
}
