import {
  type ActionDecision,
  type Agency,
  type AgentActor,
  digest,
} from "@absolutejs/agency";
import type { SecretBroker } from "./broker";
import { recordSecretsProblem, watchSecrets } from "./healthLog";

export type CredentialGrant = {
  organizationId: string;
  tenantId: string;
  agentId: string;
  allowedOrigins: ReadonlyArray<string>;
  createdAt: number;
  expiresAt: number;
  grantId: string;
  maximumUses: number;
  provider: string;
  scopes: ReadonlyArray<string>;
  secretName: string;
  used: number;
  userId: string;
};

export type CredentialOperationInput = {
  tenantId: string;
  actor: AgentActor & { organizationId: string };
  destination: string;
  grantId: string;
  idempotencyKey: string;
  input?: unknown;
  operation: string;
};

export type CredentialOperationContext = {
  idempotencyKey: string;
  credential: string;
  destination: URL;
  input: unknown;
  signal?: AbortSignal;
};

export type CredentialProvider = {
  project: (result: unknown, operation: string) => unknown;
  operations: Record<
    string,
    (context: CredentialOperationContext) => Promise<unknown> | unknown
  >;
  provider: string;
};

export type PendingCredentialOperation = {
  actionId: string;
  input: CredentialOperationInput;
};

export type CredentialGrantStore = {
  inspect: (grantId: string) => Promise<Delivery[]>;
  begin: (
    request: CredentialOperationInput,
    now: number,
    expectedAttempt?: string,
  ) => Promise<Delivery>;
  finish: (grantId: string, attempt: string, digest?: string) => Promise<void>;
  review: (
    input: Delivery["reviews"][number] & { grantId: string },
  ) => Promise<void>;
  get: (grantId: string) => Promise<CredentialGrant | undefined>;
  getPending: (
    actionId: string,
  ) => Promise<PendingCredentialOperation | undefined>;
  put: (grant: CredentialGrant) => Promise<void>;
  putPending: (pending: PendingCredentialOperation) => Promise<void>;
  revoke: (grantId: string) => Promise<boolean>;
};

export type CredentialOperationEvent =
  | {
      actionId?: string;
      destinationOrigin: string;
      grantId: string;
      operation: string;
      provider: string;
      type: "credential.operation.requested";
    }
  | {
      actionId?: string;
      destinationOrigin: string;
      grantId: string;
      operation: string;
      provider: string;
      resultDigest?: string;
      status: "uncertain" | "succeeded";
      type: "credential.operation.completed";
    };

export type CredentialOperationResult =
  | {
      actionId: string;
      decision: ActionDecision;
      kind: "pending";
    }
  | {
      actionId?: string;
      kind: "completed";
      result: unknown;
      resultDigest: string;
    };

export type CredentialOperationBrokerOptions = {
  agency?: Agency;
  emit?: (event: CredentialOperationEvent) => Promise<void> | void;
  now?: () => number;
  providers: ReadonlyArray<CredentialProvider>;
  secrets: SecretBroker;
  store: CredentialGrantStore;
};

import {
  authorize,
  check,
  credentialSecretPath,
  id,
  type Delivery,
} from "./grantStore";
export {
  createMemoryCredentialGrantStore,
  credentialSecretPath,
  type Delivery,
} from "./grantStore";

function snapshot<T>(value: T): T {
  try {
    const copy: unknown = structuredClone(value);
    const walk = (v: unknown): void => {
      if (
        v === null ||
        typeof v === "string" ||
        typeof v === "boolean" ||
        (typeof v === "number" && Number.isFinite(v))
      )
        return;
      if (
        !v ||
        typeof v !== "object" ||
        (!Array.isArray(v) && Object.getPrototypeOf(v) !== Object.prototype)
      )
        throw Error();
      for (const item of Object.values(v)) walk(item);
    };
    walk(copy);
    return JSON.parse(JSON.stringify(copy));
  } catch {
    throw Error("Credential data must be plain JSON");
  }
}
function projected(raw: unknown, credential: string) {
  const result = snapshot(raw);
  const encoded = Buffer.from(credential).toString("base64");
  const denied = [
    credential,
    encoded,
    Buffer.from(credential).toString("base64url"),
    encodeURIComponent(credential),
  ];
  const inspect = (value: unknown): void => {
    if (value !== null && typeof value === "object") {
      for (const [key, item] of Object.entries(value)) {
        inspect(key);
        inspect(item);
      }
    } else
      check(
        !denied.some((v) => String(value).includes(v)),
        "Unsafe credential projection",
      );
  };
  inspect(result);
  return result;
}
export const createCredentialOperationBroker = ({
  agency,
  emit,
  now = Date.now,
  providers,
  secrets,
  store,
}: CredentialOperationBrokerOptions) => {
  const tell = async (event: CredentialOperationEvent) => {
    if (emit) await watchSecrets("events", "emit", () => emit(event));
  };
  const registry = new Map<string, CredentialProvider>();
  for (const p of providers) {
    check(
      id(p.provider) &&
        !registry.has(p.provider) &&
        typeof p.project === "function" &&
        Object.entries(p.operations).every(
          ([k, v]) => id(k) && typeof v === "function",
        ),
      "Invalid credential provider",
    );
    registry.set(p.provider, { ...p, operations: { ...p.operations } });
  }
  const request = async (
    raw: CredentialOperationInput,
    signal?: AbortSignal,
    expectedAction?: string,
  ): Promise<CredentialOperationResult> => {
    const q = snapshot(raw);
    check(
      id(q.idempotencyKey) &&
        id(q.grantId) &&
        id(q.operation) &&
        q.actor &&
        Array.isArray(q.actor.scopes),
      "Invalid credential request or idempotency key",
    );
    const grant = await store.get(q.grantId);
    check(grant, "Unknown credential grant");
    const origin = authorize(grant, q, now());
    const p = registry.get(grant.provider);
    check(
      p && Object.hasOwn(p.operations, q.operation),
      "Credential provider operation is not registered",
    );
    const operation = p.operations[q.operation]!;
    const prior = (await store.inspect(q.grantId)).find(
      (d) => d.key === q.idempotencyKey,
    );
    if (prior) {
      check(prior.binding === (await digest(q)), "Conflicting idempotency key");
      check(
        prior.status === "retry",
        prior.status === "completed" || prior.status === "confirmed"
          ? "Delivery already completed"
          : "Delivery requires review",
      );
    } else check(grant.used < grant.maximumUses, "Credential grant exhausted");
    const providerKey = await digest([
      q.tenantId,
      q.actor.organizationId,
      q.actor.userId,
      q.actor.agentId,
      q.grantId,
      q.idempotencyKey,
    ]);
    const perform = async (
      actionId?: string,
    ): Promise<CredentialOperationResult> => {
      const event = {
        actionId,
        destinationOrigin: origin,
        grantId: q.grantId,
        operation: q.operation,
        provider: grant.provider,
      };
      if (signal?.aborted) throw Error("Credential operation aborted");
      try {
        await tell({ ...event, type: "credential.operation.requested" });
      } catch {
        throw Error("Credential audit unavailable");
      }
      const secret = await secrets
        .resolve(credentialSecretPath(grant))
        .catch(() => undefined);
      // One that can't be looked up is the lookup's failure.
      if (secret === null || secret?.value === "")
        recordSecretsProblem("operations", grant.provider, "missing");
      check(
        typeof secret?.value === "string" && secret.value,
        "Credential is not configured",
      );
      check(!signal?.aborted, "Credential operation aborted");
      const claim = await store.begin(q, now(), prior?.attempt);
      let committed = false;
      try {
        const [live, deliveries] = await Promise.all([
          store.get(q.grantId),
          store.inspect(q.grantId),
        ]);
        check(
          deliveries.some(
            (d) => d.attempt === claim.attempt && d.status === "started",
          ),
          "Stale credential claim",
        );
        check(live && !signal?.aborted, "Inactive grant");
        authorize(live, q, now());
        const result = await watchSecrets(
          "operations",
          grant.provider,
          async () =>
            projected(
              await p.project(
                await operation({
                  credential: secret.value,
                  destination: new URL(q.destination),
                  input: q.input,
                  signal,
                  idempotencyKey: providerKey,
                }),
                q.operation,
              ),
              secret.value,
            ),
          () => signal?.aborted === true,
        );
        const resultDigest = await digest(result);
        await store.finish(q.grantId, claim.attempt, resultDigest);
        committed = true;
        try {
          await tell({
            ...event,
            type: "credential.operation.completed",
            resultDigest,
            status: "succeeded",
          });
        } catch {
          throw Error("Credential audit unavailable");
        }
        return { actionId, kind: "completed", result, resultDigest };
      } catch {
        if (committed)
          throw Error("Credential delivery completed but audit is unavailable");
        await store.finish(q.grantId, claim.attempt).catch(() => {});
        try {
          await tell({
            ...event,
            type: "credential.operation.completed",
            status: "uncertain",
          });
        } catch {}
        throw Error(
          "Credential delivery unconfirmed. Check the delivery record before retrying.",
        );
      }
    };
    if (!agency) return perform();
    const { action, decision } = await agency.request({
      action: "credential." + grant.provider + "." + q.operation,
      actor: structuredClone(q.actor),
      context: {
        tenantId: q.tenantId,
        destinationOrigin: origin,
        grantId: q.grantId,
      },
      effects: ["external-network"],
      expiresAt: grant.expiresAt,
      idempotencyKey: await digest([providerKey, prior?.attempt]),
      input: { destination: q.destination, input: structuredClone(q.input) },
      resource: { id: q.grantId, type: "credential-grant" },
    });
    check(
      expectedAction === undefined || expectedAction === action.actionId,
      "Credential approval mismatch",
    );
    if (decision.kind !== "allow") {
      check(decision.requestable, "Credential operation denied");
      await store.putPending({ actionId: action.actionId, input: q });
      return { actionId: action.actionId, decision, kind: "pending" };
    }
    const lease = await agency.issueLease(action.actionId);
    const execution = await agency.execute({
      executor: "credential-provider:" + grant.provider,
      actionId: action.actionId,
      leaseId: lease.leaseId,
      run: () => perform(action.actionId),
    });
    return execution.result;
  };
  const resume = async (
    actionId: string,
    scope: Pick<CredentialOperationInput, "actor" | "tenantId">,
    signal?: AbortSignal,
  ) => {
    check(agency, "Agency is not configured");
    const actor = snapshot(scope);
    const pending = await store.getPending(actionId);
    check(
      pending &&
        pending.actionId === actionId &&
        actor.tenantId === pending.input.tenantId &&
        (await digest(actor.actor)) === (await digest(pending.input.actor)),
      "Unknown pending credential operation",
    );
    return request(pending.input, signal, actionId);
  };
  return {
    request: (input: CredentialOperationInput, signal?: AbortSignal) =>
      request(input, signal),
    resume,
  };
};
export type CredentialOperationBroker = ReturnType<
  typeof createCredentialOperationBroker
>;
