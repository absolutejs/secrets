import { expect, test } from "bun:test";
import { PGlite } from "@electric-sql/pglite";
import {
  createCredentialOperationBroker,
  createMemoryCredentialGrantStore,
  createPostgresCredentialGrantStore,
  credentialGrantsPostgresSchemaSql,
  credentialSecretPath,
  type CredentialGrantStore,
  type CredentialProvider,
  type SecretsSqlClient,
} from "../src/agent";
import {
  createSecretBroker,
  envAdapter,
  inMemoryAdapter,
  compositeAdapter,
  encryptedFileAdapter,
} from "../src/broker";
import { verifySecretOverlapVersion } from "../src/rotation";
const secret = "PRIVATE_MARKER_µ";
const grant = {
  grantId: "grant",
  organizationId: "org",
  tenantId: "tenant",
  userId: "user",
  agentId: "agent",
  secretName: "token",
  createdAt: 1,
  expiresAt: 1000,
  maximumUses: 1,
  used: 0,
  provider: "mail",
  scopes: ["send"],
  allowedOrigins: ["https://example.org"],
};
const request = {
  actor: {
    organizationId: "org",
    userId: "user",
    agentId: "agent",
    scopes: ["send"],
  },
  tenantId: "tenant",
  operation: "send",
  grantId: "grant",
  destination: "https://example.org/messages",
  idempotencyKey: "message1",
  input: { a: "value" },
};
const broker = (
  store: CredentialGrantStore,
  send: CredentialProvider["operations"][string],
) =>
  createCredentialOperationBroker({
    store,
    secrets: createSecretBroker({
      adapter: inMemoryAdapter({
        initial: { token: "wrong", [credentialSecretPath(grant)]: secret },
      }),
    }),
    now: () => 12,
    providers: [
      { provider: "mail", operations: { send }, project: (value) => value },
    ],
  });
async function exercise(
  store: CredentialGrantStore,
  reopen: () => CredentialGrantStore,
) {
  await store.put(grant);
  await expect(store.put({ ...grant, agentId: "other" })).rejects.toThrow();
  const keys: string[] = [];
  const client = broker(store, ({ credential, idempotencyKey }) => {
    keys.push(idempotencyKey);
    if (credential !== secret) throw Error("wrong tenant");
    if (keys.length === 1) throw Error(secret);
    return { sent: true };
  });
  for (const change of [
    { actor: { ...request.actor, organizationId: "other" } },
    { tenantId: "other" },
    { destination: "http://example.org" },
    { destination: "https://name:pass@example.org" },
    { destination: "data:text/plain,foo" },
    { idempotencyKey: "" },
  ]) {
    await expect(client.request({ ...request, ...change })).rejects.toThrow();
  }
  expect(keys).toHaveLength(0);
  const both = await Promise.allSettled([
    client.request(request),
    client.request(request),
  ]);
  expect(
    both.every(
      (v) => v.status === "rejected" && !String(v.reason).includes(secret),
    ),
  ).toBe(true);
  expect(keys).toHaveLength(1);
  const next = reopen();
  const [record] = await next.inspect("grant");
  expect(record?.status).toBe("uncertain");
  expect(JSON.stringify(record)).not.toContain("PRIVATE_MARKER");
  const review = {
    grantId: "grant",
    attempt: record!.attempt,
    operator: "ops",
    decision: "retry" as const,
    at: 12,
    reason: "provider confirmed no effect",
  };
  await expect(next.review({ ...review, reason: " " })).rejects.toThrow();
  await next.review(review);
  await expect(next.review(review)).rejects.toThrow();
  await expect(
    client.request({ ...request, input: { a: "changed" } }),
  ).rejects.toThrow("Conflicting");
  expect((await client.request(request)).kind).toBe("completed");
  expect(keys).toEqual([keys[0]!, keys[0]!]);
  expect((await next.get("grant"))?.used).toBe(1);
  await expect(next.finish("grant", record!.attempt, "bad")).rejects.toThrow();
  await expect(client.request(request)).rejects.toThrow("completed");
  expect(await next.revoke("grant")).toBe(true);
  expect(await store.get("grant")).toBeUndefined();
  await expect(store.put(grant)).rejects.toThrow();
  await store.put({ ...grant, grantId: "interrupted" });
  const interrupted = await store.begin(
    { ...request, grantId: "interrupted" },
    12,
  );
  await next.review({
    ...review,
    decision: "confirm",
    grantId: "interrupted",
    attempt: interrupted.attempt,
  });
  await expect(
    store.finish("interrupted", interrupted.attempt),
  ).rejects.toThrow();
  expect((await store.inspect("interrupted"))[0]?.status).toBe("confirmed");
}
test("memory grants fence changed requests, reviewed retries, revocation and stale workers", async () => {
  const store = createMemoryCredentialGrantStore();
  await exercise(store, () => store);
});
test("PostgreSQL grants use the same transitions across store instances", async () => {
  const db = new PGlite();
  try {
    await db.exec(credentialGrantsPostgresSchemaSql());
    await db.exec(credentialGrantsPostgresSchemaSql());
    const client: SecretsSqlClient = {
      query: async <Row>(sql: string, args?: readonly unknown[]) => {
        const result = await db.query<Row>(sql, args?.slice());
        return {
          rows: result.rows,
          rowCount: result.affectedRows ?? result.rows.length,
        };
      },
    };
    const open = () => createPostgresCredentialGrantStore({ client });
    await exercise(open(), open);
  } finally {
    await db.close();
  }
}, 30000);
test("credential echoes never leave the operation boundary", async () => {
  for (const value of [
    secret,
    Buffer.from(secret).toString("base64"),
    encodeURIComponent(secret),
  ]) {
    const store = createMemoryCredentialGrantStore();
    await store.put(grant);
    const api = broker(store, () => ({ nested: [{ [value]: true }] }));
    await expect(api.request(request)).rejects.toThrow("unconfirmed");
    expect((await store.inspect("grant"))[0]?.status).toBe("uncertain");
  }
});
test("ambiguous writes and read-only owners are rejected", async () => {
  const memory = inMemoryAdapter();
  const composite = compositeAdapter([
    envAdapter({ env: { K: "env" } }),
    memory,
  ]);
  await expect(composite.put!("K", "shadow")).rejects.toThrow();
  await memory.put!("K", "hidden");
  await expect(composite.rotate!("K")).rejects.toThrow();
  await expect(composite.remove!("K")).rejects.toThrow();
  expect(await memory.fetch("K")).toBe("hidden");
});
test("encrypted state remains committed after write errors and refuses stale writers", async () => {
  let data: string | undefined,
    fail = false;
  const options = {
    path: "fixture",
    key: { type: "raw" as const, bytes: new Uint8Array(32) },
    io: {
      readFile: async () => data,
      writeFileAtomic: async (_: string, next: string) => {
        if (fail) throw Error("disk full");
        data = next;
      },
    },
  };
  const a = encryptedFileAdapter(options);
  await a.put!("K", "old");
  fail = true;
  await expect(a.put!("K", "new")).rejects.toThrow();
  expect(await a.fetch("K")).toBe("old");
  fail = false;
  await encryptedFileAdapter(options).put!("K", "other");
  await expect(a.rotate!("K")).rejects.toThrow();
  expect(await a.fetch("K")).toBe("other");
  await a.put!("new", "updated");
  expect(await encryptedFileAdapter(options).fetch("K")).toBe("other");
});
test("invalidation fences slow reads and rotation retains bounded UTF-8 redaction", async () => {
  let now = 100;
  let release!: (value: string) => void;
  const slow = createSecretBroker({
    adapter: {
      fetch: () =>
        new Promise((r) => {
          release = r;
        }),
    },
  });
  const read = slow.resolve("key");
  slow.invalidate("key");
  release(secret);
  await expect(read).rejects.toThrow();
  const b = createSecretBroker({
    adapter: inMemoryAdapter({ initial: { key: secret } }),
    clock: () => now,
    redactionEncodings: ["plain", "base64"],
  });
  await b.resolve("key");
  await b.rotate("key");
  expect(b.redact(secret)).not.toContain(secret);
  expect(b.redact(Buffer.from(secret).toString("base64"))).toContain(
    "REDACTED",
  );
  now += 60000;
  expect(b.redact(secret)).toBe(secret);
  expect(() =>
    verifySecretOverlapVersion(
      { previousVersion: 1, currentVersion: 2, overlapExpiresAt: 20 },
      2,
      20,
    ),
  ).toThrow();
});
