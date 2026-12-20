import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createCredentialOperationBroker,
  createMemoryCredentialGrantStore,
  createPostgresCredentialGrantStore,
  credentialSecretPath,
  type CredentialGrant,
  type CredentialOperationBrokerOptions,
} from "../src/agent";
import {
  createSecretBroker,
  encryptedFileAdapter,
  inMemoryAdapter,
} from "../src/broker";
import {
  clearSecretsHealthLog,
  createSecretsHealthChecks,
  type SecretsHealthCheckName,
  type SecretsHealthOptions,
} from "../src/health";

const MINUTE = 60_000;
const VALUE = "sk_live_do_not_show_me";

const run = async (
  name: SecretsHealthCheckName,
  options: SecretsHealthOptions = {},
) => {
  const found = createSecretsHealthChecks({ graceMs: 0, ...options }).find(
    (check) => check.name === name,
  );
  if (!found) throw new Error(`No check ${name}`);
  return found.check(AbortSignal.timeout(5_000));
};
const statusOf = async (
  name: SecretsHealthCheckName,
  options?: SecretsHealthOptions,
) => (await run(name, options)).status;

const failing = (message: string, extra: object = {}) => {
  throw Object.assign(new Error(message), extra);
};
const quietly = (work: Promise<unknown>) => work.catch(() => undefined);

let logged: ReturnType<typeof spyOn>;
beforeEach(() => {
  clearSecretsHealthLog();
  logged = spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => void logged.mockRestore());

test("an app that does nothing passes every check", async () => {
  const checks = createSecretsHealthChecks({ graceMs: 0, required: ["KEY"] });
  expect(checks).toHaveLength(11);
  for (const { check, describe: description, name } of checks) {
    const result = await check(AbortSignal.timeout(5_000));
    expect([name, result.status]).toEqual([name, "pass"]);
    expect(description?.source).toBe("@absolutejs/secrets");
    expect(description?.audience).toBe("team");
  }
});

describe("reading secrets", () => {
  test("warns once, fails after three in a row, passes when it works", async () => {
    let down = true;
    const broker = createSecretBroker({
      adapter: {
        fetch: async () => (down ? failing("fetch failed") : VALUE),
      },
      cacheTtlMs: 0,
    });
    await quietly(broker.resolve("A"));
    expect(await statusOf("secrets_lookup")).toBe("warn");
    await quietly(broker.resolve("B"));
    await quietly(broker.resolve("C"));
    const result = await run("secrets_lookup");
    expect(result.status).toBe("fail");
    expect(result.message).toBe(
      "Reading a secret failed 3 times in a row: it can't be reached",
    );
    down = false;
    for (const name of ["A", "B", "C", "A", "B"]) await broker.resolve(name);
    expect(await statusOf("secrets_lookup")).toBe("warn");
  });

  test("a refused credential fails at once", async () => {
    const broker = createSecretBroker({
      adapter: { fetch: async () => failing("no", { status: 403 }) },
    });
    await quietly(broker.resolve("A"));
    expect(await statusOf("secrets_lookup")).toBe("fail");
  });

  test("one refused name only warns while others are read", async () => {
    const broker = createSecretBroker({
      adapter: {
        fetch: async (name) =>
          name === "REFUSED" ? failing("no", { status: 403 }) : VALUE,
      },
      cacheTtlMs: 0,
    });
    for (let i = 0; i < 5; i++) await quietly(broker.resolve("REFUSED"));
    expect(await statusOf("secrets_lookup")).toBe("fail");
    await broker.resolve("FINE");
    expect(await statusOf("secrets_lookup")).toBe("warn");
  });

  test("a store that loses names it read before fails", async () => {
    let refused = false;
    const broker = createSecretBroker({
      adapter: {
        fetch: async () => (refused ? failing("no", { status: 401 }) : VALUE),
      },
      cacheTtlMs: 0,
    });
    await broker.resolve("A");
    await broker.resolve("B");
    refused = true;
    await quietly(broker.resolve("A"));
    expect(await statusOf("secrets_lookup")).toBe("fail");
  });

  test("a lookup that never answers warns", async () => {
    const broker = createSecretBroker({
      adapter: { fetch: () => new Promise(() => {}) },
    });
    void broker.resolve("A");
    expect(await statusOf("secrets_lookup")).toBe("pass");
    expect(
      await statusOf("secrets_lookup", { now: () => Date.now() + 2 * MINUTE }),
    ).toBe("warn");
  });

  test("a lookup the app cancelled or drained isn't a failure", async () => {
    const broker = createSecretBroker({
      adapter: {
        fetch: async () => {
          await Bun.sleep(5);
          return VALUE;
        },
      },
    });
    const pending = quietly(broker.resolve("A"));
    broker.invalidate("A");
    await pending;
    broker.drain();
    await quietly(broker.resolve("A"));
    expect(await statusOf("secrets_lookup")).toBe("pass");
  });

  test("a missing secret fails only when it is required", async () => {
    const adapter = inMemoryAdapter();
    const broker = createSecretBroker({ adapter });
    await broker.resolve("OPTIONAL");
    await broker.resolve("NEEDED");
    expect(await statusOf("secrets_lookup")).toBe("pass");
    const result = await run("secrets_required", {
      required: ["NEEDED", "NEVER_READ"],
    });
    expect(result.status).toBe("fail");
    expect(result.message).toBe("1 required secret has no value");
    expect(result.observed).toEqual({ missing: ["NEEDED"] });
    await adapter.put?.("NEEDED", VALUE);
    broker.invalidate("NEEDED");
    await broker.resolve("NEEDED");
    expect(await statusOf("secrets_required", { required: ["NEEDED"] })).toBe(
      "pass",
    );
  });
});

describe("the encrypted file", () => {
  let folder: string;
  let path: string;
  const key = { bytes: new Uint8Array(32).fill(7), type: "raw" } as const;
  beforeEach(async () => {
    folder = await mkdtemp(join(tmpdir(), "secrets-health-"));
    path = join(folder, "secrets.json");
  });
  afterEach(() => rm(folder, { force: true, recursive: true }));

  test("a wrong master key fails at once, and names no path", async () => {
    await encryptedFileAdapter({ key, path }).put?.("A", VALUE);
    expect(await statusOf("secrets_file_saving")).toBe("pass");
    const wrong = { bytes: new Uint8Array(32).fill(8), type: "raw" } as const;
    const broker = createSecretBroker({
      adapter: encryptedFileAdapter({ key: wrong, path }),
    });
    await quietly(broker.resolve("A"));
    const result = await run("secrets_file_reading");
    expect(result.status).toBe("fail");
    expect(result.message).toBe(
      "Opening the secrets file failed: the master key is wrong, or the file is damaged",
    );
    expect(JSON.stringify(result)).not.toContain(folder);
    expect(await statusOf("secrets_lookup")).toBe("fail");
  });

  test("a damaged file fails at once and passes once it is put back", async () => {
    const adapter = encryptedFileAdapter({ key, path });
    await writeFile(path, "{ not json");
    await quietly(adapter.fetch("A"));
    expect(await statusOf("secrets_file_reading")).toBe("fail");
    await rm(path);
    expect(await encryptedFileAdapter({ key, path }).fetch("A")).toBeNull();
  });

  test("a file that disappears fails at once", async () => {
    const adapter = encryptedFileAdapter({ key, path });
    await adapter.put?.("A", VALUE);
    expect(await adapter.fetch("A")).toBe(VALUE);
    await rm(path);
    await quietly(adapter.fetch("A"));
    expect((await run("secrets_file_reading")).message).toBe(
      "Opening the secrets file failed: the file was changed or removed by something else",
    );
  });

  test("a lock left behind warns, then fails, and reading still works", async () => {
    const adapter = encryptedFileAdapter({ key, path });
    await adapter.put?.("A", VALUE);
    await mkdir(`${path}.lock`);
    await quietly(adapter.put?.("A", "next-value") ?? Promise.resolve());
    expect(await statusOf("secrets_file_saving")).toBe("warn");
    await quietly(adapter.put?.("A", "next-value") ?? Promise.resolve());
    await quietly(adapter.remove?.("A") ?? Promise.resolve());
    const result = await run("secrets_file_saving");
    expect(result.status).toBe("fail");
    expect(result.message).toContain("the file is locked");
    expect(await adapter.fetch("A")).toBe(VALUE);
    expect(await statusOf("secrets_file_reading")).toBe("pass");
    await rm(`${path}.lock`, { recursive: true });
    for (let i = 0; i < 4; i++) await adapter.put?.("A", "next-value");
    expect(await statusOf("secrets_file_saving")).toBe("warn");
  });

  test("a full disk fails at once", async () => {
    const adapter = encryptedFileAdapter({
      io: {
        readFile: async () => undefined,
        writeFileAtomic: async () => failing("no", { code: "ENOSPC" }),
      },
      key,
      path,
    });
    await quietly(adapter.put?.("A", VALUE) ?? Promise.resolve());
    expect((await run("secrets_file_saving")).message).toBe(
      "Saving the secrets file failed: the disk is full",
    );
  });
});

describe("rotation", () => {
  test("a failed rotation warns; one without a new value counts too", async () => {
    let next: () => Promise<string> = async () => failing("timed out");
    const broker = createSecretBroker({
      adapter: { fetch: async () => VALUE, rotate: () => next() },
    });
    await quietly(broker.rotate("A"));
    expect((await run("secrets_rotation")).message).toContain(
      "it doesn't answer in time",
    );
    next = async () => "";
    await quietly(broker.rotate("A"));
    await quietly(broker.rotate("A"));
    expect(await statusOf("secrets_rotation")).toBe("fail");
  });

  test("a listener that missed a value warns until it takes one", async () => {
    let broken = true;
    const broker = createSecretBroker({ adapter: inMemoryAdapter() });
    broker.onRotate("A", async () => {
      if (broken) failing("no");
    });
    broker.onRotate("A", () => {});
    await broker.rotate("A");
    await Bun.sleep(1);
    const later = { now: () => Date.now() + 60 * MINUTE };
    expect(await statusOf("secrets_listeners")).toBe("warn");
    expect((await run("secrets_listeners", later)).message).toBe(
      "1 part of the app may still use a replaced secret",
    );
    broken = false;
    await broker.rotate("A");
    await Bun.sleep(1);
    expect(await statusOf("secrets_listeners", later)).toBe("pass");
  });

  test("unsubscribing and disposing let go of a listener", async () => {
    const later = { now: () => Date.now() + 60 * MINUTE };
    const broker = createSecretBroker({ adapter: inMemoryAdapter() });
    const off = broker.onRotate("A", () => failing("no"));
    broker.onRotate("B", () => failing("no"));
    const slow = broker.onRotate("C", async () => {
      await Bun.sleep(5);
      failing("no");
    });
    for (const name of ["A", "B", "C"]) await broker.rotate(name);
    off();
    slow();
    await Bun.sleep(10);
    expect((await run("secrets_listeners", later)).observed?.stale).toBe(1);
    broker.dispose();
    expect(await statusOf("secrets_listeners", later)).toBe("pass");
  });
});

test("a broken audit hook warns and never fails", async () => {
  const broker = createSecretBroker({
    adapter: inMemoryAdapter({ initial: { A: VALUE } }),
    audit: async () => failing("no"),
  });
  for (let i = 0; i < 6; i++) await broker.resolve("A");
  await Bun.sleep(1);
  expect(await statusOf("secrets_audit")).toBe("warn");
  expect(await statusOf("secrets_lookup")).toBe("pass");
});

describe("credentials for agents", () => {
  const grant = (grantId: string): CredentialGrant => ({
    agentId: "agent",
    allowedOrigins: ["https://api.example.com"],
    createdAt: 0,
    expiresAt: Date.now() + 60 * MINUTE,
    grantId,
    maximumUses: 10,
    organizationId: "org",
    provider: "mail",
    scopes: ["send"],
    secretName: "MAIL",
    tenantId: "tenant",
    used: 0,
    userId: "user",
  });
  const request = (grantId: string, idempotencyKey = "one") => ({
    actor: {
      agentId: "agent",
      organizationId: "org",
      scopes: [],
      userId: "user",
    },
    destination: "https://api.example.com/send",
    grantId,
    idempotencyKey,
    operation: "send",
    tenantId: "tenant",
  });
  const setUp = (
    send: () => unknown,
    options: Partial<CredentialOperationBrokerOptions> = {},
    stored = true,
  ) => {
    const store = options.store ?? createMemoryCredentialGrantStore();
    const broker = createCredentialOperationBroker({
      providers: [
        {
          operations: { send },
          project: (result) => result,
          provider: "mail",
        },
      ],
      secrets: createSecretBroker({
        adapter: inMemoryAdapter({
          initial: stored ? { [credentialSecretPath(grant("g"))]: VALUE } : {},
        }),
      }),
      store,
      ...options,
    });
    return { broker, store };
  };

  test("a failing provider fails the check and leaves actions to review", async () => {
    const { broker, store } = setUp(() => failing("no", { status: 401 }));
    await store.put(grant("g"));
    await quietly(broker.request(request("g")));
    expect((await run("secrets_operations")).message).toBe(
      "Using a credential for an agent failed: the key or password is refused",
    );
    expect((await run("secrets_reviews")).message).toBe(
      "1 action waits for a person",
    );
    const [delivery] = await store.inspect("g");
    if (!delivery) throw new Error("No delivery");
    await store.review({
      at: Date.now(),
      attempt: delivery.attempt,
      decision: "confirm",
      grantId: "g",
      operator: "person",
      reason: "It arrived",
    });
    expect(await statusOf("secrets_reviews")).toBe("pass");
  });

  test("an answer holding the credential is told, and never shown", async () => {
    const { broker, store } = setUp(() => ({ echo: VALUE }));
    await store.put(grant("g"));
    await quietly(broker.request(request("g")));
    const result = await run("secrets_operations");
    expect(result.message).toContain("the answer contained the credential");
    expect(JSON.stringify(result)).not.toContain(VALUE);
  });

  test("a credential that isn't stored is told", async () => {
    const { broker, store } = setUp(() => ({}), {}, false);
    await store.put(grant("g"));
    await quietly(broker.request(request("g")));
    expect((await run("secrets_operations")).message).toContain(
      "the credential isn't stored",
    );
  });

  test("a refused or cancelled request isn't a failure", async () => {
    const stop = new AbortController();
    const { broker, store } = setUp(() => {
      stop.abort();
      failing("aborted");
    });
    await store.put(grant("g"));
    await quietly(store.put(grant("g")));
    await quietly(broker.request({ ...request("g"), operation: "erase" }));
    await quietly(broker.request(request("unknown")));
    await quietly(broker.request(request("g"), stop.signal));
    expect(await statusOf("secrets_operations")).toBe("pass");
    expect(await statusOf("secrets_grants")).toBe("pass");
    expect(await statusOf("secrets_reviews")).toBe("warn");
  });

  test("a broken emit fails after three and blocks agents", async () => {
    const { broker, store } = setUp(() => ({}), { emit: () => failing("no") });
    await store.put(grant("g"));
    for (const key of ["a", "b", "c"])
      await quietly(broker.request(request("g", key)));
    expect(await statusOf("secrets_operation_events")).toBe("fail");
    expect(await statusOf("secrets_operations")).toBe("pass");
  });

  test("an action another process left running waits for a person", async () => {
    const store = createMemoryCredentialGrantStore();
    await store.put(grant("g"));
    await store.begin(request("g"), Date.now());
    expect(await statusOf("secrets_reviews")).toBe("pass");
    expect(
      await statusOf("secrets_reviews", {
        now: () => Date.now() + 11 * MINUTE,
      }),
    ).toBe("warn");
  });

  test("a grants database that is down fails", async () => {
    const store = createPostgresCredentialGrantStore({
      client: {
        query: async () => failing("no", { code: "ECONNREFUSED" }),
      },
    });
    for (let i = 0; i < 3; i++) await quietly(store.get("g"));
    const result = await run("secrets_grants");
    expect(result.status).toBe("fail");
    expect(result.message).toContain("it can't be reached");
  });

  test("actions to review can be read from the app's own store", async () => {
    expect(
      await statusOf("secrets_reviews", { reviews: async () => [1, 2] }),
    ).toBe("warn");
    expect(
      (await run("secrets_reviews", { reviews: async () => failing("no") }))
        .message,
    ).toBe("The actions to review can't be read");
  });
});

test("a failing check passes while starting and says what it would be", async () => {
  const broker = createSecretBroker({
    adapter: { fetch: async () => failing("no", { status: 403 }) },
  });
  await quietly(broker.resolve("A"));
  const result = await run("secrets_lookup", { graceMs: 2 * MINUTE });
  expect(result.status).toBe("pass");
  expect(result.observed?.wouldBe).toBe("fail");
});

test("checks can be left out and described", () => {
  const checks = createSecretsHealthChecks({
    describe: { secrets_lookup: { audience: "public", title: "Keys" } },
    exclude: ["secrets_audit"],
    group: "Platform",
  });
  expect(checks.map(({ name }) => name)).not.toContain("secrets_audit");
  expect(checks.map(({ name }) => name)).not.toContain("secrets_required");
  expect(
    checks.find(({ name }) => name === "secrets_lookup")?.describe,
  ).toMatchObject({ audience: "public", group: "Platform", title: "Keys" });
});
