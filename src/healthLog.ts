// What the secrets package saw while it ran, for the checks in
// `@absolutejs/secrets/health`: lookups, the encrypted file, rotations, the
// app's own hooks, and credential operations.
//
// The log is per process and lives on `globalThis` under a registered symbol,
// so every bundled entry point shares one log. Secret values are never kept.
// Names are kept to tell parts apart, and no check ever reports one.

export type SecretsHealthSeries =
  | "audit"
  | "events"
  | "fileRead"
  | "fileWrite"
  | "grants"
  | "listeners"
  | "lookup"
  | "operations"
  | "rotation";

/** A failure's meaning. A refused credential, a wrong master key, an unreadable
 *  file and a file that can't be written last until something changes. */
export type SecretsFailureKind =
  | "busy"
  | "changed"
  | "credentials"
  | "down"
  | "error"
  | "full"
  | "key"
  | "leak"
  | "locked"
  | "missing"
  | "readonly"
  | "rejected"
  | "timeout"
  | "unreadable";

export type SecretsHealthEvent = {
  at: number;
  /** The part, so each is judged by itself. Never a secret's value. */
  key: string;
  kind: SecretsFailureKind | "success";
  ok: boolean;
};

export type SecretsHealthCounts = { failed: number; ok: number };

type SecretsHealthLog = {
  /** Every outcome by minute: events are spaced and capped, shares are not. */
  counts: Map<string, Map<number, SecretsHealthCounts>>;
  ids: WeakMap<object, number>;
  idCount: number;
  lastSuccess: Map<string, number>;
  /** Whether a name had a value when it was last looked up. */
  names: Map<string, boolean>;
  /** Deliveries nobody knows the outcome of, by attempt. */
  reviews: Map<string, { grantId: string; startedAt: number; sure: boolean }>;
  series: Map<SecretsHealthSeries, SecretsHealthEvent[]>;
  /** Listeners that failed to take the newest value of a secret. */
  stale: Map<symbol, number>;
  waiting: Map<symbol, { series: SecretsHealthSeries; startedAt: number }>;
};

const MINUTE = 60_000;
const RETENTION_MS = 60 * MINUTE;
const MAX_EVENTS = 500;
const MAX_KEYS = 1_000;
const SUCCESS_SPACING_MS = 1_000;
const STATE = Symbol.for("@absolutejs/secrets/health-log");

const isLog = (value: unknown): value is SecretsHealthLog =>
  value instanceof Object &&
  Reflect.get(value, "series") instanceof Map &&
  Reflect.get(value, "counts") instanceof Map &&
  Reflect.get(value, "reviews") instanceof Map;

const sharedLog = () => {
  const existing: unknown = Reflect.get(globalThis, STATE);
  if (isLog(existing)) return existing;
  const fresh: SecretsHealthLog = {
    counts: new Map(),
    ids: new WeakMap(),
    idCount: 0,
    lastSuccess: new Map(),
    names: new Map(),
    reviews: new Map(),
    series: new Map(),
    stale: new Map(),
    waiting: new Map(),
  };
  Reflect.set(globalThis, STATE, fresh);
  return fresh;
};

const log = sharedLog();

/* Names and grants come from tenants, so the oldest go when there are too many. */
const capped = <Key>(entries: {
  size: number;
  delete: (key: Key) => boolean;
  keys: () => Iterable<Key>;
}) => {
  for (const key of entries.keys()) {
    if (entries.size <= MAX_KEYS) return;
    entries.delete(key);
  }
};

const count = (
  name: string,
  added: Partial<SecretsHealthCounts>,
  when: number,
) => {
  let minutes = log.counts.get(name);
  if (!minutes) {
    minutes = new Map();
    log.counts.set(name, minutes);
    capped(log.counts);
  }
  const minute = Math.floor(when / MINUTE) * MINUTE;
  let counts = minutes.get(minute);
  if (!counts) {
    counts = { failed: 0, ok: 0 };
    minutes.set(minute, counts);
    for (const at of minutes.keys())
      if (at < when - RETENTION_MS) minutes.delete(at);
  }
  counts.failed += added.failed ?? 0;
  counts.ok += added.ok ?? 0;
};

const append = (series: SecretsHealthSeries, event: SecretsHealthEvent) => {
  const events = log.series.get(series) ?? [];
  events.push(event);
  if (events.length >= MAX_EVENTS * 2) events.splice(0, MAX_EVENTS);
  log.series.set(series, events);
};

/** Success events are spaced a second apart, but the first one after a failure
 *  is always kept: "in a row" must mean nothing worked in between. */
export const recordSecretsSuccess = (
  series: SecretsHealthSeries,
  key: string,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { ok: 1 }, when);
  const last = log.lastSuccess.get(name);
  if (last !== undefined && when - last < SUCCESS_SPACING_MS) return;
  log.lastSuccess.set(name, when);
  capped(log.lastSuccess);
  append(series, { at: when, key, kind: "success", ok: true });
};

export const recordSecretsProblem = (
  series: SecretsHealthSeries,
  key: string,
  kind: SecretsFailureKind,
  when = Date.now(),
) => {
  const name = `${series}:${key}`;
  count(name, { failed: 1 }, when);
  log.lastSuccess.delete(name);
  append(series, { at: when, key, kind, ok: false });
};

const read = (value: unknown, name: string): unknown =>
  value instanceof Object ? Reflect.get(value, name) : undefined;

const MAX_CAUSES = 5;
/* Clients often wrap the reason they failed. */
const causesOf = (error: unknown) => {
  const chain: unknown[] = [];
  for (
    let link = error;
    link instanceof Object &&
    chain.length < MAX_CAUSES &&
    !chain.includes(link);
    link = read(link, "cause")
  )
    chain.push(link);
  return chain;
};

const kindOf = (error: unknown): SecretsFailureKind => {
  const text = ["name", "code", "message"]
    .map((name) => read(error, name))
    .filter((part) => typeof part === "string")
    .join(" ");
  const status = Number(read(error, "status") ?? read(error, "statusCode"));
  if (
    /wrong master key|file was written with|Invalid passphrase settings|raw key must be/u.test(
      text,
    )
  )
    return "key";
  if (
    /could not parse secret file|unsupported file version|Invalid file settings/u.test(
      text,
    )
  )
    return "unreadable";
  if (/Secret file changed/u.test(text)) return "changed";
  if (/Unsafe credential projection/u.test(text)) return "leak";
  if (/EEXIST/u.test(text)) return "locked";
  if (/ENOSPC|EDQUOT|disk full/iu.test(text)) return "full";
  if (/EROFS|EACCES|EPERM/u.test(text)) return "readonly";
  if (
    status === 401 ||
    status === 403 ||
    /\b(?:28P01|28000|42501)\b/u.test(text) ||
    /unauthori[sz]ed|access.?denied|forbidden|permission denied|password authentication/iu.test(
      text,
    )
  )
    return "credentials";
  if (
    status === 429 ||
    /EMFILE|ENFILE|\b53300\b|store busy/u.test(text) ||
    /rate.?limit|throttl|slow.?down|too many (?:requests|clients|connections)/iu.test(
      text,
    )
  )
    return "busy";
  if (
    status === 408 ||
    status === 504 ||
    /TimeoutError|ETIMEDOUT|timed? ?out/iu.test(text)
  )
    return "timeout";
  if (
    (status >= 500 && status < 600) ||
    /ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|EPIPE|ConnectionRefused|fetch failed|unable to connect|connection (?:closed|ended|terminated)|CONNECTION_/iu.test(
      text,
    )
  )
    return "down";
  if (status >= 400 && status < 500) return "rejected";
  return "error";
};

/** The first cause that says more than "it failed". */
export const secretsFailureKind = (error: unknown): SecretsFailureKind =>
  causesOf(error)
    .map(kindOf)
    .find((kind) => kind !== "error") ?? "error";

export const recordSecretsFailure = (
  series: SecretsHealthSeries,
  key: string,
  error: unknown,
) => recordSecretsProblem(series, key, secretsFailureKind(error));

/** Run something and record how it went, and that it runs until it has. */
export const watchSecrets = async <Result>(
  series: SecretsHealthSeries,
  key: string,
  run: () => Promise<Result> | Result,
  ignore: (error: unknown) => boolean = () => false,
): Promise<Result> => {
  const wait = Symbol(series);
  log.waiting.set(wait, { series, startedAt: Date.now() });
  try {
    const result = await run();
    recordSecretsSuccess(series, key);
    return result;
  } catch (error) {
    if (!ignore(error)) recordSecretsFailure(series, key, error);
    throw error;
  } finally {
    log.waiting.delete(wait);
  }
};

/** Call one of the app's own functions, which may or may not be async. It can't
 *  break its caller: `failed` is told instead. */
export const watchHook = (
  series: SecretsHealthSeries,
  key: string,
  run: () => Promise<void> | void,
  failed: () => void,
  worked: () => void = () => {},
) => {
  try {
    const result = run();
    if (result && typeof result.then === "function")
      void watchSecrets(series, key, () => result).then(worked, failed);
    else {
      recordSecretsSuccess(series, key);
      worked();
    }
  } catch (error) {
    recordSecretsFailure(series, key, error);
    failed();
  }
};

/** A number for a broker or a file, so no path has to be kept. */
export const secretsPartId = (part: object) => {
  let id = log.ids.get(part);
  if (id === undefined) {
    id = ++log.idCount;
    log.ids.set(part, id);
  }
  return id;
};

export const recordSecretFound = (name: string, found: boolean) => {
  log.names.delete(name);
  log.names.set(name, found);
  capped(log.names);
};
/** It may have been stored since, so what a lookup said no longer counts. */
export const forgetSecretName = (name?: string) => {
  if (name === undefined) log.names.clear();
  else log.names.delete(name);
};
/** Of these, the ones that had no value when last looked up. */
export const missingSecrets = (names: readonly string[]) =>
  names.filter((name) => log.names.get(name) === false);

export const recordListener = (listener: symbol, took: boolean) => {
  if (took) log.stale.delete(listener);
  else {
    log.stale.set(listener, Date.now());
    capped(log.stale);
  }
};
export const staleListeners = () => log.stale.size;

/** What a grant's deliveries say now. A started one may still be running here
 *  or in another process, so only its age can tell that it was left behind. */
export const recordDeliveries = (
  grantId: string,
  deliveries: readonly { attempt: string; startedAt: number; status: string }[],
) => {
  const open = new Set<string>();
  for (const { attempt, startedAt, status } of deliveries) {
    if (status !== "started" && status !== "uncertain") continue;
    open.add(attempt);
    log.reviews.set(attempt, {
      grantId,
      startedAt,
      sure: status === "uncertain",
    });
  }
  for (const [attempt, review] of log.reviews)
    if (review.grantId === grantId && !open.has(attempt))
      log.reviews.delete(attempt);
  capped(log.reviews);
};
export const deliveriesToReview = (abandonedBefore: number) =>
  [...log.reviews.values()].filter(
    ({ startedAt, sure }) => sure || startedAt <= abandonedBefore,
  ).length;

export const secretsCounts = (
  series: SecretsHealthSeries,
  key: string,
  since: number,
) => {
  const total: SecretsHealthCounts = { failed: 0, ok: 0 };
  for (const [minute, counts] of log.counts.get(`${series}:${key}`) ?? []) {
    if (minute + MINUTE <= since) continue;
    total.failed += counts.failed;
    total.ok += counts.ok;
  }
  return total;
};

export const secretsWaitingSince = (series: SecretsHealthSeries) =>
  [...log.waiting.values()]
    .filter((wait) => wait.series === series)
    .map((wait) => wait.startedAt);

export const secretsHealthEvents = (series: SecretsHealthSeries) => {
  const oldest = Date.now() - RETENTION_MS;
  return (log.series.get(series) ?? []).filter((event) => event.at >= oldest);
};

/** Forget everything recorded, for tests. */
export const clearSecretsHealthLog = () => {
  log.counts.clear();
  log.lastSuccess.clear();
  log.names.clear();
  log.reviews.clear();
  log.series.clear();
  log.stale.clear();
  log.waiting.clear();
};
