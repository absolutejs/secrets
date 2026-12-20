/**
 * `@absolutejs/secrets/health` — the health checks of secrets, for
 * `@absolutejs/health`. Each check is described, so a status page can import
 * it: what it is called, what a failure means, and whether the public sees it.
 * All of them are for the team.
 *
 *   const checker = createHealthChecker({ checks: createSecretsHealthChecks() });
 *
 * Nothing to wire, and quiet is never broken: an app that looks nothing up
 * passes. A check never looks a secret up itself, and no message holds a
 * value, a name, a path, a tenant or a grant.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import {
  deliveriesToReview,
  missingSecrets,
  secretsCounts,
  secretsHealthEvents,
  secretsWaitingSince,
  staleListeners,
  type SecretsFailureKind,
  type SecretsHealthEvent,
  type SecretsHealthSeries,
} from "./healthLog";

export { clearSecretsHealthLog, type SecretsHealthEvent } from "./healthLog";

export type SecretsHealthCheckName =
  | "secrets_lookup"
  | "secrets_required"
  | "secrets_file_reading"
  | "secrets_file_saving"
  | "secrets_rotation"
  | "secrets_listeners"
  | "secrets_audit"
  | "secrets_grants"
  | "secrets_operations"
  | "secrets_operation_events"
  | "secrets_reviews";

export type SecretsHealthOptions = {
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** Secrets the app can't work without. One that had no value when it was last
   *  looked up fails `secrets_required`. Without it, that check is left out. */
  required?: readonly string[];
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3.
   *  A refused credential, a wrong master key, an unreadable file and one that
   *  can't be written fail at once. */
  failAfter?: number;
  /** Share of calls to the audit hook failing that warns. Default 0.01.
   *  Everything else warns at one failure. */
  warnShare?: number;
  /** Something unanswered for this long warns. Default 1 min. */
  stuckAfterMs?: number;
  /** A delivery started this long ago and never finished needs a person.
   *  Default 10 min. Raise it if your providers take longer. */
  abandonedAfterMs?: number;
  /** Deliveries waiting for a person, read from your own store at each check.
   *  Without it, the check knows the grants this process used. */
  reviews?: () => Promise<readonly unknown[]>;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. */
  graceMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly SecretsHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<
    Record<SecretsHealthCheckName, Partial<HealthDescription>>
  >;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/secrets";
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_ABANDONED_MS = 10 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
const DEFAULT_WARN_SHARE = 0.01;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* These stay until something changes, so one is enough. */
const LASTING: readonly SecretsHealthEvent["kind"][] = [
  "credentials",
  "full",
  "key",
  "readonly",
  "unreadable",
];
const REASONS: Partial<Record<SecretsFailureKind, string>> = {
  busy: ": too many are asking at once",
  changed: ": the file was changed or removed by something else",
  credentials: ": the key or password is refused",
  down: ": it can't be reached",
  full: ": the disk is full",
  key: ": the master key is wrong, or the file is damaged",
  leak: ": the answer contained the credential, so it was held back",
  locked:
    ": the file is locked, by another process or by one that stopped while saving",
  missing: ": the credential isn't stored",
  readonly: ": the file can't be written or read by this user",
  rejected: ": it refuses what is sent",
  timeout: ": it doesn't answer in time",
  unreadable: ": the file isn't a secrets file this version can read",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly SecretsHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly SecretsHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

/* For what people can do without: it never takes the status page down. */
const atMostWarn = (result: CheckResult): CheckResult =>
  result.status === "fail" ? { ...result, status: "warn" } : result;

export const createSecretsHealthChecks = (
  options: SecretsHealthOptions = {},
) => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const warnShare = options.warnShare ?? DEFAULT_WARN_SHARE;
  const stuckAfterMs = options.stuckAfterMs ?? MINUTE;
  const abandonedAfterMs = options.abandonedAfterMs ?? DEFAULT_ABANDONED_MS;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: SecretsHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: SecretsHealthSeries,
    words: { failed: string; working: string },
    settings: {
      lasting?: readonly SecretsHealthEvent["kind"][];
      only?: (key: string) => boolean;
      share?: number;
    } = {},
  ) => {
    const since = now() - windowMs;
    const { lasting = [], only = () => true, share: tolerated = 0 } = settings;
    const events = secretsHealthEvents(series).filter(
      (event) => event.at >= since && only(event.key),
    );
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = secretsCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const stuck = secretsWaitingSince(series).filter(
      (startedAt) => now() - startedAt >= stuckAfterMs,
    ).length;
    const observed = {
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      stuck,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return (
        last !== undefined &&
        (LASTING.includes(last.kind) || lasting.includes(last.kind))
      );
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        "fail",
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken) return verdict("fail", message(broken), observed);
    const some = parts.find(
      ({ failures, share }) => failures.length > 0 && share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    if (stuck > 0)
      return verdict(
        "warn",
        `${words.failed}: ${stuck} unanswered for over ${Math.round(stuckAfterMs / 1_000)} seconds`,
        observed,
      );
    return verdict("pass", words.working, observed);
  };

  /* Some names always fail, the others never do, and one was read after the
   * first failure: the store works, and those names are the trouble. */
  const onlySomeNames = () => {
    const since = now() - windowMs;
    const names = Map.groupBy(
      secretsHealthEvents("lookup").filter(
        (event) => event.at >= since && event.key.startsWith("name:"),
      ),
      (event) => event.key,
    );
    let firstFailure = Infinity;
    let lastSuccess = -Infinity;
    for (const events of names.values()) {
      const worked = events.filter((event) => event.ok);
      if (worked.length > 0 && worked.length < events.length) return false;
      if (worked.length > 0)
        lastSuccess = Math.max(lastSuccess, worked.at(-1)?.at ?? 0);
      else firstFailure = Math.min(firstFailure, events[0]?.at ?? Infinity);
    }
    return lastSuccess >= firstFailure;
  };

  add(
    "secrets_lookup",
    {
      impact: "major_outage",
      summary:
        "Passwords and keys can't be read from where they are kept. What was read before keeps working until it expires, then everything that needs one fails.",
      title: "Reading secrets",
    },
    () => {
      const store = judge(
        "lookup",
        { failed: "Reading a secret failed", working: "Secrets are read" },
        { only: (key) => !key.startsWith("name:") },
      );
      return onlySomeNames() ? atMostWarn(store) : store;
    },
  );

  const { required } = options;
  if (required && required.length > 0)
    add(
      "secrets_required",
      {
        impact: "partial_outage",
        summary:
          "A password or key the app needs isn't stored, so whatever uses it doesn't work. `observed.missing` names it.",
        title: "Required secrets",
      },
      () => {
        const missing = missingSecrets(required);
        return missing.length > 0
          ? verdict(
              "fail",
              `${plural(missing.length, "required secret has", "required secrets have")} no value`,
              { missing },
            )
          : verdict("pass", "No required secret is missing", { missing });
      },
    );

  add(
    "secrets_file_reading",
    {
      impact: "major_outage",
      summary:
        "The encrypted secrets file can't be opened, so nothing in it can be used.",
      title: "Opening the secrets file",
    },
    () =>
      judge(
        "fileRead",
        {
          failed: "Opening the secrets file failed",
          working: "The secrets file opens",
        },
        // Reading takes a changed file as it is, so this one is gone.
        { lasting: ["changed"] },
      ),
  );

  add(
    "secrets_file_saving",
    {
      summary:
        "New and changed secrets can't be saved. The ones already stored keep working. If the file is locked and nothing is saving, remove the `.lock` folder next to it.",
      title: "Saving the secrets file",
    },
    () =>
      judge("fileWrite", {
        failed: "Saving the secrets file failed",
        working: "The secrets file is saved",
      }),
  );

  add(
    "secrets_rotation",
    {
      summary:
        "A secret couldn't be replaced with a new one. Check which of the two the store holds before trying again.",
      title: "Replacing secrets",
    },
    () =>
      judge("rotation", {
        failed: "Replacing a secret failed",
        working: "Secrets can be replaced",
      }),
  );

  add(
    "secrets_listeners",
    {
      impact: "partial_outage",
      summary:
        "Part of the app wasn't able to switch to a replaced secret and may still use the old one. It passes once that part takes a new value, unsubscribes, or the app restarts.",
      title: "Switching to replaced secrets",
    },
    () => {
      const stale = staleListeners();
      const result = judge("listeners", {
        failed: "Switching to a replaced secret failed",
        working: "Replaced secrets are taken over",
      });
      const observed = { ...result.observed, stale };
      return stale > 0 && result.status === "pass"
        ? verdict(
            "warn",
            `${plural(stale, "part of the app", "parts of the app")} may still use a replaced secret`,
            observed,
          )
        : { ...result, observed };
    },
  );

  add(
    "secrets_audit",
    {
      summary:
        "The app's `audit` hook breaks, so there is no record of who read which secret. Reading them still works.",
      title: "Recording the use of secrets",
    },
    () =>
      atMostWarn(
        judge(
          "audit",
          {
            failed: "Recording the use of a secret failed",
            working: "The use of secrets is recorded",
          },
          { share: warnShare },
        ),
      ),
  );

  add(
    "secrets_grants",
    {
      impact: "partial_outage",
      summary:
        "Which agent may use which credential can't be read or saved, so agents can't use any.",
      title: "Credential grants",
    },
    () =>
      judge("grants", {
        failed: "Reading or saving a credential grant failed",
        working: "Credential grants are read and saved",
      }),
  );

  add(
    "secrets_operations",
    {
      impact: "partial_outage",
      summary:
        "What agents do with a credential fails at the service it belongs to. Each one that failed waits for a person, and so does its grant.",
      title: "Using credentials for agents",
    },
    () =>
      judge("operations", {
        failed: "Using a credential for an agent failed",
        working: "Credentials work for agents",
      }),
  );

  add(
    "secrets_operation_events",
    {
      impact: "partial_outage",
      summary:
        "The app's `emit` breaks. Agents can't use credentials until it works, because every use must be recorded first.",
      title: "Recording what agents do",
    },
    () =>
      judge("events", {
        failed: "Recording what an agent does failed",
        working: "What agents do is recorded",
      }),
  );

  add(
    "secrets_reviews",
    {
      summary:
        "It isn't known whether something an agent did arrived. Its grant can't be used until a person checks and calls `store.review`.",
      title: "Agent actions to review",
    },
    async () => {
      let waiting = deliveriesToReview(now() - abandonedAfterMs);
      if (options.reviews)
        try {
          waiting = (await options.reviews()).length;
        } catch {
          return verdict("warn", "The actions to review can't be read");
        }
      return waiting > 0
        ? verdict(
            "warn",
            `${plural(waiting, "action waits", "actions wait")} for a person`,
            { waiting },
          )
        : verdict("pass", "No action waits for a person", { waiting });
    },
  );

  return checks;
};
