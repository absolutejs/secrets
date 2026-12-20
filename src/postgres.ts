import type {
  CredentialGrant,
  CredentialGrantStore,
  PendingCredentialOperation,
} from "./operations";

export type SecretsSqlResult<Row> = {
  rowCount: number;
  rows: ReadonlyArray<Row>;
};
export type SecretsSqlClient = {
  query: <Row = Record<string, unknown>>(
    sql: string,
    parameters?: ReadonlyArray<unknown>,
  ) => Promise<SecretsSqlResult<Row>>;
};

const namespaceOf = (namespace: string) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(namespace))
    throw new Error("Secrets PostgreSQL namespace must be a simple identifier");
  return namespace;
};

import { grantStore, type State } from "./grantStore";
export const credentialGrantsPostgresSchemaSql = (namespace = "secrets") => {
  const ns = namespaceOf(namespace);
  return `CREATE SCHEMA IF NOT EXISTS ${ns};
 CREATE TABLE IF NOT EXISTS ${ns}.credential_grants_v2 (
 grant_id text PRIMARY KEY, revision bigint NOT NULL CHECK(revision >= 0), data jsonb NOT NULL,
 CHECK (data->'grant'->>'grantId'=grant_id),CHECK ((data->>'revision')::bigint=revision)
 );
 CREATE TABLE IF NOT EXISTS ${ns}.pending_operations_v2 (
 action_id text PRIMARY KEY, grant_id text NOT NULL REFERENCES ${ns}.credential_grants_v2(grant_id), data jsonb NOT NULL
 );`;
};
export const createPostgresCredentialGrantStore = ({
  client,
  namespace = "secrets",
}: {
  client: SecretsSqlClient;
  namespace?: string;
}): CredentialGrantStore => {
  const ns = namespaceOf(namespace);
  const grants = ns + ".credential_grants_v2",
    pending = ns + ".pending_operations_v2";
  return grantStore({
    insert: async (state) => {
      const result = await client.query(
        `INSERT INTO ${grants}(grant_id,revision,data) VALUES($1,0,$2::jsonb) ON CONFLICT DO NOTHING`,
        [state.grant.grantId, JSON.stringify(state)],
      );
      if (result.rowCount !== 1) throw Error("Grant ID already used");
    },
    read: async (id) =>
      (
        await client.query<{ data: State }>(
          `SELECT data FROM ${grants} WHERE grant_id=$1`,
          [id],
        )
      ).rows[0]?.data,
    replace: async (id, rev, state) =>
      (
        await client.query(
          `UPDATE ${grants} SET revision=revision+1,data=$3::jsonb WHERE grant_id=$1 AND revision=$2`,
          [id, rev, JSON.stringify(state)],
        )
      ).rowCount === 1,
    getPending: async (id) =>
      (
        await client.query<{ data: PendingCredentialOperation }>(
          `SELECT data FROM ${pending} WHERE action_id=$1`,
          [id],
        )
      ).rows[0]?.data,
    putPending: async (p) => {
      await client.query(
        `INSERT INTO ${pending}(action_id,grant_id,data) VALUES($1,$2,$3::jsonb) ON CONFLICT DO NOTHING`,
        [p.actionId, p.input.grantId, JSON.stringify(p)],
      );
    },
  });
};
