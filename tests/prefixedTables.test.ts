import { expect, test } from "bun:test";
import {
  createPostgresCredentialGrantStore,
  credentialGrantsPostgresSchemaSql,
} from "../src";
import { queryClientOf, withTenantDatabase } from "./tenantDatabase";

const databaseUrl = process.env.DATABASE_URL;
const namespace = { prefix: "app_secrets" };

test.skipIf(!databaseUrl)(
  "an app that may not create schemas keeps its grants under a prefix",
  () =>
    withTenantDatabase(databaseUrl!, async (sql) => {
      const schema = credentialGrantsPostgresSchemaSql(namespace);
      expect(schema).not.toContain("CREATE SCHEMA");
      await sql.unsafe(schema);
      await sql.unsafe(schema);
      const store = createPostgresCredentialGrantStore({
        client: queryClientOf(sql),
        namespace,
      });
      const grant = {
        agentId: "agent",
        allowedOrigins: ["https://example.com"],
        createdAt: 1,
        expiresAt: Date.now() + 60_000,
        grantId: "grant",
        maximumUses: 2,
        organizationId: "organization",
        provider: "example",
        scopes: ["read"],
        secretName: "TOKEN",
        tenantId: "tenant",
        used: 0,
        userId: "user",
      };
      await store.put(grant);
      expect(await store.get("grant")).toEqual(grant);
      expect(await store.revoke("grant")).toBe(true);
    }),
);
