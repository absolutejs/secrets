import { describe, expect, test } from "bun:test";
import {
  createPostgresCredentialGrantStore,
  credentialGrantsPostgresSchemaSql,
  type SecretsSqlClient,
} from "../src/agent";

describe("PostgreSQL credential grants", () => {
  test("rejects unsafe schema identifiers", () => {
    expect(credentialGrantsPostgresSchemaSql()).toContain(
      "secrets.credential_grants",
    );
    expect(() => credentialGrantsPostgresSchemaSql("bad;drop")).toThrow(
      "simple identifier",
    );
  });
});
