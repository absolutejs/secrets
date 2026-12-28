import { SQL } from "bun";

/** A database as a published app gets one: its role owns one schema, which
 *  its connection uses, and may not create another. */
export const withTenantDatabase = async (
  adminUrl: string,
  work: (sql: SQL, schema: string) => Promise<void>,
) => {
  const name = `tenant_${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;
  const admin = new SQL(adminUrl, { max: 1 });
  await admin.unsafe(`CREATE ROLE ${name} LOGIN PASSWORD '${name}'`);
  await admin.unsafe(`CREATE SCHEMA ${name} AUTHORIZATION ${name}`);
  await admin.unsafe(`ALTER ROLE ${name} SET search_path = ${name}, public`);
  const url = new URL(adminUrl);
  url.username = name;
  url.password = name;
  const tenant = new SQL(url.toString(), { max: 4 });
  try {
    await work(tenant, name);
  } finally {
    await tenant.close();
    await admin.unsafe(`DROP SCHEMA ${name} CASCADE`);
    await admin.unsafe(`DROP ROLE ${name}`);
    await admin.close();
  }
};

/** A node-postgres style client over Bun's. Bun encodes a string sent as
 *  jsonb once more, so those go as text, the way node-postgres sends them. */
export const queryClientOf = (sql: SQL) => ({
  query: async <Row = Record<string, unknown>>(
    text: string,
    values: readonly unknown[] = [],
  ) => {
    const rows = await sql.unsafe(
      text.replaceAll(/(\$\d+)::jsonb/g, "$1::text::jsonb"),
      [...values],
    );
    return {
      rowCount: Number(rows.count ?? rows.length),
      rows: [...rows] as Row[],
    };
  },
});
