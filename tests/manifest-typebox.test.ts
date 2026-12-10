import { describe, expect, test } from "bun:test";
import { Type } from "typebox";
import { Value } from "typebox/value";
import { manifest } from "../src/manifest";

describe("manifest schemas are typebox 1.x", () => {
  test("settings is a typebox 1.x object schema", () => {
    expect(Type.IsObject(manifest.settings)).toBe(true);
  });

  test("every tool input is a typebox 1.x object or union schema", () => {
    const tools = manifest.tools ?? {};
    expect(Object.keys(tools).length).toBeGreaterThan(0);
    for (const [name, tool] of Object.entries(tools)) {
      const recognised = Type.IsObject(tool.input) || Type.IsUnion(tool.input);
      expect({ name, recognised }).toEqual({ name, recognised: true });
    }
  });

  test("implementation settings are typebox 1.x and apply their defaults", () => {
    const implementations = manifest.implements ?? [];
    expect(implementations.length).toBeGreaterThan(0);
    for (const implementation of implementations) {
      expect({
        factory: implementation.factory,
        recognised: Type.IsObject(implementation.settings),
      }).toEqual({ factory: implementation.factory, recognised: true });
    }
    const encryptedFile = implementations.find(
      (implementation) => implementation.factory === "encryptedFileAdapter",
    );
    expect(encryptedFile).toBeDefined();
    const encryptedSettings = encryptedFile?.settings;
    expect(encryptedSettings).toBeDefined();
    if (encryptedSettings === undefined) return;
    expect(Value.Default(encryptedSettings, {})).toEqual({
      path: "./var/secrets.enc.json",
    });
  });
});
