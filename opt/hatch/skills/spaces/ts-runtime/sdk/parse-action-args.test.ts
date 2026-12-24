import { describe, expect, test } from "bun:test";
import { z } from "zod";
import { parseActionArgs } from "./src/parse-action-args";

describe("parseActionArgs", () => {
  test("unwraps stringified nested objects and array-element objects", () => {
    const schema = z.object({
      snapshot: z.object({
        version: z.number().int(),
        meta: z.object({ tag: z.string() }),
      }),
      pages: z.array(z.object({ id: z.string() })),
    });

    const parsed = parseActionArgs(schema, {
      snapshot: JSON.stringify({
        version: 3,
        meta: JSON.stringify({ tag: "ok" }),
      }),
      pages: [JSON.stringify({ id: "p1" })],
    });

    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.data).toEqual({
        snapshot: { version: 3, meta: { tag: "ok" } },
        pages: [{ id: "p1" }],
      });
    }
  });

  test("unwraps stringified root args object", () => {
    const schema = z.object({ label: z.string() });
    const parsed = parseActionArgs(schema, JSON.stringify({ label: "root" }));
    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.data).toEqual({ label: "root" });
    }
  });

  test("leaves string fields, string|object unions, and invalid strings untouched", () => {
    const schema = z.object({
      rawJson: z.string(),
      flexible: z.union([z.string(), z.object({ x: z.number() })]),
      strictObj: z.object({ x: z.number() }),
    });

    const ok = parseActionArgs(schema, {
      rawJson: '{"keep":"as-string"}',
      flexible: '{"x":1}',
      strictObj: { x: 2 },
    });
    expect(ok.success).toBe(true);
    if (ok.success) {
      expect(ok.data.rawJson).toBe('{"keep":"as-string"}');
      expect(ok.data.flexible).toBe('{"x":1}');
    }

    const bad = parseActionArgs(schema, {
      rawJson: "ok",
      flexible: "ok",
      strictObj: "/home/hatch/not-json.png",
    });
    expect(bad.success).toBe(false);

    const arrayStr = parseActionArgs(schema, {
      rawJson: "ok",
      flexible: "ok",
      strictObj: "[1,2,3]",
    });
    expect(arrayStr.success).toBe(false);
  });

  test("repairs large arrays, records, and nested collections in linear time without mutating input", () => {
    const schema = z.object({
      items: z.array(z.object({ id: z.number().int() })),
      byKey: z.record(z.string(), z.object({ v: z.number().int() })),
      groups: z.array(z.object({ entries: z.array(z.object({ k: z.string() })) })),
    });

    const items = Array.from({ length: 10000 }, (_, i) => JSON.stringify({ id: i }));
    const byKey: Record<string, string> = {};
    for (let i = 0; i < 2000; i += 1) {
      byKey[`k${i}`] = JSON.stringify({ v: i });
    }
    const groups = Array.from({ length: 500 }, (_, i) => ({
      entries: [JSON.stringify({ k: `e${i}` })],
    }));
    const raw = { items, byKey, groups };

    const started = performance.now();
    const parsed = parseActionArgs(schema, raw);
    const elapsedMs = performance.now() - started;

    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.data.items.length).toBe(10000);
      expect(parsed.data.items[9999]).toEqual({ id: 9999 });
      expect(parsed.data.byKey.k1999).toEqual({ v: 1999 });
      expect(parsed.data.groups[499]).toEqual({ entries: [{ k: "e499" }] });
    }
    expect(typeof raw.items[0]).toBe("string");
    expect(typeof raw.byKey.k0).toBe("string");
    expect(typeof raw.groups[0].entries[0]).toBe("string");
    expect(elapsedMs).toBeLessThan(2000);
  });

  test("refuses to unwrap stringified objects containing $file refs or oversized inline base64 when guarded", () => {
    const schema = z.object({
      image: z.object({
        dataBase64: z.string().optional(),
        mimeType: z.string().optional(),
      }),
    });

    const withFileRef = parseActionArgs(
      schema,
      { image: JSON.stringify({ $file: "~/workspace/photo.png" }) },
      { rejectInlineFileData: true },
    );
    expect(withFileRef.success).toBe(false);

    const largeBase64 = "A".repeat(9000);
    const blockedInline = parseActionArgs(
      schema,
      { image: JSON.stringify({ dataBase64: largeBase64, mimeType: "image/png" }) },
      { rejectInlineFileData: true },
    );
    expect(blockedInline.success).toBe(false);

    const allowedWithoutGuard = parseActionArgs(schema, {
      image: JSON.stringify({ dataBase64: largeBase64, mimeType: "image/png" }),
    });
    expect(allowedWithoutGuard.success).toBe(true);
  });

  test("supports parse-only validators for valid, invalid, and ZodError-throwing inputs", () => {
    const customParseOnly = {
      parse(value: unknown) {
        if (
          typeof value !== "object" ||
          value === null ||
          typeof (value as { id?: unknown }).id !== "string"
        ) {
          throw new Error("id must be a string");
        }
        return { id: (value as { id: string }).id };
      },
    } as unknown as z.ZodType<{ id: string }>;

    const ok = parseActionArgs(customParseOnly, { id: "abc" }, { rejectInlineFileData: true });
    expect(ok.success).toBe(true);
    if (ok.success) {
      expect(ok.data).toEqual({ id: "abc" });
    }

    expect(() =>
      parseActionArgs(customParseOnly, { id: 123 }, { rejectInlineFileData: true }),
    ).toThrow("id must be a string");

    const inner = z.object({
      snapshot: z.object({ version: z.number() }),
    });
    const zodParseOnly = {
      parse(value: unknown, params?: unknown) {
        return inner.parse(value, params as Parameters<typeof inner.parse>[1]);
      },
    } as unknown as typeof inner;

    const repaired = parseActionArgs(
      zodParseOnly,
      { snapshot: JSON.stringify({ version: 7 }) },
      { rejectInlineFileData: true },
    );
    expect(repaired.success).toBe(true);
    if (repaired.success) {
      expect(repaired.data).toEqual({ snapshot: { version: 7 } });
    }

    const invalidZod = parseActionArgs(
      zodParseOnly,
      { snapshot: "not-json" },
      { rejectInlineFileData: true },
    );
    expect(invalidZod.success).toBe(false);

    const blockedFile = parseActionArgs(
      zodParseOnly,
      { snapshot: JSON.stringify({ $file: "~/workspace/a.json" }) },
      { rejectInlineFileData: true },
    );
    expect(blockedFile.success).toBe(false);

    const nonArrayIssues = {
      safeParse() {
        return { success: false, error: { message: "custom failure" } };
      },
    } as unknown as z.ZodType;
    const failed = parseActionArgs(nonArrayIssues, {});
    expect(failed.success).toBe(false);
  });
});
