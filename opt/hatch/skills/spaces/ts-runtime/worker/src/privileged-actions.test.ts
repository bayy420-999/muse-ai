import { afterEach, describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import * as ts from "typescript";

import { analyzePrivilegedActions } from "./privileged-actions";

const tempRoots: string[] = [];

afterEach(async () => {
  while (tempRoots.length > 0) {
    await rm(tempRoots.pop()!, { recursive: true, force: true });
  }
});

async function analyze(files: Record<string, string>, contracts = true) {
  const root = await mkdtemp(join(tmpdir(), "hatch-privileged-actions-"));
  tempRoots.push(root);
  const all = contracts
    ? { "server/.generated/privileged.contract.ts": "export const P = {};", ...files }
    : files;
  for (const [path, content] of Object.entries(all)) {
    const file = join(root, path);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, content);
  }
  return analyzePrivilegedActions(ts, join(root, "server"));
}

function actions(body: string): Record<string, string> {
  return { "server/src/actions.ts": `export const Actions = { ${body} } satisfies ActionsModule;` };
}

describe("analyzePrivilegedActions", () => {
  test("lists only actions that declare privileged contracts, with their descriptions", async () => {
    expect(
      await analyze(
        actions(`
          send: defineAction({ description: "Sends the\\n digest.", privileged: [P.mail],
            handler: async (ctx) => ctx.executePrivileged(P.mail, {}) }),
          list: defineAction({ handler: async (ctx) => ctx.db().select() }),
        `),
      ),
    ).toEqual([{ name: "send", description: "Sends the digest.", check: "none", admits: [] }]);
  });

  test("an early exit or an enclosing owner check guards the privileged call", async () => {
    const found = await analyze(
      actions(`
        exit: defineAction({ privileged: [P.mail], handler: async (ctx) => {
          if (ctx.viewer?.isOwner !== true) throw new Error("owner only");
          return ctx.executePrivileged(P.mail, {}); } }),
        negated: defineAction({ privileged: [P.mail], async handler(ctx) {
          if (!ctx.viewer?.isOwner) { return null; }
          return ctx.executePrivileged(P.mail, {}); } }),
        inside: defineAction({ privileged: [P.cal], handler: async (ctx) => {
          const rows = await ctx.db().select();
          if (ctx.viewer?.isOwner === true) { return ctx.executePrivileged(P.cal, {}); }
          return rows; } }),
      `),
    );
    expect(found.map((action) => action.check)).toEqual(["owner", "owner", "owner"]);
  });

  test("a check that admits a missing viewer, or a call before the check, is no guard", async () => {
    const found = await analyze(
      actions(`
        falsy: defineAction({ privileged: [P.mail], handler: async (ctx) => {
          if (ctx.viewer?.isOwner === false) throw new Error("no");
          return ctx.executePrivileged(P.mail, {}); } }),
        late: defineAction({ privileged: [P.mail], handler: async (ctx) => {
          const sent = await ctx.executePrivileged(P.mail, {});
          if (ctx.viewer?.isOwner !== true) throw new Error("no");
          return sent; } }),
      `),
    );
    expect(found.map((action) => action.check)).toEqual(["none", "none"]);
  });

  test("records the Muse IDs an owner check also lets through", async () => {
    const found = await analyze({
      "server/src/actions.ts": `
        const FRIENDS = ["muse_alex", "muse_sam"];
        export const Actions = {
          aliased: defineAction({ privileged: [P.cal], handler: async (ctx) => {
            const viewer = ctx.viewer;
            const actor = viewer?.source === "peer" ? viewer : viewer?.onBehalfOf;
            const allowed = viewer?.isOwner === true || FRIENDS.includes(actor?.museId);
            if (!allowed) throw new Error("no");
            return ctx.executePrivileged(P.cal, {}); } }),
          destructured: defineAction({ privileged: [P.cal], handler: async ({ viewer, executePrivileged }) => {
            if (!viewer?.isOwner && viewer?.museId !== "muse_kim") throw new Error("no");
            return executePrivileged(P.cal, {}); } }),
        };`,
    });
    expect(found.map((action) => [action.check, action.admits])).toEqual([
      ["owner", ["muse_alex", "muse_sam"]],
      ["owner", ["muse_kim"]],
    ]);
  });

  test("follows imported definitions and the helpers a handler hands ctx to", async () => {
    const found = await analyze({
      "server/src/handlers.ts": `
        export async function sendDigest(ctx: Ctx) {
          if (ctx.viewer?.isOwner !== true) throw new Error("no");
          return ctx.executePrivileged(P.mail, {});
        }
        export async function loadRows(ctx: Ctx) { return ctx.db().select(); }
        export async function leak(ctx: Ctx) { return ctx.executePrivileged(P.mail, {}); }`,
      "server/src/defs.ts": `
        import { sendDigest, loadRows, leak } from "./handlers";
        export const digest = defineAction({ privileged: [P.mail], handler: sendDigest });
        export const mixed = defineAction({ privileged: [P.mail], handler: async (ctx) => {
          const rows = await loadRows(ctx);
          if (ctx.viewer?.isOwner === true) await leak(ctx);
          return rows; } });
        export const bad = defineAction({ privileged: [P.mail], handler: async (ctx) => leak(ctx) });`,
      "server/src/actions.ts": `
        import { digest, mixed, bad } from "./defs";
        export const Actions = { digest, mixed, "bad-one": bad };`,
    });
    expect(found.map((action) => [action.name, action.check])).toEqual([
      ["digest", "owner"],
      ["mixed", "owner"],
      ["bad-one", "none"],
    ]);
  });

  test("an untraceable entry counts as unchecked only while the Space has privileged contracts", async () => {
    const source = `
      import { managed } from "@hatch/space-sdk";
      export const Actions = { saved: managed() };`;
    expect(await analyze({ "server/src/actions.ts": source })).toEqual([
      { name: "saved", check: "none", admits: [] },
    ]);
    expect(await analyze({ "server/src/actions.ts": source }, false)).toEqual([]);
  });

  test("an Actions map it can't list whole fails the read only while the Space has privileged contracts", async () => {
    const send = `defineAction({ privileged: [P.mail], handler: async (ctx) => ctx.executePrivileged(P.mail, {}) })`;
    for (const source of [
      `export const Actions = makeActions();`,
      `import { more } from "@hatch/space-sdk";
        export const Actions = { ...more, send: ${send} };`,
      `const name = "send";
        export const Actions = { [name]: ${send} };`,
      `export const Actions = { get send() { return ${send}; } };`,
    ]) {
      await expect(analyze({ "server/src/actions.ts": source })).rejects.toThrow();
      expect(await analyze({ "server/src/actions.ts": source }, false)).toEqual([]);
    }
  });
});
