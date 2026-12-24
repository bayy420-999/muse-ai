#!/usr/bin/env bun

import { dirname, join, relative, resolve } from "node:path";
import { stat } from "node:fs/promises";

import { analyzePrivilegedActions, type PrivilegedAction } from "./privileged-actions";
import {
  analyzeServerActionsShape,
  checkServerActionGraphAsync,
} from "./validate-server-actions";
import { loadTypeScript } from "./validate-input-limits";

function arg(name: string): string | undefined {
  const flag = `--${name}=`;
  for (const raw of process.argv.slice(2)) {
    if (raw.startsWith(flag)) {
      return raw.slice(flag.length);
    }
  }
  return undefined;
}

const serverDir = arg("server-dir");
if (!serverDir) {
  process.stderr.write(
    "usage: validate-server-actions.js --server-dir=<path> [--privileged-actions]\n",
  );
  process.exit(2);
}
/** Whether to read the Space's privileged actions, which only a build with Muse Network asks for. */
const readsPrivilegedActions = process.argv.slice(2).includes("--privileged-actions");

async function main(): Promise<number> {
  try {
    const dirStat = await stat(serverDir!).catch(() => null);
    if (!dirStat || !dirStat.isDirectory()) {
      process.stdout.write(
        JSON.stringify({
          ok: true,
          files: 0,
          clientOnly: true,
          hasServerActions: false,
          privilegedActions: [],
        }) + "\n",
      );
      return 0;
    }
    const violation = await checkServerActionGraphAsync(serverDir!);
    if (violation !== null) {
      process.stderr.write(
        `${relative(serverDir!, violation.filePath)}: ${violation.reason}\n`,
      );
      return 1;
    }

    // Classify the artifact as client-only (inert, zero-action) or
    // server-backed. The result is daemon-owned downstream: the build pipeline
    // reads it from stdout and persists `has_server_actions`, which gates the
    // local action worker and Cloudflare sharing.
    const actionsSource = await Bun.file(join(serverDir!, "src", "actions.ts"))
      .text()
      .catch(() => "");
    const shape = analyzeServerActionsShape(actionsSource);

    // A client-only artifact has no server surface at all, so it must not ship
    // a privileged implementation. Reject rather than silently ignore it.
    if (shape.clientOnly) {
      const privilegedStat = await stat(
        join(serverDir!, "src", "privileged.ts"),
      ).catch(() => null);
      if (privilegedStat?.isFile()) {
        process.stderr.write(
          "client-only web artifact (no server actions) must not include " +
            "server/src/privileged.ts; remove it, or add a server action to " +
            "make this a server-backed artifact.\n",
        );
        return 1;
      }
    }

    const privilegedActions = !readsPrivilegedActions
      ? null
      : shape.clientOnly
        ? []
        : readPrivilegedActions(serverDir!);
    process.stdout.write(
      JSON.stringify({
        ok: true,
        clientOnly: shape.clientOnly,
        hasServerActions: !shape.clientOnly,
        ...(privilegedActions !== null ? { privilegedActions } : {}),
      }) + "\n",
    );
    return 0;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`validate-server-actions fatal: ${message}\n`);
    return 2;
  }
}

/**
 * The Space's privileged actions, read with its own TypeScript, or `null`
 * when they can't be read, which leaves the build without a record of them.
 */
function readPrivilegedActions(serverDir: string): PrivilegedAction[] | null {
  const ts = loadTypeScript(dirname(resolve(serverDir)));
  if (ts === null) {
    return null;
  }
  try {
    return analyzePrivilegedActions(ts, serverDir);
  } catch (err) {
    process.stderr.write(
      `validate-server-actions: privileged actions unread: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    return null;
  }
}

main().then(
  (code) => process.exit(code),
  (err) => {
    process.stderr.write(`validate-server-actions fatal: ${String(err)}\n`);
    process.exit(2);
  },
);
