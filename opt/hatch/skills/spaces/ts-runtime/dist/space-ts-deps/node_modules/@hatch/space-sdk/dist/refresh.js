import { sql } from "drizzle-orm";
import { z } from "zod";
const FETCH_TIMEOUT_MS = 90_000;
const EACH_CONCURRENCY = 6;
const BACKGROUND_RUNNING_MAX_MS = 5 * 60_000;
/** How long after its running window a background task still counts as late rather than lost. */
const BACKGROUND_LATE_MAX_MS = 60 * 60_000;
const KEPT_DATA = "The data shown is from the last successful refresh.";
/** The code a shared copy's runtime refuses `ctx.tool` and `ctx.agent` with (worker-runtime.ts). */
const SHARED_COPY_REFUSAL = "shared_artifact_vm_capability_unavailable";
/** Fetches and saves `key`; on failure saves nothing, records it, and throws a sentence for the page. */
export async function refreshData(ctx, key, options) {
    const timeoutMs = options.timeoutMs ?? FETCH_TIMEOUT_MS;
    const before = await readStatus(ctx, key);
    const kept = before?.as_of ? ` ${KEPT_DATA}` : "";
    await markRunning(ctx, key, timeoutMs, null);
    let data;
    try {
        data = await withTimeout(options.fetch, timeoutMs);
    }
    catch (error) {
        if (isSharedCopyRefusal(error))
            throw await restoreStatus(ctx, key, before, error);
        throw await recordFailure(ctx, key, `${couldNotRefresh(options.label)}: ${failureReason(error)}.${kept}`, error);
    }
    if ((options.isEmpty ?? isEmptyData)(data)) {
        throw await recordFailure(ctx, key, `${couldNotRefresh(options.label)}: the source returned no data.${kept}`);
    }
    try {
        await options.save(data);
    }
    catch (error) {
        throw await recordFailure(ctx, key, `${couldNotRefresh(options.label)}: saving the new data failed.`, error);
    }
    return recordSuccess(ctx, key);
}
/** Like {@link refreshData} per item: items that fail keep their stored data, and the rest save. */
export async function refreshEach(ctx, key, options) {
    const timeoutMs = options.timeoutMs ?? FETCH_TIMEOUT_MS;
    const isEmpty = options.isEmpty ?? isEmptyData;
    const before = await readStatus(ctx, key);
    const itemsBefore = await readItemStatuses(ctx, key);
    const deadline = Date.now() + timeoutMs;
    if (!options.onlyItems)
        await markRunning(ctx, key, timeoutMs, null);
    const keyOf = options.itemKey ?? ((item) => String(item));
    let firstError;
    let refusal;
    const results = await mapLimited(options.items, EACH_CONCURRENCY, async (item) => {
        const reason = await (async () => {
            const remaining = deadline - Date.now();
            if (remaining <= 0)
                return failureReason(new RefreshTimeout());
            try {
                const data = await withTimeout((signal) => options.fetch(item, signal), remaining);
                if (isEmpty(data))
                    return "the source returned no data";
                try {
                    await options.save(item, data);
                }
                catch (error) {
                    firstError ??= error;
                    return "saving the new data failed";
                }
                return null;
            }
            catch (error) {
                if (isSharedCopyRefusal(error)) {
                    refusal ??= error;
                    return SKIPPED;
                }
                firstError ??= error;
                return failureReason(error);
            }
        })();
        if (reason === SKIPPED)
            return { item, reason: null };
        await writeItemStatus(ctx, key, keyOf(item), reason === null ? null : `Couldn't refresh: ${reason}.`);
        return { item, reason };
    });
    if (refusal !== undefined)
        throw options.onlyItems ? refusal : await restoreStatus(ctx, key, before, refusal);
    const failed = results.filter((result) => result.reason !== null);
    if (failed.length === 0)
        return options.onlyItems ? refreshStatus(ctx, key) : recordSuccess(ctx, key);
    const reason = failed.every((result) => result.reason === failed[0]?.reason) ? failed[0]?.reason : "some sources failed";
    const kept = failed.some((result) => itemsBefore[keyOf(result.item)]?.asOf)
        ? " The data shown for them is from the last successful refresh."
        : "";
    const message = `Couldn't refresh ${failed.length} of ${options.items.length} ${options.label ?? "items"}: ${reason}.${kept}`;
    if (options.onlyItems)
        throw new Error(message, { cause: firstError });
    throw await recordFailure(ctx, key, message, firstError);
}
/** Starts a background task for `key` and shows the refresh as running until its result arrives. */
export async function startBackgroundRefresh(ctx, key, options) {
    const before = await readStatus(ctx, key);
    const kept = before?.as_of ? ` ${KEPT_DATA}` : "";
    await markRunning(ctx, key, Math.min(options.timeoutMs ?? BACKGROUND_RUNNING_MAX_MS, BACKGROUND_RUNNING_MAX_MS), PENDING_TASK);
    let result;
    let cause;
    try {
        result = await ctx.agent.spawnTask(options.message, { expectsAction: options.expectsAction });
    }
    catch (error) {
        if (isSharedCopyRefusal(error))
            throw await restoreStatus(ctx, key, before, error);
        cause = error;
        result = { ok: false, error: "" };
    }
    if (!result.ok) {
        cause ??= new Error(result.error);
        throw await recordFailure(ctx, key, `${couldNotRefresh(options.label)}: the background task could not start.${kept}`, cause);
    }
    const task = await ctx.agent.status?.(result.taskId).catch(() => undefined);
    if (task !== undefined && task.status !== "queued" && task.status !== "running") {
        // A reused task can deliver its result before this point; settle only a refresh still pending.
        const error = task.status === "completed" && task.returnContractStatus !== "unsatisfied"
            ? (before?.error ?? null)
            : `${couldNotRefresh(options.label)}: the background task ended without a result.${kept}`;
        await settlePendingTask(ctx, key, error);
    }
    return refreshStatus(ctx, key);
}
/** Saves a background task's results; empty results are recorded as a failure and not saved. */
export async function finishBackgroundRefresh(ctx, key, options) {
    const before = await readStatus(ctx, key);
    if ((options.isEmpty ?? isEmptyData)(options.data)) {
        await recordFailure(ctx, key, `${couldNotRefresh(options.label)}: the background task found no data.${before?.as_of ? ` ${KEPT_DATA}` : ""}`);
        return refreshStatus(ctx, key);
    }
    try {
        await options.save(options.data);
    }
    catch {
        await recordFailure(ctx, key, `${couldNotRefresh(options.label)}: saving the new data failed.`);
        return refreshStatus(ctx, key);
    }
    // No page's mutation waits on this action, so tell open pages; only after a success, which
    // moves `asOf`, so a page that refreshes stale data on read doesn't start another task.
    invalidateOpenPages(ctx);
    return recordSuccess(ctx, key);
}
/** The response schema for {@link refreshStatus}'s result: `status: refreshStatusSchema`. */
export const refreshStatusSchema = z.object({
    key: z.string(),
    asOf: z.string().nullable(),
    attemptedAt: z.string().nullable(),
    running: z.boolean(),
    late: z.boolean(),
    runningUntil: z.string().nullable(),
    error: z.string().nullable(),
    items: z.record(z.string(), z.object({ asOf: z.string().nullable(), error: z.string().nullable() })),
});
/** Return this from the action that reads the refreshed data. */
export async function refreshStatus(ctx, key) {
    const row = await readStatus(ctx, key);
    const items = await readItemStatuses(ctx, key);
    if (row === null)
        return { key, asOf: null, attemptedAt: null, running: false, late: false, runningUntil: null, error: null, items };
    const until = row.running_until === null ? null : Date.parse(row.running_until);
    const now = Date.now();
    const running = until !== null && until > now;
    let error = row.error;
    const late = !running && until !== null && error === null && row.task_id !== null && now - until < BACKGROUND_LATE_MAX_MS;
    if (!running && until !== null && error === null) {
        const kept = row.as_of ? ` ${KEPT_DATA}` : "";
        error = late ? `The refresh is taking longer than usual.${kept}` : `The last refresh didn't finish.${kept}`;
    }
    return { key, asOf: row.as_of, attemptedAt: row.attempted_at, running, late, runningUntil: running ? row.running_until : null, error, items };
}
function isEmptyData(data) {
    if (data === null || data === undefined)
        return true;
    if (Array.isArray(data))
        return data.length === 0;
    if (typeof data !== "object" || Object.getPrototypeOf(data) !== Object.prototype)
        return false;
    const values = Object.values(data);
    if (!values.some((value) => value !== null && typeof value === "object"))
        return values.length === 0;
    return values.every((value) => value === 0 || value === "" || value === false || isEmptyData(value));
}
const SKIPPED = Symbol("skipped");
const PENDING_TASK = "pending";
function couldNotRefresh(label) {
    return label ? `Couldn't refresh ${label}` : "Couldn't refresh";
}
function isSharedCopyRefusal(error) {
    return typeof error === "object" && error !== null && error.code === SHARED_COPY_REFUSAL;
}
function invalidateOpenPages(ctx) {
    ctx.invalidateQueries?.();
}
async function mapLimited(items, limit, fn) {
    const results = new Array(items.length);
    let next = 0;
    const worker = async () => {
        while (next < items.length) {
            const index = next++;
            results[index] = await fn(items[index]);
        }
    };
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
    return results;
}
class RefreshTimeout extends Error {
}
async function withTimeout(fetch, timeoutMs) {
    const controller = new AbortController();
    let timer;
    const timedOut = new Promise((_, reject) => {
        timer = setTimeout(() => {
            controller.abort();
            reject(new RefreshTimeout());
        }, timeoutMs);
    });
    try {
        return await Promise.race([fetch(controller.signal), timedOut]);
    }
    finally {
        clearTimeout(timer);
    }
}
function failureReason(error) {
    return error instanceof RefreshTimeout ? "the source took too long to respond" : "the data couldn't be fetched";
}
function markRunning(ctx, key, forMs, taskId) {
    const now = Date.now();
    return writeStatus(ctx, key, {
        attemptedAt: new Date(now).toISOString(),
        runningUntil: new Date(now + forMs).toISOString(),
        error: null,
        taskId,
    });
}
async function recordFailure(ctx, key, message, cause) {
    await writeStatus(ctx, key, { runningUntil: null, error: message, taskId: null });
    return new Error(message, { cause });
}
async function recordSuccess(ctx, key) {
    await writeStatus(ctx, key, { asOf: new Date().toISOString(), runningUntil: null, error: null, taskId: null });
    return refreshStatus(ctx, key);
}
async function writeStatus(ctx, key, update) {
    try {
        const db = ctx.db();
        await db.run(sql `CREATE TABLE IF NOT EXISTS hatch_refresh_status (
      key TEXT PRIMARY KEY NOT NULL, as_of TEXT, attempted_at TEXT, running_until TEXT, error TEXT, task_id TEXT)`);
        await db.run(sql `INSERT INTO hatch_refresh_status (key, as_of, attempted_at, running_until, error, task_id)
      VALUES (${key}, ${update.asOf ?? null}, ${update.attemptedAt ?? null}, ${update.runningUntil}, ${update.error}, ${update.taskId})
      ON CONFLICT(key) DO UPDATE SET
        as_of = COALESCE(excluded.as_of, hatch_refresh_status.as_of),
        attempted_at = COALESCE(excluded.attempted_at, hatch_refresh_status.attempted_at),
        running_until = excluded.running_until,
        error = excluded.error,
        task_id = excluded.task_id`);
    }
    catch { }
}
async function writeItemStatus(ctx, key, item, error) {
    try {
        const db = ctx.db();
        await db.run(sql `CREATE TABLE IF NOT EXISTS hatch_refresh_items (
      key TEXT NOT NULL, item TEXT NOT NULL, as_of TEXT, error TEXT, PRIMARY KEY (key, item))`);
        await db.run(sql `INSERT INTO hatch_refresh_items (key, item, as_of, error)
      VALUES (${key}, ${item}, ${error === null ? new Date().toISOString() : null}, ${error})
      ON CONFLICT(key, item) DO UPDATE SET
        as_of = COALESCE(excluded.as_of, hatch_refresh_items.as_of),
        error = excluded.error`);
    }
    catch { }
}
/** Puts the status row back as it was (a shared copy's refusal is not a failed refresh) and returns `error`. */
async function restoreStatus(ctx, key, before, error) {
    try {
        const db = ctx.db();
        if (before === null) {
            await db.run(sql `DELETE FROM hatch_refresh_status WHERE key = ${key}`);
        }
        else {
            await db.run(sql `UPDATE hatch_refresh_status SET as_of = ${before.as_of}, attempted_at = ${before.attempted_at},
        running_until = ${before.running_until}, error = ${before.error}, task_id = ${before.task_id} WHERE key = ${key}`);
        }
    }
    catch { }
    return error;
}
async function settlePendingTask(ctx, key, error) {
    try {
        await ctx.db().run(sql `UPDATE hatch_refresh_status SET running_until = NULL, error = ${error}, task_id = NULL
      WHERE key = ${key} AND task_id = ${PENDING_TASK}`);
    }
    catch { }
}
async function readItemStatuses(ctx, key) {
    try {
        const rows = await ctx.db().all(sql `SELECT item, as_of, error FROM hatch_refresh_items WHERE key = ${key}`);
        return Object.fromEntries(rows.map((row) => [row.item, { asOf: row.as_of, error: row.error }]));
    }
    catch {
        return {};
    }
}
async function readStatus(ctx, key) {
    try {
        const rows = await ctx.db().all(sql `SELECT as_of, attempted_at, running_until, error, task_id FROM hatch_refresh_status WHERE key = ${key}`);
        return rows[0] ?? null;
    }
    catch {
        return null;
    }
}
