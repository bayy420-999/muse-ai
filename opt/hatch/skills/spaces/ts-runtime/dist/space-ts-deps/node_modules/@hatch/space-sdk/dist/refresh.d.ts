import { z } from "zod";
import type { PortableCtx } from "./server-contract";
export interface RefreshStatus {
    readonly key: string;
    /** When a refresh last saved data (ISO 8601), or null. */
    readonly asOf: string | null;
    readonly attemptedAt: string | null;
    readonly running: boolean;
    /** A background refresh ran past its time limit without a result; it may still finish. */
    readonly late: boolean;
    /** When the page should stop showing the refresh as running (ISO 8601), or null. */
    readonly runningUntil: string | null;
    /** Why the last refresh failed, as a sentence to show next to the stored data, or null. */
    readonly error: string | null;
    /**
     * Per item of a {@link refreshEach}, by item key: when it last fetched (null if it never has)
     * and why its last fetch failed. An item missing here or with a null `asOf` was never fetched,
     * so show it as not checked yet, never as "none".
     */
    readonly items: Readonly<Record<string, ItemStatus>>;
}
export interface ItemStatus {
    readonly asOf: string | null;
    readonly error: string | null;
}
interface CommonOptions<T> {
    /** Default 90 s; for {@link refreshEach}, for the whole run. */
    readonly timeoutMs?: number;
    /**
     * Default: null, an empty array or object, or an object that holds a list or object and whose
     * fields are all empty, zero, blank or false (a wrapped empty answer such as
     * `{ results: [], total: 0 }`) counts as no data.
     */
    readonly isEmpty?: (data: T) => boolean;
    /** What is refreshed in the failure sentence, such as "prices". Default: none. */
    readonly label?: string;
}
export interface RefreshDataOptions<T> extends CommonOptions<T> {
    readonly fetch: (signal: AbortSignal) => Promise<T>;
    /** Runs only after `fetch` returned data; put deletes here. */
    readonly save: (data: T) => Promise<void>;
}
/** The item's key in `status.items`, such as its ticker; required for object items. Default: the item. */
type ItemKeyOption<I> = [I] extends [string | number] ? {
    readonly itemKey?: (item: I) => string;
} : {
    readonly itemKey: (item: I) => string;
};
export type RefreshEachOptions<I, T> = CommonOptions<T> & ItemKeyOption<I> & {
    readonly items: readonly I[];
    readonly fetch: (item: I, signal: AbortSignal) => Promise<T>;
    /** Runs only for an item whose fetch returned data. */
    readonly save: (item: I, data: T) => Promise<void>;
    /** Refresh only these items, such as one just added: each item's own status is recorded, and
     *  the page's status (its time and failure) is left alone. */
    readonly onlyItems?: boolean;
};
export interface BackgroundRefreshOptions {
    readonly message: string;
    /** The action the task calls with its results; it calls {@link finishBackgroundRefresh}. */
    readonly expectsAction: string;
    /** How long the page shows the refresh as running, at most (and by default) 5 minutes. */
    readonly timeoutMs?: number;
    readonly label?: string;
}
export interface FinishBackgroundRefreshOptions<T> extends Omit<CommonOptions<T>, "timeoutMs"> {
    readonly data: T;
    readonly save: (data: T) => Promise<void>;
}
type TaskResult = {
    ok: true;
    taskId: string;
} | {
    ok: false;
    error: string;
};
type BackgroundCtx = PortableCtx & {
    readonly agent: {
        spawnTask(message: string, options?: {
            expectsAction?: string;
        }): Promise<TaskResult>;
        status?(taskId: string): Promise<{
            status: string;
            returnContractStatus?: string;
        }>;
    };
};
/** Fetches and saves `key`; on failure saves nothing, records it, and throws a sentence for the page. */
export declare function refreshData<T>(ctx: PortableCtx, key: string, options: RefreshDataOptions<T>): Promise<RefreshStatus>;
/** Like {@link refreshData} per item: items that fail keep their stored data, and the rest save. */
export declare function refreshEach<I, T>(ctx: PortableCtx, key: string, options: RefreshEachOptions<I, T>): Promise<RefreshStatus>;
/** Starts a background task for `key` and shows the refresh as running until its result arrives. */
export declare function startBackgroundRefresh(ctx: BackgroundCtx, key: string, options: BackgroundRefreshOptions): Promise<RefreshStatus>;
/** Saves a background task's results; empty results are recorded as a failure and not saved. */
export declare function finishBackgroundRefresh<T>(ctx: PortableCtx, key: string, options: FinishBackgroundRefreshOptions<T>): Promise<RefreshStatus>;
/** The response schema for {@link refreshStatus}'s result: `status: refreshStatusSchema`. */
export declare const refreshStatusSchema: z.ZodObject<{
    key: z.ZodString;
    asOf: z.ZodNullable<z.ZodString>;
    attemptedAt: z.ZodNullable<z.ZodString>;
    running: z.ZodBoolean;
    late: z.ZodBoolean;
    runningUntil: z.ZodNullable<z.ZodString>;
    error: z.ZodNullable<z.ZodString>;
    items: z.ZodRecord<z.ZodString, z.ZodObject<{
        asOf: z.ZodNullable<z.ZodString>;
        error: z.ZodNullable<z.ZodString>;
    }, z.core.$strip>>;
}, z.core.$strip>;
/** Return this from the action that reads the refreshed data. */
export declare function refreshStatus(ctx: PortableCtx, key: string): Promise<RefreshStatus>;
export {};
//# sourceMappingURL=refresh.d.ts.map