import type { RefreshStatus } from "../refresh";
export interface RefreshStatusLineProps {
    /** What the read action returned from `refreshStatus(ctx, key)`. */
    status: RefreshStatus | null | undefined;
    /**
     * The page's refresh mutation; the line shows it running and shows its error when it fails,
     * until the stored status records a later refresh.
     */
    mutation?: {
        isPending: boolean;
        error: unknown;
    };
    className?: string;
    /** Wording in the Space's language; `failed` replaces the helpers' English failure sentence, and
     *  `{time}` in `updated` or `lastUpdated` places the time. */
    text?: Partial<RefreshStatusText>;
    /** The Space's language for dates, such as "es". Default: the browser's. */
    locale?: string;
}
export interface RefreshStatusText {
    refreshing: string;
    updated: string;
    lastUpdated: string;
    failed: string;
    slow: string;
}
/**
 * One line saying where a refresh stands: "Refreshing…", the last failure next to when the
 * stored data was last updated, or "Updated <time>". Renders nothing before the first refresh.
 */
export declare function RefreshStatusLine({ status, mutation, className, text, locale }: RefreshStatusLineProps): import("react").DetailedReactHTMLElement<{
    className: string | undefined;
}, HTMLElement> | null;
//# sourceMappingURL=refresh-status.d.ts.map