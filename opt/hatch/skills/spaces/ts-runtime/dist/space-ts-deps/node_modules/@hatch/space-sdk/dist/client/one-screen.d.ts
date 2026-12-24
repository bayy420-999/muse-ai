import type { CSSProperties, HTMLAttributes, ReactElement } from "react";
export interface OneScreenProps extends HTMLAttributes<HTMLDivElement> {
    /** Widest the column grows on wide screens. Defaults to 36rem (`max-w-xl`). */
    maxWidth?: CSSProperties["maxWidth"];
}
export interface OneScreenFillProps extends HTMLAttributes<HTMLDivElement> {
    /**
     * Scroll inside the fill when it holds more than fits (a form with several
     * fields, a long list). Leave it off for a card, board or image sized to the
     * space left, so a swiped card is not clipped.
     */
    scroll?: boolean;
}
/**
 * A screen that does its job without scrolling (a card deck, a game with
 * on-screen controls, a keypad, a timer, a quiz, a check-in form).
 *
 * Render it as the page's only content: a header or `Toolbar` goes inside it
 * as its first row. The column ends above the host's bottom bar, so every row
 * of controls in it stays visible and tappable at rest. Put the one part that
 * can shrink in `OneScreen.Fill`; every other direct child (rows of controls,
 * the Space's own bottom tab bar) keeps its height. While a `OneScreen`
 * renders, the page pads its bottom only by the host's bar, and `pb-safe` on
 * the column or inside it adds nothing, because the column already ends above
 * that bar. It still pads an element with a `fixed` or `absolute` class or an
 * inline position, a `<dialog>` or popover, and anything inside one.
 *
 * The component owns the column's height, width and flex layout; use
 * `className` and non-layout `style` values for the rest.
 */
declare function OneScreenRoot({ maxWidth, className, style, ...props }: OneScreenProps): ReactElement;
/** The part of a `OneScreen` that shrinks to the space its rows leave. */
declare function OneScreenFill({ scroll, className, style, ...props }: OneScreenFillProps): ReactElement;
export declare const OneScreen: typeof OneScreenRoot & {
    Fill: typeof OneScreenFill;
};
export {};
//# sourceMappingURL=one-screen.d.ts.map