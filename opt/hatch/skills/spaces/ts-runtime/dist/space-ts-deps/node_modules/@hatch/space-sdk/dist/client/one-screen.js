import { createElement } from "react";
// The viewport minus the host's header, the top inset and the host's bottom
// bar (Muse's tab bar on iPhone, the system navigation bar on Android), so a
// column that starts at the top of the page ends at the top of that bar.
const ONE_SCREEN_HEIGHT = "calc(100dvh - var(--header-height, 0px) - var(--twsa-safe-area-inset-top, 0px) - max(var(--bottom-padding, 0px), var(--twsa-safe-area-inset-bottom, 0px)))";
const ONE_SCREEN_ATTRIBUTE = { "data-hatch-one-screen": "" };
const ONE_SCREEN_FILL_ATTRIBUTE = { "data-hatch-one-screen-fill": "" };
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
function OneScreenRoot({ maxWidth = "36rem", className, style, ...props }) {
    const managedStyle = {
        ...style,
        boxSizing: "border-box",
        display: "flex",
        flexDirection: "column",
        width: "100%",
        maxWidth,
        marginInline: "auto",
        height: ONE_SCREEN_HEIGHT,
        minHeight: 0,
    };
    return createElement("div", {
        ...props,
        ...ONE_SCREEN_ATTRIBUTE,
        className,
        style: managedStyle,
    });
}
/** The part of a `OneScreen` that shrinks to the space its rows leave. */
function OneScreenFill({ scroll = false, className, style, ...props }) {
    const managedStyle = { ...style, flex: "1 1 0%", minHeight: 0 };
    if (scroll) {
        managedStyle.overflowY = "auto";
        managedStyle.overscrollBehavior = "contain";
    }
    return createElement("div", {
        ...props,
        ...ONE_SCREEN_FILL_ATTRIBUTE,
        className,
        style: managedStyle,
    });
}
export const OneScreen = Object.assign(OneScreenRoot, { Fill: OneScreenFill });
