import { type CSSProperties, type ReactElement } from "react";
export interface MapViewerPlace {
    /** Display label, rendered beside the pin when it survives collision. */
    label: string;
    lat: number;
    lng: number;
}
export interface MapViewerProps {
    /** Pins. Omit or pass none for an empty map. */
    places?: MapViewerPlace[];
    /** Data overlays, passed through to the map control's `overlays`. */
    overlays?: unknown[];
    baseStyle?: "light" | "dark" | "grayscale";
    /** Fixed camera. Omit to frame the places; with no places the map shows the world. */
    center?: {
        lat: number;
        lng: number;
    };
    zoom?: number;
    /** Custom pin content. Escape any source text inserted as HTML. */
    marker?: (place: MapViewerPlace, index: number, selected: boolean) => string | HTMLElement;
    /**
     * Hover text for the features under the cursor. Plain text only: the map
     * control renders it with its own copy of React, so a component, and above
     * all one that uses hooks, would fail there.
     */
    tooltip?: (feature: unknown) => string;
    /**
     * Called with a clicked pin's index into `places`, or `null` for a click off
     * the pins. Without it, `selectedIndex` alone decides which pin is
     * highlighted, and clicks on the map do not change it.
     */
    onSelectPlace?: (index: number | null) => void;
    /** The pin to highlight, matching a selected row; `null` clears it. */
    selectedIndex?: number | null;
    /** Shows the page's replacement when the map cannot run: the stored static map and place list, or a table. */
    onUnavailable: () => void;
    /**
     * Size the map itself here, not only a wrapper around it: a map with no
     * resolved height draws nothing, and `onUnavailable` does not run.
     */
    className?: string;
    style?: CSSProperties;
}
/**
 * Render an interactive Meta map inside a generated Muse web artifact.
 *
 * Render it where the map belongs, from the page's first render: it mounts
 * the map from its own container, so it appears whenever the component
 * renders, and with no places it shows an empty map rather than nothing.
 * Do not mount the map yourself from a page-level effect, which runs before a
 * loading screen's container exists and does not run again until the data
 * changes. The component includes the map control and its stylesheet.
 * Changing a place's `label`, `lat` or `lng`, or `overlays`, `baseStyle`,
 * `center` or `zoom`, redraws it; other fields on the places and new callback
 * functions do not.
 */
export declare function MapViewer(props: MapViewerProps): ReactElement;
//# sourceMappingURL=map.d.ts.map