import { Box } from "@mantine/core";
import type { SidebarWidthState } from "./useSidebarWidth";
import classes from "./SidebarResizeHandle.module.css";

type SidebarResizeHandleProps = SidebarWidthState;

/**
 * Thin drag handle on the navbar's inner edge. Desktop only: Mantine's
 * `visibleFrom="sm"` hides it in the mobile overlay. All rules live in
 * `useSidebarWidth`; this component only maps them onto an ARIA separator.
 */
export function SidebarResizeHandle({
  width,
  minWidth,
  maxWidth,
  isDragging,
  reset,
  onKeyDown,
  onPointerDown,
  onPointerMove,
  onPointerUp,
  onPointerCancel,
}: SidebarResizeHandleProps) {
  return (
    <Box
      visibleFrom="sm"
      role="separator"
      aria-orientation="vertical"
      aria-label="Resize sidebar"
      aria-valuenow={width}
      aria-valuemin={minWidth}
      aria-valuemax={maxWidth}
      tabIndex={0}
      className={classes.handle}
      data-dragging={isDragging || undefined}
      onKeyDown={onKeyDown}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerCancel}
      onLostPointerCapture={onPointerCancel}
      onDoubleClick={reset}
    />
  );
}
