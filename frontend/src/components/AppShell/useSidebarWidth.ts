import { useCallback, useEffect, useRef, useState } from "react";
import type { KeyboardEvent, PointerEvent } from "react";
import { storageKey } from "@/app/basePath";

export const SIDEBAR_DEFAULT_WIDTH = 260;
export const SIDEBAR_MIN_WIDTH = 200;
export const SIDEBAR_MAX_WIDTH = 480;
export const SIDEBAR_COLLAPSED_WIDTH = 60;
/** Keyboard step for ArrowLeft / ArrowRight on the resize handle. */
export const SIDEBAR_WIDTH_STEP = 16;
/** The sidebar never takes more than this share of the viewport. */
const MAX_VIEWPORT_SHARE = 0.5;

function widthKey(): string {
  // Resolved per call so the key always follows the base-path helper.
  return storageKey("sidebar:width");
}

function currentViewportWidth(): number {
  return typeof window === "undefined"
    ? Number.POSITIVE_INFINITY
    : window.innerWidth;
}

/** Upper bound for the given viewport: 480 px or half the viewport, never below the minimum. */
export function sidebarMaxWidth(viewportWidth: number): number {
  const byViewport = Math.floor(viewportWidth * MAX_VIEWPORT_SHARE);
  return Math.max(SIDEBAR_MIN_WIDTH, Math.min(SIDEBAR_MAX_WIDTH, byViewport));
}

export function clampSidebarWidth(
  value: number,
  viewportWidth: number,
): number {
  if (!Number.isFinite(value)) return SIDEBAR_DEFAULT_WIDTH;
  const max = sidebarMaxWidth(viewportWidth);
  return Math.min(max, Math.max(SIDEBAR_MIN_WIDTH, Math.round(value)));
}

/**
 * Reads the persisted width. Anything that is not a plain number falls back
 * to the default and the broken entry is dropped; numbers are clamped to the
 * absolute range (the viewport bound is applied at render time).
 */
export function readStoredSidebarWidth(): number {
  if (typeof window === "undefined") return SIDEBAR_DEFAULT_WIDTH;
  const raw = localStorage.getItem(widthKey());
  if (raw === null) return SIDEBAR_DEFAULT_WIDTH;
  const parsed = raw.trim() === "" ? Number.NaN : Number(raw);
  if (!Number.isFinite(parsed)) {
    localStorage.removeItem(widthKey());
    return SIDEBAR_DEFAULT_WIDTH;
  }
  return clampSidebarWidth(parsed, Number.POSITIVE_INFINITY);
}

function persist(width: number) {
  try {
    localStorage.setItem(widthKey(), String(width));
  } catch {
    // Storage may be full or disabled; the width still applies for this session.
  }
}

export interface SidebarWidthState {
  /** Effective expanded width, already clamped to the current viewport. */
  width: number;
  minWidth: number;
  maxWidth: number;
  isDragging: boolean;
  reset: () => void;
  onKeyDown: (event: KeyboardEvent<HTMLElement>) => void;
  onPointerDown: (event: PointerEvent<HTMLElement>) => void;
  onPointerMove: (event: PointerEvent<HTMLElement>) => void;
  onPointerUp: (event: PointerEvent<HTMLElement>) => void;
  /** pointercancel / lostpointercapture: coordinates are unreliable, keep the last drag width. */
  onPointerCancel: (event: PointerEvent<HTMLElement>) => void;
}

/**
 * Owns the resizable sidebar width: clamping, persistence, keyboard and
 * pointer-drag rules. The layout only reads `width` and wires the handlers
 * onto the resize handle.
 */
export function useSidebarWidth(): SidebarWidthState {
  const [preferred, setPreferred] = useState<number>(readStoredSidebarWidth);
  const [viewportWidth, setViewportWidth] =
    useState<number>(currentViewportWidth);
  const [isDragging, setIsDragging] = useState(false);
  const drag = useRef<{
    startX: number;
    startWidth: number;
    pointerId: number;
    lastWidth: number;
  } | null>(null);
  const frame = useRef<number | null>(null);

  useEffect(() => {
    const onResize = () => setViewportWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(
    () => () => {
      if (frame.current !== null) cancelAnimationFrame(frame.current);
    },
    [],
  );

  const width = clampSidebarWidth(preferred, viewportWidth);
  const maxWidth = sidebarMaxWidth(viewportWidth);

  const apply = useCallback(
    (next: number) => {
      const clamped = clampSidebarWidth(next, viewportWidth);
      setPreferred(clamped);
      persist(clamped);
    },
    [viewportWidth],
  );

  const reset = useCallback(() => apply(SIDEBAR_DEFAULT_WIDTH), [apply]);

  const onKeyDown = useCallback(
    (event: KeyboardEvent<HTMLElement>) => {
      let next: number | null = null;
      switch (event.key) {
        case "ArrowLeft":
          next = width - SIDEBAR_WIDTH_STEP;
          break;
        case "ArrowRight":
          next = width + SIDEBAR_WIDTH_STEP;
          break;
        case "Home":
          next = SIDEBAR_MIN_WIDTH;
          break;
        case "End":
          next = maxWidth;
          break;
        case "Enter":
          next = SIDEBAR_DEFAULT_WIDTH;
          break;
        default:
          return;
      }
      event.preventDefault();
      apply(next);
    },
    [apply, maxWidth, width],
  );

  const onPointerDown = useCallback(
    (event: PointerEvent<HTMLElement>) => {
      if (event.button !== 0 || !event.isPrimary) return;
      // Prevents text selection and the compatibility mouse events that
      // would start one; the handle keeps the pointer via capture.
      event.preventDefault();
      event.currentTarget.setPointerCapture?.(event.pointerId);
      drag.current = {
        startX: event.clientX,
        startWidth: width,
        pointerId: event.pointerId,
        lastWidth: width,
      };
      setIsDragging(true);
    },
    [width],
  );

  const onPointerMove = useCallback(
    (event: PointerEvent<HTMLElement>) => {
      const state = drag.current;
      if (!state || event.pointerId !== state.pointerId) return;
      const next = clampSidebarWidth(
        state.startWidth + (event.clientX - state.startX),
        viewportWidth,
      );
      state.lastWidth = next;
      // At most one layout update per frame keeps the main area smooth.
      if (frame.current !== null) cancelAnimationFrame(frame.current);
      frame.current = requestAnimationFrame(() => {
        frame.current = null;
        setPreferred(next);
      });
    },
    [viewportWidth],
  );

  const finishDrag = useCallback(
    (
      event: PointerEvent<HTMLElement>,
      finalWidth: (state: {
        startX: number;
        startWidth: number;
        lastWidth: number;
      }) => number,
    ) => {
      const state = drag.current;
      if (!state || event.pointerId !== state.pointerId) return;
      drag.current = null;
      if (frame.current !== null) {
        cancelAnimationFrame(frame.current);
        frame.current = null;
      }
      if (event.currentTarget.hasPointerCapture?.(event.pointerId)) {
        event.currentTarget.releasePointerCapture(event.pointerId);
      }
      setIsDragging(false);
      // Persist the final position once instead of on every move.
      apply(finalWidth(state));
    },
    [apply],
  );

  const onPointerUp = useCallback(
    (event: PointerEvent<HTMLElement>) =>
      finishDrag(
        event,
        (state) => state.startWidth + (event.clientX - state.startX),
      ),
    [finishDrag],
  );

  // A cancelled or lost pointer may report clientX 0; use the last width seen during the drag.
  const onPointerCancel = useCallback(
    (event: PointerEvent<HTMLElement>) =>
      finishDrag(event, (state) => state.lastWidth),
    [finishDrag],
  );

  return {
    width,
    minWidth: SIDEBAR_MIN_WIDTH,
    maxWidth,
    isDragging,
    reset,
    onKeyDown,
    onPointerDown,
    onPointerMove,
    onPointerUp,
    onPointerCancel,
  };
}
