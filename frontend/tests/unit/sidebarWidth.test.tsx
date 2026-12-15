import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, renderHook, screen } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { MemoryRouter } from "react-router-dom";
import {
  SIDEBAR_DEFAULT_WIDTH,
  SIDEBAR_MAX_WIDTH,
  SIDEBAR_MIN_WIDTH,
  clampSidebarWidth,
  readStoredSidebarWidth,
  sidebarMaxWidth,
  useSidebarWidth,
} from "@/components/AppShell/useSidebarWidth";
import { AppShellLayout } from "@/components/AppShell/AppShellLayout";

// The header pulls in auth/app-info queries; it is irrelevant to the sidebar.
vi.mock("@/components/AppShell/AppHeader", () => ({
  AppHeader: () => null,
}));

const KEY = "sidebar:width"; // storageKey() without a base path
const COLLAPSED_KEY = "sidebar:collapsed";

function setViewport(width: number) {
  Object.defineProperty(window, "innerWidth", { configurable: true, writable: true, value: width });
}

function renderLayout(props: Partial<Parameters<typeof AppShellLayout>[0]> = {}) {
  return render(
    <MantineProvider>
      <MemoryRouter>
        <AppShellLayout navbar={<div>nav</div>} {...props}>
          <div>main</div>
        </AppShellLayout>
      </MemoryRouter>
    </MantineProvider>,
  );
}

beforeEach(() => {
  setViewport(1440);
});

afterEach(() => {
  localStorage.clear();
});

describe("sidebar width rules", () => {
  it("clamps to 200..480 and to half the viewport", () => {
    expect(clampSidebarWidth(100, 1440)).toBe(SIDEBAR_MIN_WIDTH);
    expect(clampSidebarWidth(900, 1440)).toBe(SIDEBAR_MAX_WIDTH);
    expect(clampSidebarWidth(450, 800)).toBe(400);
    expect(clampSidebarWidth(Number.NaN, 1440)).toBe(SIDEBAR_DEFAULT_WIDTH);
    // A tiny viewport never pushes the bound below the minimum.
    expect(sidebarMaxWidth(300)).toBe(SIDEBAR_MIN_WIDTH);
  });

  it("repairs invalid stored values", () => {
    localStorage.setItem(KEY, "wide");
    expect(readStoredSidebarWidth()).toBe(SIDEBAR_DEFAULT_WIDTH);
    expect(localStorage.getItem(KEY)).toBeNull();

    localStorage.setItem(KEY, "");
    expect(readStoredSidebarWidth()).toBe(SIDEBAR_DEFAULT_WIDTH);

    localStorage.setItem(KEY, "9999");
    expect(readStoredSidebarWidth()).toBe(SIDEBAR_MAX_WIDTH);
    localStorage.setItem(KEY, "-5");
    expect(readStoredSidebarWidth()).toBe(SIDEBAR_MIN_WIDTH);
  });
});

describe("useSidebarWidth", () => {
  it("defaults to 260 px", () => {
    const { result } = renderHook(() => useSidebarWidth());
    expect(result.current.width).toBe(260);
    expect(result.current.minWidth).toBe(200);
    expect(result.current.maxWidth).toBe(480);
  });

  it("restores a stored width", () => {
    localStorage.setItem(KEY, "333");
    const { result } = renderHook(() => useSidebarWidth());
    expect(result.current.width).toBe(333);
  });

  it("clamps the effective width when the window shrinks", () => {
    localStorage.setItem(KEY, "450");
    const { result } = renderHook(() => useSidebarWidth());
    expect(result.current.width).toBe(450);
    act(() => {
      setViewport(800);
      window.dispatchEvent(new Event("resize"));
    });
    expect(result.current.width).toBe(400);
    expect(result.current.maxWidth).toBe(400);
  });
});

describe("SidebarResizeHandle in AppShellLayout", () => {
  it("exposes an accessible separator with the current range", () => {
    renderLayout();
    const handle = screen.getByRole("separator", { name: "Resize sidebar" });
    expect(handle).toHaveAttribute("aria-orientation", "vertical");
    expect(handle).toHaveAttribute("aria-valuenow", "260");
    expect(handle).toHaveAttribute("aria-valuemin", "200");
    expect(handle).toHaveAttribute("aria-valuemax", "480");
    expect(handle).toHaveAttribute("tabindex", "0");
  });

  it("steps with arrows, jumps with Home/End and resets with Enter", () => {
    renderLayout();
    const handle = screen.getByRole("separator", { name: "Resize sidebar" });

    fireEvent.keyDown(handle, { key: "ArrowRight" });
    expect(handle).toHaveAttribute("aria-valuenow", "276");
    expect(localStorage.getItem(KEY)).toBe("276");

    fireEvent.keyDown(handle, { key: "ArrowLeft" });
    fireEvent.keyDown(handle, { key: "ArrowLeft" });
    expect(handle).toHaveAttribute("aria-valuenow", "244");

    fireEvent.keyDown(handle, { key: "End" });
    expect(handle).toHaveAttribute("aria-valuenow", "480");
    fireEvent.keyDown(handle, { key: "ArrowRight" });
    expect(handle).toHaveAttribute("aria-valuenow", "480");

    fireEvent.keyDown(handle, { key: "Home" });
    expect(handle).toHaveAttribute("aria-valuenow", "200");
    fireEvent.keyDown(handle, { key: "ArrowLeft" });
    expect(handle).toHaveAttribute("aria-valuenow", "200");

    fireEvent.keyDown(handle, { key: "Enter" });
    expect(handle).toHaveAttribute("aria-valuenow", "260");
    expect(localStorage.getItem(KEY)).toBe("260");
  });

  it("resets to 260 px on double-click", () => {
    localStorage.setItem(KEY, "400");
    renderLayout();
    const handle = screen.getByRole("separator", { name: "Resize sidebar" });
    expect(handle).toHaveAttribute("aria-valuenow", "400");
    fireEvent.doubleClick(handle);
    expect(handle).toHaveAttribute("aria-valuenow", "260");
    expect(localStorage.getItem(KEY)).toBe("260");
  });

  describe("pointer drag", () => {
    // jsdom 25 has no PointerEvent, so fireEvent.pointer* would drop clientX,
    // button and pointerId. A minimal MouseEvent-based stand-in is enough here.
    const original = (window as { PointerEvent?: unknown }).PointerEvent;
    beforeAll(() => {
      class PointerEventStandIn extends MouseEvent {
        pointerId: number;
        isPrimary: boolean;
        constructor(type: string, init: PointerEventInit = {}) {
          super(type, init);
          this.pointerId = init.pointerId ?? 0;
          this.isPrimary = init.isPrimary ?? false;
        }
      }
      Object.defineProperty(window, "PointerEvent", {
        configurable: true,
        writable: true,
        value: PointerEventStandIn,
      });
    });
    afterAll(() => {
      Object.defineProperty(window, "PointerEvent", {
        configurable: true,
        writable: true,
        value: original,
      });
    });

    it("persists the dragged width once the pointer is released", () => {
      renderLayout();
      const handle = screen.getByRole("separator", { name: "Resize sidebar" });
      fireEvent.pointerDown(handle, { pointerId: 1, button: 0, isPrimary: true, clientX: 260 });
      fireEvent.pointerUp(handle, { pointerId: 1, button: 0, isPrimary: true, clientX: 360 });
      expect(handle).toHaveAttribute("aria-valuenow", "360");
      expect(localStorage.getItem(KEY)).toBe("360");
    });

    it("clamps a drag past the maximum", () => {
      renderLayout();
      const handle = screen.getByRole("separator", { name: "Resize sidebar" });
      fireEvent.pointerDown(handle, { pointerId: 2, button: 0, isPrimary: true, clientX: 260 });
      fireEvent.pointerUp(handle, { pointerId: 2, button: 0, isPrimary: true, clientX: 2000 });
      expect(handle).toHaveAttribute("aria-valuenow", "480");
    });

    it("keeps the last dragged width when the pointer is cancelled with clientX 0", () => {
      vi.useFakeTimers({ toFake: ["requestAnimationFrame", "cancelAnimationFrame"] });
      try {
        renderLayout();
        const handle = screen.getByRole("separator", { name: "Resize sidebar" });
        fireEvent.pointerDown(handle, { pointerId: 3, button: 0, isPrimary: true, clientX: 260 });
        fireEvent.pointerMove(handle, { pointerId: 3, button: 0, isPrimary: true, clientX: 340 });
        act(() => {
          vi.advanceTimersToNextFrame();
        });
        fireEvent.pointerCancel(handle, { pointerId: 3, button: 0, isPrimary: true, clientX: 0 });
        expect(handle).toHaveAttribute("aria-valuenow", "340");
        expect(localStorage.getItem(KEY)).toBe("340");
      } finally {
        vi.useRealTimers();
      }
    });
  });

  it("hides the handle while collapsed and keeps the chosen width for later", () => {
    localStorage.setItem(KEY, "350");
    localStorage.setItem(COLLAPSED_KEY, "true");
    renderLayout();
    expect(screen.queryByRole("separator", { name: "Resize sidebar" })).toBeNull();
    expect(localStorage.getItem(KEY)).toBe("350");
  });

  it("is not offered in the admin shell (forceExpanded)", () => {
    renderLayout({ forceExpanded: true });
    expect(screen.queryByRole("separator", { name: "Resize sidebar" })).toBeNull();
  });
});

describe("storage key", () => {
  afterEach(() => {
    document.head.querySelectorAll('meta[name="asm-base-path"]').forEach((m) => m.remove());
    vi.resetModules();
  });

  it("is scoped by the base path through storageKey", async () => {
    vi.resetModules();
    const meta = document.createElement("meta");
    meta.setAttribute("name", "asm-base-path");
    meta.setAttribute("content", "/teamx");
    document.head.appendChild(meta);
    const mod = await import("@/components/AppShell/useSidebarWidth");
    const { storageKey } = await import("@/app/basePath");
    expect(storageKey("sidebar:width")).toBe("sidebar:width@/teamx");

    localStorage.setItem("sidebar:width@/teamx", "300");
    localStorage.setItem(KEY, "420");
    expect(mod.readStoredSidebarWidth()).toBe(300);
  });
});
