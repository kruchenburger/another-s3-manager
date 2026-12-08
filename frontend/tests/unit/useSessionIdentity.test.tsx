import { it, expect, vi, afterEach } from "vitest";
import { QueryClient } from "@tanstack/react-query";
import { SessionIdentity } from "@/features/auth/hooks/useSessionIdentity";
import { fetchMe } from "@/features/auth/api/authApi";
import { getCsrfToken, setCsrfToken } from "@/utils/csrf";
import type { MeResponse } from "@/types/api";
import { deleteFile } from "@/features/files/api/filesApi";
import { ApiError } from "@/utils/apiError";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.mocked(fetchMe).mockReset();
});

const account = (name: string) =>
  ({
    username: name,
    session_identity: `opaque-${name}`,
    csrf_token: `csrf-${name}`,
  }) as MeResponse;

it("test_batch_stops_after_session_change", async () => {
  const client = new QueryClient();
  const coordinator = new SessionIdentity(client);
  await coordinator.accept(account("a"), coordinator.generation);
  const fetch = vi.fn(async () => {
    await coordinator.accept(account("b"), coordinator.generation);
    return new Response(null, { status: 204 });
  });
  vi.stubGlobal("fetch", fetch);
  const batch = coordinator.beginAction();
  const run = async () => {
    for (const path of ["a.txt", "b.txt"]) {
      batch.assertCurrent();
      await deleteFile("bucket", "role", path, batch.signal);
      batch.assertCurrent();
    }
  };
  await expect(run()).rejects.toThrow();
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(batch.signal.aborted).toBe(true);
  expect(getCsrfToken()).toBe("csrf-b");
  client.clear();
});

it("test_session_change_aborts_inflight_request", async () => {
  const client = new QueryClient();
  const coordinator = new SessionIdentity(client);
  await coordinator.accept(account("a"), coordinator.generation);
  const batch = coordinator.beginAction();
  const fetch = vi.fn(
    (_url: string, options: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        options.signal!.addEventListener("abort", () =>
          reject(new DOMException("Aborted", "AbortError")),
        );
      }),
  );
  vi.stubGlobal("fetch", fetch);
  const outcome = deleteFile("bucket", "role", "a.txt", batch.signal).catch(
    (e) => e,
  );
  vi.mocked(fetchMe).mockResolvedValueOnce(account("b"));
  const refreshing = coordinator.refresh();
  expect(() => coordinator.beginAction()).toThrow();
  expect(batch.signal.aborted).toBe(true);
  expect(await outcome).toMatchObject({ name: "AbortError" });
  await refreshing;
  expect(coordinator.beginAction().signal.aborted).toBe(false);
  client.clear();
});

it("test_blocked_session_cannot_start_batch", async () => {
  const coordinator = new SessionIdentity(new QueryClient());
  expect(() => coordinator.beginAction()).toThrow();
  await coordinator.accept(account("a"), coordinator.generation);
  const batch = coordinator.beginAction();
  coordinator.logout();
  expect(batch.signal.aborted).toBe(true);
  expect(() => coordinator.beginAction()).toThrow();
});

vi.mock("@/features/auth/api/authApi", () => ({ fetchMe: vi.fn() }));

it("test_replacement_cancels_stale_data_and_installs_csrf_before_actions", async () => {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const coordinator = new SessionIdentity(client);
  client.setQueryData(["files"], ["account-a-private"]);
  setCsrfToken("old-csrf");
  let finish!: (value: MeResponse) => void;
  vi.mocked(fetchMe).mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const oldGeneration = coordinator.generation;
  const pending = coordinator.refresh(true);
  expect(coordinator.blocked).toBe(true);
  expect(getCsrfToken()).toBeNull();
  await vi.waitFor(() => expect(fetchMe).toHaveBeenCalled());
  finish({
    username: "account-b",
    session_identity: "opaque-b",
    csrf_token: "new-csrf",
  } as MeResponse);
  await pending;
  expect(coordinator.blocked).toBe(false);
  expect(getCsrfToken()).toBe("new-csrf");
  expect(client.getQueryData(["files"])).toBeUndefined();
  await expect(
    coordinator.accept(
      { username: "account-a", csrf_token: "old-csrf" } as MeResponse,
      oldGeneration,
    ),
  ).rejects.toThrow("Superseded");
  expect(getCsrfToken()).toBe("new-csrf");
  client.clear();
});

it("rechecks a signal arriving during an older authoritative request", async () => {
  vi.mocked(fetchMe).mockReset();
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const coordinator = new SessionIdentity(client);
  let finish!: (value: MeResponse) => void;
  vi.mocked(fetchMe).mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  vi.mocked(fetchMe).mockResolvedValueOnce({
    username: "b",
    session_identity: "b",
    csrf_token: "b-csrf",
  } as MeResponse);
  const pending = coordinator.refresh();
  await vi.waitFor(() => expect(fetchMe).toHaveBeenCalledTimes(1));
  void coordinator.refresh();
  finish({
    username: "a",
    session_identity: "a",
    csrf_token: "a-csrf",
  } as MeResponse);
  await pending;
  expect(fetchMe).toHaveBeenCalledTimes(2);
  expect(getCsrfToken()).toBe("b-csrf");
  expect(client.getQueryData(["auth", "me"])).toMatchObject({ username: "b" });
  expect(coordinator.blocked).toBe(false);
  client.clear();
});

it("rejects an old in-flight mutation result after session replacement", async () => {
  vi.mocked(fetchMe).mockReset();
  vi.mocked(fetchMe).mockResolvedValue({
    username: "b",
    session_identity: "b",
    csrf_token: "b-csrf",
  } as MeResponse);
  const client = new QueryClient();
  const coordinator = new SessionIdentity(client);
  let finish!: (value: string) => void;
  const mutation = client.getMutationCache().build(client, {
    mutationFn: () =>
      new Promise<string>((resolve) => {
        finish = resolve;
      }),
  });
  const outcome = mutation.execute(undefined).then(
    () => "accepted",
    () => "refused",
  );
  await vi.waitFor(() => expect(finish).toBeTypeOf("function"));
  await coordinator.refresh();
  finish("account-a-result");
  expect(await outcome).toBe("refused");
  expect(getCsrfToken()).toBe("b-csrf");
  client.clear();
});

it("test_focus_with_the_same_session_keeps_the_page_and_its_data", async () => {
  vi.mocked(fetchMe).mockReset();
  const client = new QueryClient();
  const coordinator = new SessionIdentity(client);
  await coordinator.accept(account("a"), coordinator.generation);
  client.setQueryData(["buckets", "role"], ["bucket-1"]);
  const states: boolean[] = [];
  const unsubscribe = coordinator.subscribe(() =>
    states.push(coordinator.blocked),
  );
  vi.mocked(fetchMe).mockResolvedValueOnce({
    ...account("a"),
    csrf_token: "csrf-a-2",
  });
  await coordinator.recheck(true);
  // No loader, no wiped cache: returning to the window is not a page reload.
  expect(states).toEqual([]);
  expect(client.getQueryData(["buckets", "role"])).toEqual(["bucket-1"]);
  expect(getCsrfToken()).toBe("csrf-a-2");
  expect(fetchMe).toHaveBeenCalledTimes(1);
  unsubscribe();
  client.clear();
});

it("test_focus_with_another_session_replaces_it_and_drops_old_data", async () => {
  vi.mocked(fetchMe).mockReset();
  const client = new QueryClient();
  const coordinator = new SessionIdentity(client);
  await coordinator.accept(account("a"), coordinator.generation);
  client.setQueryData(["buckets", "role"], ["bucket-of-a"]);
  vi.mocked(fetchMe).mockResolvedValue(account("b"));
  await coordinator.recheck(true);
  expect(client.getQueryData(["buckets", "role"])).toBeUndefined();
  expect(getCsrfToken()).toBe("csrf-b");
  expect(coordinator.blocked).toBe(false);
  client.clear();
});

it("test_focus_after_the_session_is_gone_takes_the_full_path", async () => {
  vi.mocked(fetchMe).mockReset();
  const client = new QueryClient();
  const coordinator = new SessionIdentity(client);
  await coordinator.accept(account("a"), coordinator.generation);
  client.setQueryData(["buckets", "role"], ["bucket-of-a"]);
  const batch = coordinator.beginAction();
  vi.mocked(fetchMe).mockRejectedValue(new ApiError(401, "Not authenticated"));
  await coordinator.recheck(true);
  expect(batch.signal.aborted).toBe(true);
  expect(client.getQueryData(["buckets", "role"])).toBeUndefined();
  expect(getCsrfToken()).toBeNull();
  client.clear();
});

it.each([
  ["network failure", new TypeError("Failed to fetch")],
  ["502 during a deploy", new ApiError(502, "Bad Gateway")],
  ["503 during a deploy", new ApiError(503, "Service Unavailable")],
])(
  "test_focus_with_transient_%s_keeps_actions_and_page",
  async (_label, failure) => {
    vi.mocked(fetchMe).mockReset();
    const client = new QueryClient();
    const coordinator = new SessionIdentity(client);
    await coordinator.accept(account("a"), coordinator.generation);
    client.setQueryData(["buckets", "role"], ["bucket-1"]);
    const batch = coordinator.beginAction();
    const states: boolean[] = [];
    const unsubscribe = coordinator.subscribe(() =>
      states.push(coordinator.blocked),
    );
    vi.mocked(fetchMe).mockRejectedValueOnce(failure);
    await coordinator.recheck(true);
    // The upload / bulk delete keeps running and AuthGuard never blocks.
    expect(batch.signal.aborted).toBe(false);
    expect(batch.isCurrent()).toBe(true);
    expect(states).toEqual([]);
    expect(coordinator.blocked).toBe(false);
    expect(getCsrfToken()).toBe("csrf-a");
    expect(client.getQueryData(["buckets", "role"])).toEqual(["bucket-1"]);
    expect(fetchMe).toHaveBeenCalledTimes(1);
    unsubscribe();
    client.clear();
  },
);

it("test_cross_tab_signal_with_transient_error_stays_fail_closed", async () => {
  vi.mocked(fetchMe).mockReset();
  const client = new QueryClient();
  const coordinator = new SessionIdentity(client);
  await coordinator.accept(account("a"), coordinator.generation);
  const batch = coordinator.beginAction();
  vi.mocked(fetchMe).mockRejectedValue(new ApiError(503, "Unavailable"));
  // The storage signal path: no passive flag.
  await coordinator.recheck();
  expect(batch.signal.aborted).toBe(true);
  expect(getCsrfToken()).toBeNull();
  expect(() => coordinator.beginAction()).toThrow();
  client.clear();
});
