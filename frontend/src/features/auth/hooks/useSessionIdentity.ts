import { useEffect, useSyncExternalStore } from "react";
import { storageKey } from "@/app/basePath";
import { QueryClient, useQueryClient } from "@tanstack/react-query";
import { fetchMe } from "@/features/auth/api/authApi";
import { ApiError } from "@/utils/apiError";
import { clearCsrfToken, getCsrfToken, setCsrfToken } from "@/utils/csrf";
import type { MeResponse } from "@/types/api";

const key = ["auth", "me"] as const;
const signalKey = storageKey("asm-auth-changed");
const identityKey = storageKey("asm-session-identity");
type Listener = () => void;
const coordinators = new WeakMap<QueryClient, SessionIdentity>();

export class SessionIdentity {
  blocked = false;
  generation = 0;
  identity: string | undefined;
  private listeners = new Set<Listener>();
  private pending: Promise<void> | undefined;
  private rerun = false;
  private actions = new AbortController();

  private invalidateActions() {
    ++this.generation;
    this.actions.abort();
    this.actions = new AbortController();
    return this.generation;
  }

  beginAction() {
    if (this.blocked || !this.identity || !getCsrfToken())
      throw new DOMException("Session unavailable", "AbortError");
    const generation = this.generation;
    const signal = this.actions.signal;
    const isCurrent = () =>
      !signal.aborted && !this.blocked && generation === this.generation;
    return {
      signal,
      isCurrent,
      assertCurrent: () => {
        if (!isCurrent())
          throw new DOMException("Session changed", "AbortError");
      },
    };
  }
  constructor(private client: QueryClient) {
    const generations = new WeakMap<object, number>();
    const wrapped = new WeakSet<object>();
    client.getMutationCache().subscribe(({ mutation }) => {
      if (!mutation) return;
      // Authentication responses coordinate their own cookie-jar replacement.
      if (mutation.options.meta?.authentication === true) return;
      const execute = mutation.options.mutationFn;
      if (!execute || wrapped.has(execute)) return;
      const generation = generations.get(mutation) ?? this.generation;
      generations.set(mutation, generation);
      const guarded: typeof execute = async (...args) => {
        if (this.blocked || generation !== this.generation)
          throw new Error("Session changed");
        const result = await execute(...args);
        if (generation !== this.generation)
          throw new Error("Superseded session response");
        return result;
      };
      wrapped.add(guarded);
      mutation.setOptions({ ...mutation.options, mutationFn: guarded });
    });
  }
  subscribe = (listener: Listener) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };
  snapshot = () => this.blocked;
  private notify() {
    this.listeners.forEach((listener) => listener());
  }
  async accept(me: MeResponse, generation: number) {
    if (generation !== this.generation)
      throw new Error("Superseded session response");
    let ownsBlock = false;
    if (
      this.identity &&
      me.session_identity &&
      this.identity !== me.session_identity
    ) {
      ownsBlock = !this.blocked;
      generation = this.invalidateActions();
      this.blocked = true;
      clearCsrfToken();
      this.notify();
      await this.client.cancelQueries({
        predicate: (q) => q.queryKey[0] !== "auth",
      });
      this.client.removeQueries({
        predicate: (q) =>
          q.queryKey[0] !== "auth" && q.queryKey[0] !== "app-info",
      });
      this.client.getMutationCache().clear();
    }
    if (generation !== this.generation)
      throw new Error("Superseded session response");
    this.identity = me.session_identity;
    if (
      me.session_identity &&
      sessionStorage.getItem(identityKey) !== me.session_identity
    ) {
      sessionStorage.setItem(identityKey, me.session_identity);
      try {
        localStorage.setItem(signalKey, String(Date.now()) + Math.random());
      } catch {
        /* Recheck on focus. */
      }
    }
    setCsrfToken(me.csrf_token);
    if (ownsBlock) {
      this.client.setQueryData(key, me);
      this.blocked = false;
      this.notify();
    }
    return me;
  }
  refresh = (broadcast = false): Promise<void> => {
    if (broadcast) {
      // The signal contains neither account identifiers nor credentials.
      try {
        localStorage.setItem(signalKey, String(Date.now()) + Math.random());
      } catch {
        /* Focus recovery remains available. */
      }
    }
    if (this.pending) {
      this.rerun = true;
      this.invalidateActions();
      clearCsrfToken();
      return this.pending;
    }
    this.blocked = true;
    this.notify();
    clearCsrfToken();
    this.pending = (async () => {
      try {
        do {
          this.rerun = false;
          this.invalidateActions();
          await this.client.cancelQueries();
          for (const mutation of this.client.getMutationCache().getAll()) {
            if (mutation.options.meta?.authentication === true) continue;
            mutation.setOptions({
              ...mutation.options,
              mutationFn: async () => {
                throw new Error("Session changed");
              },
              onSuccess: undefined,
              onError: undefined,
              onSettled: undefined,
            });
          }
          this.client.getMutationCache().clear();
          this.client.removeQueries({
            predicate: (q) =>
              q.queryKey[0] !== "auth" && q.queryKey[0] !== "app-info",
          });
          // Preserve the established login/reset seam while actions are gated.
          await this.client.resetQueries({ queryKey: key });
          const generation = this.generation;
          try {
            await this.client.fetchQuery({
              queryKey: key,
              staleTime: 0,
              retry: false,
              queryFn: async () => this.accept(await fetchMe(), generation),
            });
          } catch {
            this.identity = undefined;
            clearCsrfToken();
          }
        } while (this.rerun);
      } finally {
        this.pending = undefined;
        this.blocked = false;
        this.notify();
      }
    })();
    return this.pending;
  };

  /**
   * Focus, pageshow and the cross-tab signal only need to know whether the
   * browser still holds the same session. Ask quietly first: the same session
   * keeps the page and its data (only the CSRF token is refreshed); a different
   * or missing session takes the full replacement path in refresh().
   *
   * `passive` is set only for focus/pageshow, where nothing says the session
   * changed: a transient failure (network blip, 5xx during a deploy) keeps the
   * page and in-flight actions; only a 401 or a different identity invalidates.
   * A destructive request still carries the old CSRF token, which the server
   * binds to the session cookie, so a replaced cookie refuses it. The cross-tab
   * signal does say the session may have changed and stays fail-closed.
   */
  recheck = async (passive = false): Promise<void> => {
    if (this.pending || this.blocked || !this.identity) return this.refresh();
    const generation = this.generation;
    let me: MeResponse;
    try {
      me = await fetchMe();
    } catch (error) {
      if (passive && !(error instanceof ApiError && error.isAuthError()))
        return;
      return this.refresh();
    }
    if (this.pending || generation !== this.generation) return;
    if (me.session_identity && me.session_identity === this.identity) {
      setCsrfToken(me.csrf_token);
      this.client.setQueryData(key, me);
      return;
    }
    return this.refresh();
  };

  logout() {
    this.invalidateActions();
    this.identity = undefined;
    clearCsrfToken();
    this.client.clear();
    try {
      localStorage.setItem(signalKey, String(Date.now()) + Math.random());
    } catch {
      /* Recheck on focus. */
    }
  }
}

export function sessionCoordinator(client: QueryClient) {
  let coordinator = coordinators.get(client);
  if (!coordinator) {
    coordinator = new SessionIdentity(client);
    coordinators.set(client, coordinator);
  }
  return coordinator;
}

export function useSessionIdentity() {
  const coordinator = sessionCoordinator(useQueryClient());
  const blocked = useSyncExternalStore(
    coordinator.subscribe,
    coordinator.snapshot,
  );
  useEffect(() => {
    const refresh = () => {
      void coordinator.recheck(true);
    };
    const signal = (event: StorageEvent) => {
      if (event.key === signalKey) void coordinator.recheck();
    };
    window.addEventListener("focus", refresh);
    window.addEventListener("pageshow", refresh);
    window.addEventListener("storage", signal);
    return () => {
      window.removeEventListener("focus", refresh);
      window.removeEventListener("pageshow", refresh);
      window.removeEventListener("storage", signal);
    };
  }, [coordinator]);
  return { coordinator, blocked };
}
