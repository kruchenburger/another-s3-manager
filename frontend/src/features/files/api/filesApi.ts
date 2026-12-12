import { withBase } from "@/app/basePath";
import { apiRequest } from "@/hooks/useApiClient";
import { ApiError } from "@/utils/apiError";
import { getCsrfToken } from "@/utils/csrf";
import type { BucketList, ClientLoadPage } from "@/types/api";
import type {
  MoveRequest,
  MoveStartRequest,
  MovePreflight,
  MoveJob,
  MoveCleanup,
} from "@/types/api";

function folderRoute(bucket: string, role: string, action: string) {
  return `/api/buckets/${encodeURIComponent(bucket)}/${action}?${new URLSearchParams({ role })}`;
}
function postJson<T>(url: string, body: unknown) {
  return apiRequest<T>(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}
export function createFolder(bucket: string, role: string, path: string) {
  return postJson<{ path: string }>(folderRoute(bucket, role, "folders"), {
    path,
  });
}
export function movePreflight(
  bucket: string,
  role: string,
  request: MoveRequest,
) {
  return postJson<MovePreflight>(
    folderRoute(bucket, role, "move/preflight"),
    request,
  );
}
export function startMove(
  bucket: string,
  role: string,
  action: MoveStartRequest,
) {
  return postJson<{ job_id: string }>(
    folderRoute(bucket, role, "move"),
    action,
  );
}
export function getJob(id: string, failuresOffset = 0) {
  return apiRequest<MoveJob>(
    `/api/jobs/${encodeURIComponent(id)}?failures_offset=${failuresOffset}`,
  );
}
export function cleanupJob(id: string) {
  return apiRequest<MoveCleanup>(
    `/api/jobs/${encodeURIComponent(id)}/cleanup`,
    { method: "POST" },
  );
}

export async function listBuckets(role: string): Promise<BucketList> {
  const params = new URLSearchParams({ role });
  return apiRequest<BucketList>(`/api/buckets?${params}`);
}

// Client-load fetch — the backend aggregates S3 pages up to max_client_load
// (or `maxKeys` if given) and returns {directories, files, truncated,
// next_token}. The /v2 UI holds the result in memory and paginates client-side.
// Vanilla UI + MCP hit the legacy backend code path (no client_load) and don't
// go through here.
export async function listFiles(
  bucket: string,
  role: string,
  path: string,
  opts: { maxKeys?: number; continuationToken?: string; search?: string } = {},
): Promise<ClientLoadPage> {
  const params = new URLSearchParams({ role });
  if (path) params.set("path", path);
  params.set("client_load", "1");
  if (opts.maxKeys != null) params.set("max_keys", String(opts.maxKeys));
  if (opts.continuationToken) {
    params.set("continuation_token", opts.continuationToken);
  }
  if (opts.search) params.set("search", opts.search);
  return apiRequest<ClientLoadPage>(
    `/api/buckets/${encodeURIComponent(bucket)}/files?${params}`,
  );
}

export interface UploadFileOptions {
  /** Called periodically with 0..100 percent of the file body uploaded. The
   *  browser fires `progress` events on the request body stream as bytes
   *  leave the network buffer; for files smaller than ~1MB this can fire
   *  zero or one times. */
  onProgress?: (percent: number) => void;
  /** Called once the request body has been fully sent to the server but the
   *  response hasn't come back yet. For a large upload the server then spools
   *  the body to a temp file and streams it to S3 (managed multipart) before
   *  replying `200` — a gap of tens of seconds on multi-GB files during which
   *  the progress bar would otherwise sit frozen at 100%. Consumers use this to
   *  switch the UI into a "Finalizing on server…" state. */
  onFinalizing?: () => void;
  /** AbortSignal — when triggered, the in-flight upload is cancelled and
   *  the promise rejects with `new DOMException("...", "AbortError")`. */
  signal?: AbortSignal;
}

/**
 * POST a single file to the upload endpoint.
 *
 * Uses XMLHttpRequest (not fetch) because the fetch API has no built-in
 * upload-progress events and no streaming-request abort that works in all
 * supported browsers. XHR's `upload.onprogress` and `xhr.abort()` cover both
 * features needed for a UX that respects the user's time on large or many-file
 * uploads.
 *
 * Throws an `ApiError` on non-2xx (with the parsed JSON body when available),
 * or a DOMException with `name === "AbortError"` if the caller's signal fires.
 */
export function uploadFile(
  bucket: string,
  role: string,
  key: string,
  file: File,
  options: UploadFileOptions = {},
): Promise<void> {
  return new Promise((resolve, reject) => {
    // Abort BEFORE we even open the request — bail out without sending.
    if (options.signal?.aborted) {
      reject(new DOMException("Upload aborted", "AbortError"));
      return;
    }

    const body = new FormData();
    body.append("file", file);
    body.append("key", key);
    body.append("role", role);

    const xhr = new XMLHttpRequest();
    xhr.open(
      "POST",
      withBase(`/api/buckets/${encodeURIComponent(bucket)}/upload`),
      true,
    );
    xhr.withCredentials = true;
    const csrf = getCsrfToken();
    if (csrf) xhr.setRequestHeader("X-CSRF-Token", csrf);
    xhr.setRequestHeader("Accept", "application/json");

    // Fire onFinalizing exactly once when the body is fully sent. Two triggers
    // for robustness: the last progress event (loaded >= total) and
    // `upload.onload`. `upload.onload` is the canonical "body sent" signal, but
    // browsers vary on whether it fires promptly (or at all) after the final
    // progress event — so we also enter the finalize phase the moment progress
    // reaches 100%. Guarded so it only notifies once. After this point the
    // server is spooling the body + streaming to S3 (managed multipart) before
    // it replies `200` (`xhr.onload`, later) — a long gap on multi-GB files.
    let finalizingNotified = false;
    const notifyFinalizing = () => {
      if (finalizingNotified) return;
      finalizingNotified = true;
      options.onFinalizing?.();
    };

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) {
        const percent = Math.round((event.loaded / event.total) * 100);
        options.onProgress?.(percent);
        if (event.loaded >= event.total) notifyFinalizing();
      }
    };
    xhr.upload.onload = () => notifyFinalizing();

    // Centralised cleanup so we never leak the abort listener on the (often
    // batch-shared) AbortSignal. Every terminal handler (`onload`, `onerror`,
    // `onabort`) calls this first thing.
    const cleanup = () => {
      if (options.signal) options.signal.removeEventListener("abort", onAbort);
    };

    const onAbort = () => {
      // Trigger XHR cancellation. The actual promise rejection happens in
      // `xhr.onabort` so browser-initiated aborts (e.g. page navigation) are
      // also covered — without `xhr.onabort` they would leave the promise
      // hanging forever.
      xhr.abort();
    };
    if (options.signal) {
      options.signal.addEventListener("abort", onAbort);
    }

    xhr.onload = () => {
      cleanup();
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve();
        return;
      }
      // Try to parse the server's structured error body for the toast.
      let body: unknown = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        // non-JSON error body — keep null
      }
      reject(
        new ApiError(xhr.status, xhr.statusText || `HTTP ${xhr.status}`, body),
      );
    };

    xhr.onerror = () => {
      cleanup();
      // Network failure — no HTTP status. Mirror the apiRequest fetch path which
      // surfaces this as a TypeError; we surface as an ApiError(0, ...) so the
      // upload toast has a consistent shape across HTTP and network failures.
      reject(new ApiError(0, "Network error during upload", null));
    };

    xhr.onabort = () => {
      cleanup();
      reject(new DOMException("Upload aborted", "AbortError"));
    };

    xhr.send(body);
  });
}

export async function deleteFile(
  bucket: string,
  role: string,
  path: string,
  signal?: AbortSignal,
): Promise<void> {
  // path can be a folder (ends with /) — backend handles recursive delete
  const params = new URLSearchParams({ role, path });
  await apiRequest<void>(
    `/api/buckets/${encodeURIComponent(bucket)}/files?${params}`,
    {
      method: "DELETE",
      signal,
    },
  );
}

export function buildDownloadUrl(
  bucket: string,
  role: string,
  path: string,
): string {
  // Browser-triggered download via <a href> — relies on cookie auth (same-origin GET).
  const params = new URLSearchParams({ role, path });
  return withBase(
    `/api/buckets/${encodeURIComponent(bucket)}/download?${params}`,
  );
}

export interface PresignedUrlResponse {
  url: string;
  /** ISO8601 UTC timestamp when the URL stops working. */
  expires_at: string;
  /** TTL the server actually granted, in seconds. */
  expires_in: number;
  /** Present for STS-backed roles when the link may expire before expires_at. */
  warning?: string;
}

/**
 * Fetch a presigned GET URL for a single object.
 *
 * `expiresIn` (seconds) requests a specific lifetime; omit it to take the
 * server-configured default. The server bounds it to [60, configured max] and
 * returns 400 outside that range. Use this for shareable links and for
 * <img>/<video> tags that can't carry the auth cookie reliably.
 */
export async function getPresignedDownloadUrl(
  bucket: string,
  role: string,
  path: string,
  expiresIn?: number,
): Promise<PresignedUrlResponse> {
  const params = new URLSearchParams({ role, path });
  if (expiresIn != null) params.set("expires_in", String(expiresIn));
  return apiRequest<PresignedUrlResponse>(
    `/api/buckets/${encodeURIComponent(bucket)}/presigned?${params}`,
  );
}
