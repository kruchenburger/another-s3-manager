import { apiRequest } from "@/hooks/useApiClient";
import { getCsrfToken } from "@/utils/csrf";
import type {
  ConnectedAppsResponse,
  OAuthDecisionPayload,
  OAuthDecisionResponse,
  OAuthRequestInfo,
} from "@/types/api";

// The consent request ID travels in a header, never in a path or query (spec 3.3, S5).
function requestHeaders(requestId: string): Record<string, string> {
  const headers: Record<string, string> = { "X-OAuth-Request": requestId };
  // GET /api/oauth/request also checks CSRF; apiRequest only adds it on mutating methods.
  const csrf = getCsrfToken();
  if (csrf) headers["X-CSRF-Token"] = csrf;
  return headers;
}

export async function fetchOAuthRequest(
  requestId: string,
): Promise<OAuthRequestInfo> {
  return apiRequest<OAuthRequestInfo>("/api/oauth/request", {
    headers: requestHeaders(requestId),
  });
}

export async function decideOAuthRequest(
  requestId: string,
  payload: OAuthDecisionPayload,
): Promise<OAuthDecisionResponse> {
  return apiRequest<OAuthDecisionResponse>("/api/oauth/decision", {
    method: "POST",
    headers: { ...requestHeaders(requestId), "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function fetchConnectedApps(): Promise<ConnectedAppsResponse> {
  return apiRequest<ConnectedAppsResponse>("/api/me/connected-apps");
}

export async function disconnectApp(id: number): Promise<void> {
  await apiRequest<void>(`/api/me/connected-apps/${id}`, { method: "DELETE" });
}
