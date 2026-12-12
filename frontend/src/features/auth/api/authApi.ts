import { withBase } from "@/app/basePath";
import { apiRequest } from "@/hooks/useApiClient";
import type {
  ChangeMyPasswordPayload,
  LoginResponse,
  MeResponse,
} from "@/types/api";
import { safeReturnTo } from "@/features/auth/utils/safeReturnTo";

// return_to stays router-relative: the server stores it as is and the base-path
// middleware prefixes the redirect back.
export function oidcStartUrl(returnTo: unknown): string {
  return withBase(
    "/api/auth/oidc/login?" +
      new URLSearchParams({ return_to: safeReturnTo(returnTo) }),
  );
}

export async function login(
  username: string,
  password: string,
): Promise<LoginResponse> {
  const body = new FormData();
  body.append("username", username);
  body.append("password", password);
  // /api/login is form-encoded (FastAPI Form fields), NOT JSON.
  return apiRequest<LoginResponse>("/api/login", { method: "POST", body });
}

export async function logout(): Promise<void> {
  await apiRequest<void>("/api/logout", { method: "POST" });
}

export async function fetchMe(): Promise<MeResponse> {
  return apiRequest<MeResponse>("/api/me");
}

export async function changeMyPassword(
  payload: ChangeMyPasswordPayload,
): Promise<void> {
  await apiRequest<void>("/api/me/password", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}
