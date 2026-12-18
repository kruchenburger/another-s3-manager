import { useMutation } from "@tanstack/react-query";
import { decideOAuthRequest } from "../api/oauthApi";
import type { OAuthDecisionPayload } from "@/types/api";

/** Approve or deny one pending app connection; answers the app's return address. */
export function useOAuthDecision(requestId: string | null) {
  return useMutation({
    mutationFn: (payload: OAuthDecisionPayload) =>
      decideOAuthRequest(requestId as string, payload),
  });
}
