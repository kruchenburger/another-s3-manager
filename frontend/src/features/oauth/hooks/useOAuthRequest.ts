import { useQuery } from "@tanstack/react-query";
import { fetchOAuthRequest } from "../api/oauthApi";

export const oauthRequestQueryKey = (requestId: string | null) =>
  ["oauth-request", requestId] as const;

/** What the consent page shows for one pending app connection. */
export function useOAuthRequest(requestId: string | null, enabled = true) {
  return useQuery({
    queryKey: oauthRequestQueryKey(requestId),
    queryFn: () => fetchOAuthRequest(requestId as string),
    enabled: enabled && requestId !== null,
    // Every refusal is a final state for this request (expired, decided, another
    // browser): retrying cannot change it.
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: Infinity,
  });
}
