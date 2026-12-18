import { useQuery } from "@tanstack/react-query";
import { fetchConnectedApps } from "../api/oauthApi";

export const connectedAppsQueryKey = ["connected-apps"] as const;

export function useConnectedApps() {
  return useQuery({
    queryKey: connectedAppsQueryKey,
    queryFn: fetchConnectedApps,
    refetchOnWindowFocus: false,
  });
}
