import { useMutation, useQueryClient } from "@tanstack/react-query";
import { disconnectApp } from "../api/oauthApi";
import { connectedAppsQueryKey } from "./useConnectedApps";

export function useDisconnectApp() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => disconnectApp(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: connectedAppsQueryKey }),
  });
}
