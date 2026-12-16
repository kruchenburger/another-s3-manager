import {
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from "@tanstack/react-query";
import {
  createSsoLink,
  deleteSsoLink,
  getSsoLinkPreview,
  listSsoLinkCandidates,
} from "@/features/admin/api/adminApi";
import { adminUsersQueryKey } from "@/features/admin/hooks/useAdminUsers";
import type { SsoLinkCreatePayload, SsoLinkDeletePayload } from "@/types/api";

// Every SSO link query sits under this prefix so one invalidation refreshes
// the preview and the candidates of every account.
export const ssoLinkQueryKeyRoot = ["admin", "sso-link"] as const;

export const ssoLinkPreviewQueryKey = (userId: number) =>
  [...ssoLinkQueryKeyRoot, "preview", userId] as const;

export const ssoLinkCandidatesQueryKey = (userId: number) =>
  [...ssoLinkQueryKeyRoot, "candidates", userId] as const;

/** The preview and candidates carry single-use confirm tokens bound to the
 *  account state, so they are always read fresh. */
export function useSsoLinkPreview(userId: number | undefined, enabled = true) {
  return useQuery({
    queryKey: ssoLinkPreviewQueryKey(userId ?? -1),
    queryFn: () => getSsoLinkPreview(userId as number),
    enabled: enabled && userId !== undefined,
    staleTime: 0,
  });
}

export function useSsoLinkCandidates(
  userId: number | undefined,
  enabled: boolean,
) {
  return useQuery({
    queryKey: ssoLinkCandidatesQueryKey(userId ?? -1),
    queryFn: () => listSsoLinkCandidates(userId as number),
    enabled: enabled && userId !== undefined,
    staleTime: 0,
  });
}

/** After any SSO link action (or a stale-state refusal) the users list, the
 *  link previews, the candidates and the token lists may all have changed. */
export function invalidateAfterSsoLinkAction(qc: QueryClient): Promise<void> {
  return Promise.all([
    qc.invalidateQueries({ queryKey: adminUsersQueryKey }),
    qc.invalidateQueries({ queryKey: ssoLinkQueryKeyRoot }),
    qc.invalidateQueries({ queryKey: ["admin-tokens"] }),
    qc.invalidateQueries({ queryKey: ["my-tokens"] }),
  ]).then(() => undefined);
}

export function useCreateSsoLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (args: { userId: number; payload: SsoLinkCreatePayload }) =>
      createSsoLink(args.userId, args.payload),
    onSettled: () => invalidateAfterSsoLinkAction(qc),
  });
}

export function useDeleteSsoLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (args: { userId: number; payload: SsoLinkDeletePayload }) =>
      deleteSsoLink(args.userId, args.payload),
    onSettled: () => invalidateAfterSsoLinkAction(qc),
  });
}
