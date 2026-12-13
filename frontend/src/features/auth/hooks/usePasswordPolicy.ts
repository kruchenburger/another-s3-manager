import { useMe } from "@/features/auth/hooks/useMe";
import type { PasswordPolicy } from "@/types/api";

/**
 * Read the password policy from the cached /api/me response.
 *
 * /api/me is the one endpoint a session that must change its password may
 * read (the server refuses /api/config with PASSWORD_CHANGE_REQUIRED until the
 * password is changed), so the change-password page and the admin forms all
 * take the policy from there. Shares the me query: no extra request.
 */
export function usePasswordPolicy(): {
  data: PasswordPolicy | undefined;
  isLoading: boolean;
  isError: boolean;
  isSuccess: boolean;
} {
  const me = useMe();
  return {
    data: me.data?.password_policy,
    isLoading: me.isLoading,
    isError: me.isError || (me.isSuccess && !me.data?.password_policy),
    isSuccess: me.isSuccess && Boolean(me.data?.password_policy),
  };
}
