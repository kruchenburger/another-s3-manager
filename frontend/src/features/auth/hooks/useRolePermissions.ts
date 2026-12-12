import { useMe } from "./useMe";
import {
  DELETION_DISABLED,
  ROLE_DELETION_DISABLED,
} from "@/features/files/utils/folderOperations";

/** Why Copy URL is off for a role whose objects use a customer key (SSE-C). */
export const PRESIGN_UNAVAILABLE =
  "Temporary links aren't available for role '<r>': its objects are encrypted with a customer key (SSE-C).";

export function useRolePermissions(role: string) {
  const me = useMe();
  const permission = me.data?.role_permissions?.[role];
  // Links stay on unless the server says otherwise (older servers omit presign).
  const canPresign = permission?.presign !== false;
  const presign = {
    canPresign,
    presignReason: canPresign ? null : PRESIGN_UNAVAILABLE.replace("<r>", role),
  };
  if (!me.data || me.isPending || me.isError)
    return { canDelete: false, reason: null, ...presign };
  if (me.data.disable_deletion)
    return { canDelete: false, reason: DELETION_DISABLED, ...presign };
  return {
    canDelete: permission?.delete === true,
    reason:
      permission?.delete === false
        ? ROLE_DELETION_DISABLED.replace("<r>", role)
        : null,
    ...presign,
  };
}
