import type { AppConfig, AppRole, BucketAccess } from "@/types/api";

/**
 * Helpers for a versioned configuration (`schema_version: 2`). While settings come
 * from a plain config.json the API sends none of these fields, and the admin pages
 * keep their 1.x meaning: an empty bucket list is every bucket.
 */
export function isVersioned(config: AppConfig | undefined): boolean {
  return config?.schema_version === 2;
}

export function isManaged(config: AppConfig | undefined): boolean {
  return config?.configuration?.mode === "managed";
}

/** Stored credentials can't be read, and new ones can't be stored. */
export function keyIsUnusable(config: AppConfig | undefined): boolean {
  const state = config?.configuration?.key_state;
  return state === "missing" || state === "mismatch";
}

export const KEY_HINT =
  "Ask the operator to restore or recover the configuration key.";
export const MANAGED_HINT =
  "These settings are managed by the operator's file. Changes to that file are applied automatically.";
export const OPERATOR_HINT =
  "Controlled by the operator. Use asm config set or the managed configuration file.";
export const APPROVED_HINT =
  "The operator approved this connection. Only description, bucket access and delete permission can change here.";

export interface RoleProblem {
  label: string;
  hint: string;
}

/** Why a role can't be used now and what to do about it; null for a usable role. */
export function roleProblem(
  role: AppRole,
  config: AppConfig | undefined,
): RoleProblem | null {
  if (role.available !== false) return null;
  switch (role.unavailable_code) {
    case "ROLE_CREDENTIAL_UNAVAILABLE":
      return {
        label: "Credentials unavailable",
        hint: keyIsUnusable(config)
          ? KEY_HINT
          : "Enter this role's credentials again.",
      };
    case "ROLE_OPERATOR_APPROVAL_REQUIRED":
      return {
        label: "Operator approval required",
        hint: "Ask the operator to run asm config approve-sse for this role.",
      };
    default:
      return {
        label: "Role unavailable",
        hint:
          role.unavailable_reason ?? "This role's configuration is invalid.",
      };
  }
}

/**
 * Why the fields that decide where a role's customer key goes are read-only, or null.
 * The server enforces the same rule. While the key is unusable no approval can be
 * checked, so every SSE-C role counts as approved.
 */
export function connectionLock(
  role: AppRole,
  config: AppConfig | undefined,
): string | null {
  if (!isVersioned(config)) return null;
  if (role.sse_approved) return APPROVED_HINT;
  return role.sse_type === "SSE-C" && keyIsUnusable(config) ? KEY_HINT : null;
}

/**
 * What a role's bucket list means with schema_version 2. A damaged list counts as
 * "selected" with nothing selected: a save must never turn it into every bucket.
 */
export function bucketAccess(role: AppRole): BucketAccess {
  const list: unknown = role.allowed_buckets;
  if (list === null || list === undefined) return "all";
  return Array.isArray(list) && list.length === 0 ? "none" : "selected";
}
