import type { AppRole } from "@/types/api";

export function roleAllowsDelete(role: { allow_delete?: unknown }): boolean {
  return !Object.prototype.hasOwnProperty.call(role, "allow_delete") || role.allow_delete === true;
}

/**
 * Encryption fields for every role type, keeping only what the chosen mode uses.
 * `sse_type` is always sent (null = off) so a save can turn encryption off; a
 * blank KMS key ID is left out, and the server keeps the stored one.
 */
function encryptionFields(role: AppRole): Partial<AppRole> {
  const mode = role.sse_type ?? null;
  const fields: Partial<AppRole> = { sse_type: mode };
  const kmsKeyId = role.sse_kms_key_id?.trim();
  if (mode === "SSE-KMS" && kmsKeyId) fields.sse_kms_key_id = kmsKeyId;
  if (mode === "SSE-C") fields.sse_customer_key_env = sseKeyEnvFor(role.name);
  return fields;
}

/**
 * The environment variable a config.json role reads its SSE-C key from:
 * ASM_SSE_KEY_ + the role name upper-cased, every character outside A-Z/0-9 → "_".
 * Mirrors config.sse_key_env_for (the server refuses any other variable), so the
 * form shows it read-only instead of letting an admin name someone else's key.
 */
export function sseKeyEnvFor(roleName: string): string {
  return `ASM_SSE_KEY_${roleName.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
}

/**
 * Build a clean role with only the fields applicable to its current `type`.
 *
 * Why: the wizard keeps all credential fields in one form even when the user
 * navigates back and switches type (e.g. picks `s3_compatible`, fills keys,
 * goes back, switches to `default`). Spreading `form.values` straight into the
 * config would persist stale `access_key_id`/`secret_access_key`/`endpoint_url`
 * into a default role's JSON. Not a security leak (the file already holds
 * secrets) but config pollution that confuses ops and review.
 */
export function stripIrrelevantFields(role: AppRole): AppRole {
  const base: AppRole = {
    name: role.name,
    type: role.type,
    description: role.description,
    allowed_buckets: role.allowed_buckets,
    allow_delete: role.allow_delete,
    ...encryptionFields(role),
  };
  switch (role.type) {
    case "default":
      return base;
    case "profile":
      return { ...base, profile_name: role.profile_name };
    case "assume_role":
      return { ...base, role_arn: role.role_arn };
    case "credentials":
      return {
        ...base,
        access_key_id: role.access_key_id,
        secret_access_key: role.secret_access_key,
        region: role.region,
      };
    case "s3_compatible":
      return {
        ...base,
        access_key_id: role.access_key_id,
        secret_access_key: role.secret_access_key,
        region: role.region,
        endpoint_url: role.endpoint_url,
        use_ssl: role.use_ssl,
        verify_ssl: role.verify_ssl,
        addressing_style: role.addressing_style,
      };
  }
}
