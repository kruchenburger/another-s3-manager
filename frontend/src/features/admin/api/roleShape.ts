import type { AppRole } from "@/types/api";

export function roleAllowsDelete(role: { allow_delete?: unknown }): boolean {
  return !Object.prototype.hasOwnProperty.call(role, "allow_delete") || role.allow_delete === true;
}

/** The bucket list of a save: the choice of the three-way control when the form has one. */
function bucketList(role: AppRole): AppRole["allowed_buckets"] {
  if (role.bucket_access === "all") return null;
  if (role.bucket_access === "none") return [];
  return role.allowed_buckets;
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
  // "Use the bucket's default key" wins over a typed ID (the input is disabled then).
  if (mode === "SSE-KMS" && role.sse_kms_key_id_clear)
    fields.sse_kms_key_id_clear = true;
  else if (mode === "SSE-KMS" && kmsKeyId) fields.sse_kms_key_id = kmsKeyId;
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
 * Mirrors config.check_roles_encryption's naming rules for an SSE-C role: the name needs
 * a letter A-Z or a digit, and no other SSE-C role may map to the same variable
 * (`a-b` and `a_b` both read ASM_SSE_KEY_A_B). `otherRoles` excludes the role itself.
 */
export function sseKeyEnvError(
  roleName: string,
  otherRoles: Pick<AppRole, "name" | "sse_type">[],
): string | null {
  if (!/[A-Z0-9]/.test(roleName.toUpperCase())) {
    return "SSE-C reads its key from a variable named after the role, so the name needs a letter A-Z or a digit; rename the role";
  }
  const variable = sseKeyEnvFor(roleName);
  const clash = otherRoles.find(
    (r) => r.sse_type === "SSE-C" && sseKeyEnvFor(r.name) === variable,
  );
  return clash
    ? `Role '${clash.name}' already reads its key from ${variable}; rename one of them`
    : null;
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
/**
 * Edit of a role whose SSE-C key is set in the environment: only description, buckets
 * and the delete switch change; every other field goes back exactly as GET returned it
 * (the server refuses any connection change, including a default the form filled in).
 * Keeps the `sse_key_from_env` marker so stripIrrelevantFields passes it through.
 */
export function managedRoleEdit(initial: AppRole, values: AppRole): AppRole {
  return {
    ...initial,
    description: values.description,
    allowed_buckets: bucketList(values),
    allow_delete: values.allow_delete,
  };
}

/** What a save sends for a role whose connection the form did not let anyone change. */
export function managedRolePayload(role: AppRole): AppRole {
  const {
    sse_key_from_env: _fromEnv,
    sse_kms_key_id_set: _kmsSet,
    sse_kms_key_id_clear: _kmsClear,
    managed_by_env: _byEnv,
    available: _available,
    unavailable_code: _code,
    unavailable_reason: _reason,
    sse_approved: _approved,
    ...payload
  } = role;
  // GET never returns secrets; leaving them out keeps the stored ones.
  if (!payload.secret_access_key) delete payload.secret_access_key;
  if (!payload.sse_kms_key_id) delete payload.sse_kms_key_id;
  return payload;
}

// The form has no region input for these types: pass a stored one through, add none.
function keptRegion(role: AppRole): Partial<AppRole> {
  return role.region ? { region: role.region } : {};
}

export function stripIrrelevantFields(role: AppRole): AppRole {
  if (role.sse_key_from_env) return managedRolePayload(role);
  const base: AppRole = {
    name: role.name,
    type: role.type,
    description: role.description,
    allowed_buckets: bucketList(role),
    allow_delete: role.allow_delete,
    ...encryptionFields(role),
  };
  switch (role.type) {
    case "default":
      // region feeds the client's region_name; dropping it silently erased it on every save.
      return { ...base, ...keptRegion(role) };
    case "profile":
      return { ...base, profile_name: role.profile_name };
    case "assume_role":
      return { ...base, role_arn: role.role_arn, ...keptRegion(role) };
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
