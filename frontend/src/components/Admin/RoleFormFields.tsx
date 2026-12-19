import {
  Alert,
  Autocomplete,
  Badge,
  Checkbox,
  Code,
  Group,
  Paper,
  PasswordInput,
  Select,
  Stack,
  Switch,
  TagsInput,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { Info } from "lucide-react";
import type { UseFormReturnType } from "@mantine/form";
import { roleAllowsDelete, sseKeyEnvFor } from "@/features/admin/api/roleShape";
import type { AppRole } from "@/types/api";
import { BucketAccessField } from "./BucketAccessField";
import { RoleTypePicker, OPTIONS as ROLE_TYPE_OPTIONS } from "./RoleTypePicker";

const ENCRYPTION_OPTIONS = [
  { value: "off", label: "Off" },
  { value: "SSE-S3", label: "SSE-S3 (S3-managed keys)" },
  { value: "SSE-KMS", label: "SSE-KMS (AWS KMS)" },
  { value: "SSE-C", label: "SSE-C (customer key)" },
];

// Public AWS regions (commercial partition only — gov-cloud / cn aren't worth
// the extra entries; users can still type those in by hand because Autocomplete
// keeps the underlying TextInput free-form).
const AWS_REGIONS = [
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "ca-west-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "eu-central-1",
  "eu-central-2",
  "eu-north-1",
  "eu-south-1",
  "eu-south-2",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-southeast-3",
  "ap-southeast-4",
  "ap-south-1",
  "ap-south-2",
  "ap-east-1",
  "sa-east-1",
  "me-south-1",
  "me-central-1",
  "af-south-1",
  "il-central-1",
  // Commonly typed for S3-compatible services
  "auto",
];

interface Props {
  form: UseFormReturnType<AppRole>;
  disabled?: boolean;
  /**
   * The role's SSE-C key is set in the environment: everything that decides where the key
   * goes (credentials, endpoint, TLS, encryption) is read-only; description, buckets and
   * the delete switch stay editable. The server enforces the same rule.
   */
  connectionLocked?: boolean;
  /** Why the operator's approval locks the connection; replaces the config.json text. */
  lockReason?: string;
  /** The configuration key is unusable: no new secret can be stored, for this reason. */
  secretsLocked?: string;
  /** Set for a versioned configuration: shows the three bucket choices. */
  bucketAccess?: { onConfirming: (open: boolean) => void };
  invalidDeletePermission?: boolean;
  mode: "create" | "edit";
  /**
   * Controls which subset of fields renders.
   * - "type"        → meta (name + description) + RoleTypePicker (wizard step 1)
   * - "credentials" → RoleTypeSummary card + type-specific credential fields + allowed buckets (wizard step 2)
   * - "all"         → everything (single-page edit form)
   *
   * Description is meta — it lives in the "type" block alongside name, not in
   * the type-specific "credentials" block.
   */
  step: "type" | "credentials" | "all";
}

/**
 * Compact reminder shown at the top of the wizard's credentials step so the
 * user doesn't have to remember which type they picked one screen ago.
 * Renders the same icon + friendly label + monospace code from the picker,
 * plus the one-liner description so they can recall the trade-off without
 * stepping back.
 */
function RoleTypeSummary({ type }: { type: AppRole["type"] }) {
  const opt = ROLE_TYPE_OPTIONS.find((o) => o.value === type);
  if (!opt) return null;
  return (
    <Paper p="sm" withBorder radius="md" bg="var(--mantine-color-default-hover)">
      <Group gap="xs" wrap="nowrap" mb={4}>
        {opt.icon}
        <Text fw={500}>{opt.label}</Text>
        <Code>{opt.value}</Code>
        <Badge size="xs" variant="light" color="gray">selected</Badge>
      </Group>
      <Text size="xs" c="dimmed">
        {opt.description}
      </Text>
    </Paper>
  );
}

export function RoleFormFields({
  form,
  disabled,
  connectionLocked,
  lockReason,
  secretsLocked,
  bucketAccess,
  invalidDeletePermission,
  mode,
  step,
}: Props) {
  const type = form.values.type;
  const locked = disabled || connectionLocked;
  const keyVariable = sseKeyEnvFor(form.values.name);
  const showType = step === "type" || step === "all";
  const showCredentials = step === "credentials" || step === "all";
  // Type changes break credential schema; not supported in edit mode.
  const typePickerDisabled = disabled || mode === "edit";

  return (
    <Stack gap="md">
      {showType && (
        <>
          <TextInput
            label="Name"
            required
            disabled={disabled || mode === "edit"}
            description={mode === "edit" ? "Cannot be changed after creation." : undefined}
            {...form.getInputProps("name")}
          />
          <TextInput
            label="Description"
            description="Optional human-friendly note shown in the admin UI."
            disabled={disabled}
            {...form.getInputProps("description")}
          />
          <div>
            <Text size="sm" fw={500} mb={4}>
              Type{" "}
              <Text span c="red.6">
                *
              </Text>
            </Text>
            <RoleTypePicker
              value={type}
              onChange={(next) => {
                form.setFieldValue("type", next);
                // Clear stale per-field errors from a previous type so the
                // user doesn't see pre-highlighted errors when navigating
                // back to a type after a failed validation attempt.
                form.clearErrors();
              }}
              disabled={typePickerDisabled}
            />
          </div>
        </>
      )}

      {showCredentials && (
        <>
          {step === "credentials" && <RoleTypeSummary type={type} />}

          {connectionLocked && lockReason && (
            <Alert color="gray" variant="light">
              {lockReason}
            </Alert>
          )}
          {connectionLocked && !lockReason && (
            <Alert color="gray" variant="light" title="Key from environment">
              This role reads its SSE-C key from {keyVariable}, so its connection and encryption
              settings are managed in config.json: edit the file and restart ASM. Description,
              buckets and the delete switch can still change here.
            </Alert>
          )}

          {type === "profile" && (
            <TextInput
              label="Profile name"
              required
              disabled={locked}
              description="Name of a profile in ~/.aws/credentials or ~/.aws/config. SSO profiles work too — boto3 resolves them through ~/.aws/config + cached SSO sessions. The container needs that file mounted."
              placeholder="my-prod-profile"
              {...form.getInputProps("profile_name")}
            />
          )}

          {type === "assume_role" && (
            <TextInput
              label="Role ARN"
              placeholder="arn:aws:iam::123456789012:role/MyRole"
              required
              disabled={locked}
              {...form.getInputProps("role_arn")}
            />
          )}

          {(type === "credentials" || type === "s3_compatible") && (
            <>
              <TextInput
                label="Access key ID"
                required
                disabled={locked}
                {...form.getInputProps("access_key_id")}
              />
              <PasswordInput
                label="Secret access key"
                placeholder={mode === "edit" ? "Leave empty to keep existing secret" : undefined}
                required={mode === "create"}
                description={secretsLocked}
                disabled={locked || secretsLocked !== undefined}
                {...form.getInputProps("secret_access_key")}
              />
              <Autocomplete
                label="Region"
                description={
                  type === "s3_compatible"
                    ? "Free-form for non-AWS services. Common values: 'auto' (R2), 'us-east-1' (MinIO)."
                    : "Pick from the list or type a custom value."
                }
                placeholder="us-east-1"
                disabled={locked}
                data={AWS_REGIONS}
                {...form.getInputProps("region")}
              />
            </>
          )}

          {type === "s3_compatible" && (
            <>
              <TextInput
                label="Endpoint URL"
                placeholder="https://<account>.r2.cloudflarestorage.com"
                required
                disabled={locked}
                {...form.getInputProps("endpoint_url")}
              />
              <Switch
                label="Use SSL"
                disabled={locked}
                {...form.getInputProps("use_ssl", { type: "checkbox" })}
              />
              <Switch
                label="Verify SSL"
                disabled={locked}
                {...form.getInputProps("verify_ssl", { type: "checkbox" })}
              />
              <Select
                label={
                  <Group gap={6} wrap="nowrap" component="span">
                    <span>Addressing style</span>
                    <Tooltip
                      label={
                        <>
                          How the bucket name is placed in the request URL —{" "}
                          <Code c="white" bg="dark.5">virtual</Code> puts it in
                          the host (<Code c="white" bg="dark.5">bucket.host</Code>),{" "}
                          <Code c="white" bg="dark.5">path</Code> puts it in
                          the path (<Code c="white" bg="dark.5">host/bucket</Code>).
                          Most managed S3 services use virtual; self-hosted /
                          on-prem services (MinIO, Ceph, SeaweedFS) usually need
                          path. <Code c="white" bg="dark.5">auto</Code> lets boto3
                          decide per-host.
                        </>
                      }
                      multiline
                      w={320}
                      withArrow
                      position="right"
                      color="dark"
                      c="white"
                      events={{ hover: true, focus: true, touch: true }}
                    >
                      <Info
                        size={14}
                        aria-label="More about addressing style"
                        style={{ cursor: "help", opacity: 0.6 }}
                      />
                    </Tooltip>
                  </Group>
                }
                data={[
                  { value: "auto", label: "auto (let boto3 decide)" },
                  { value: "virtual", label: "virtual (bucket.host) — most managed S3" },
                  { value: "path", label: "path (host/bucket) — MinIO, Ceph, on-prem" },
                ]}
                disabled={locked}
                {...form.getInputProps("addressing_style")}
              />
            </>
          )}

          <Select
            label="Encryption"
            description="Server-side encryption for uploads, copies, moves and new folders."
            data={ENCRYPTION_OPTIONS}
            allowDeselect={false}
            disabled={locked}
            error={form.errors.sse_type}
            value={form.values.sse_type ?? "off"}
            onChange={(value) =>
              form.setFieldValue(
                "sse_type",
                !value || value === "off" ? null : (value as AppRole["sse_type"]),
              )
            }
          />
          {form.values.sse_type === "SSE-KMS" && (
            <TextInput
              label="KMS key ID (optional)"
              placeholder={
                mode === "edit" && form.values.sse_kms_key_id_set
                  ? "Leave empty to keep the current key ID"
                  : "Leave empty for the bucket's default key"
              }
              description={secretsLocked}
              disabled={
                locked ||
                secretsLocked !== undefined ||
                form.values.sse_kms_key_id_clear === true
              }
              {...form.getInputProps("sse_kms_key_id")}
            />
          )}
          {form.values.sse_type === "SSE-KMS" &&
            mode === "edit" &&
            form.values.sse_kms_key_id_set && (
              <Checkbox
                label="Use the bucket's default key instead of the stored key ID"
                disabled={locked}
                {...form.getInputProps("sse_kms_key_id_clear", { type: "checkbox" })}
              />
            )}
          {form.values.sse_type === "SSE-C" && (
            <TextInput
              label="Key variable"
              description={
                form.values.sse_key_from_env
                  ? "Set in the environment. Temporary links are off for this role."
                  : `Set ${keyVariable} to exactly 32 bytes and restart ASM; until then this role can't read or write. Temporary links are off for this role.`
              }
              readOnly
              value={keyVariable}
            />
          )}
          <Switch
            label="Allow deleting files"
            description="Turn off to block deleting through ASM for everyone using this role, admins included. Uploading over an existing file is still possible."
            disabled={disabled}
            {...form.getInputProps("allow_delete", { type: "checkbox" })}
            checked={roleAllowsDelete(form.values)}
          />
          {invalidDeletePermission && (
            <Alert color="yellow" variant="light">
              This role's allow_delete value in config.json is not true/false; deleting is blocked until you save a choice.
            </Alert>
          )}
          {bucketAccess ? (
            <BucketAccessField
              form={form}
              disabled={disabled}
              confirmNone={mode === "edit"}
              onConfirming={bucketAccess.onConfirming}
            />
          ) : (
            <TagsInput
              label="Allowed buckets"
              description="Empty = All buckets the credentials can list. Required for R2 and other scoped tokens that cannot list all buckets. Leave empty only if your credentials have permission to list every bucket in the account."
              disabled={disabled}
              {...form.getInputProps("allowed_buckets")}
            />
          )}
        </>
      )}
    </Stack>
  );
}
