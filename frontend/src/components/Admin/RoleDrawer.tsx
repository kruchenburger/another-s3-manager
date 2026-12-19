import {
  Alert,
  Button,
  Drawer,
  Group,
  JsonInput,
  Stack,
  Stepper,
  Title,
} from "@mantine/core";
import { useEffect, useState, type ReactNode } from "react";
import { useForm } from "@mantine/form";
import { notifications } from "@mantine/notifications";
import {
  managedRoleEdit,
  roleAllowsDelete,
  sseKeyEnvError,
  stripIrrelevantFields,
} from "@/features/admin/api/roleShape";
import {
  bucketAccess,
  connectionLock,
  isVersioned,
  KEY_HINT,
  keyIsUnusable,
  roleProblem,
} from "@/features/admin/configState";
import { RoleFormFields } from "@/components/Admin/RoleFormFields";
import type { AppConfig, AppRole } from "@/types/api";

const REDACTED = "***REDACTED***";

// Empty defaults used both for initial mount and to reset the form when the
// drawer reopens in create mode after an edit. We can't use form.reset() for
// that case: setInitialValues during the previous edit-open replaced the
// stored "initial" snapshot with the edited role's values, and reset() would
// restore those — leaking the previous role's data into the create form.
const EMPTY_ROLE = {
  allow_delete: true,
  name: "",
  type: "default",
  description: "",
  use_ssl: true,
  verify_ssl: true,
  addressing_style: "auto",
  allowed_buckets: [],
  // Every field must have an explicit empty value here, otherwise setValues()
  // leaves whatever the form held from a previous edit-mode session in place
  // (Mantine setValues merges keys; missing keys become undefined, and a
  // controlled TextInput keeps showing its prior string). This bit us with
  // `description` after Edit → close → Add Role.
  secret_access_key: "",
  access_key_id: "",
  profile_name: "",
  role_arn: "",
  endpoint_url: "",
  region: "",
  sse_type: null,
  sse_kms_key_id: "",
  sse_customer_key_env: "",
  sse_kms_key_id_set: false,
  sse_kms_key_id_clear: false,
  sse_key_from_env: false,
  bucket_access: undefined,
} as AppRole;

/** A stored role that can't be used may hold a value of any type: the form takes none it can't show. */
function isShowable(key: string, value: unknown): boolean {
  if (key === "allowed_buckets") {
    return Array.isArray(value) && value.every((v) => typeof v === "string");
  }
  if (key === "sse_type") return typeof value === "string";
  const empty = (EMPTY_ROLE as unknown as Record<string, unknown>)[key];
  return empty === undefined || typeof value === typeof empty;
}

interface RoleDrawerProps {
  opened: boolean;
  mode: "create" | "edit";
  initialRole?: AppRole;
  config: AppConfig | undefined;
  readOnly: boolean;
  onClose: () => void;
  onSubmit: (role: AppRole, opts: RoleSubmitOptions) => void;
  loading?: boolean;
  /** Shown above the buttons of the open form (a draft that can't be saved any more). */
  notice?: ReactNode;
  saveBlocked?: boolean;
  /** Moves when the admin drops the draft: the form starts again from `initialRole`. */
  revision?: number;
  /** A dialog of the page covers the drawer, so Escape is not for the drawer. */
  covered?: boolean;
}

export interface RoleSubmitOptions {
  mode: "create" | "edit";
  previousName?: string;
  /** The role is the received one plus the fields that stay editable on a locked connection. */
  connectionLocked?: boolean;
}

/**
 * Unified Drawer for creating and editing roles.
 *
 * Create mode: 3-step Stepper (Choose type / Scope & details / Review & save).
 * Edit mode: single-page form with the picker locked to the role's type.
 *
 * Validators are mostly shared with the legacy RoleNewPage. The format checks
 * (AKIA-only access_key_id, ARN regex) run only when mode === "create" — a
 * legacy role saved before those checks landed (e.g. an ASIA-prefixed key)
 * must not be blocked from re-saving in edit mode. Presence checks ("Required")
 * still run in both modes EXCEPT for secret_access_key, whose presence check
 * is create-only because the drawer surfaces the field empty on edit (see the
 * `secret merge` note below) and the parent re-attaches the original.
 *
 * The drawer owns no URL routing — opening, closing, and routing are the
 * parent's job. It also does NOT merge secrets: in edit mode the drawer emits
 * whatever the user typed (or "" if they didn't), and the parent merges with
 * the existing role's secret_access_key before saving.
 */
export function RoleDrawer({
  opened,
  mode,
  initialRole,
  config,
  readOnly,
  onClose,
  onSubmit,
  loading,
  notice,
  saveBlocked,
  revision,
  covered,
}: RoleDrawerProps) {
  const [active, setActive] = useState(0);
  const [confirming, setConfirming] = useState(false);
  const versioned = isVersioned(config);
  const lockReason =
    (mode === "edit" && initialRole && connectionLock(initialRole, config)) ||
    undefined;
  const secretsLocked = keyIsUnusable(config) ? KEY_HINT : undefined;
  const problem = mode === "edit" && initialRole ? roleProblem(initialRole, config) : null;
  const bucketChoice = versioned ? { onConfirming: setConfirming } : undefined;

  const form = useForm<AppRole>({
    initialValues: { ...EMPTY_ROLE },
    validate: {
      name: (v) => (!v || v.trim().length === 0 ? "Required" : null),
      profile_name: (v, values) =>
        values.type === "profile" && (!v || v.trim().length === 0)
          ? "Required for profile type"
          : null,
      role_arn: (v, values) => {
        if (values.type !== "assume_role") return null;
        if (!v || v.trim().length === 0) return "Required for assume_role type";
        // Format check is create-only — editing a legacy role with an
        // out-of-spec ARN must not block save.
        if (mode !== "create") return null;
        // IAM Role ARN: arn:aws:iam::<12-digit-account>:role/<RoleName>
        // Allows aws-cn / aws-us-gov partitions and role-paths.
        if (!/^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@/-]+$/.test(v.trim())) {
          return "Must look like arn:aws:iam::<account-id>:role/<RoleName>";
        }
        return null;
      },
      access_key_id: (v, values) => {
        const required =
          values.type === "credentials" || values.type === "s3_compatible";
        if (!required) return null;
        if (!v || v.trim().length === 0) return "Required";
        // Same rationale as role_arn: format check create-only. A legacy
        // ASIA-prefixed credentials role saved before the AKIA-only check
        // landed must still be editable without rewriting the key.
        if (mode !== "create") return null;
        // Format check applies only to plain AWS credentials. S3-compatible
        // services (R2, MinIO, Wasabi…) use arbitrary key formats.
        if (
          values.type === "credentials" &&
          !/^AKIA[A-Z0-9]{16}$/.test(v.trim())
        ) {
          return "Static AWS access key IDs start with AKIA followed by 16 uppercase chars. For temporary STS credentials use the 'STS assume role' type.";
        }
        return null;
      },
      secret_access_key: (v, values) =>
        (values.type === "credentials" || values.type === "s3_compatible") &&
        mode === "create" &&
        (!v || v.trim().length === 0)
          ? "Required"
          : null,
      endpoint_url: (v, values) =>
        values.type === "s3_compatible" && (!v || v.trim().length === 0)
          ? "Required for s3_compatible type"
          : null,
      allowed_buckets: (v, values) =>
        values.bucket_access === "selected" && !v?.length
          ? "Select at least one bucket, or choose No buckets."
          : null,
      sse_type: (v, values) => {
        if (v !== "SSE-C") return null;
        if (values.type === "s3_compatible" && values.verify_ssl === false) {
          return "SSE-C sends the key with every request; turn Verify SSL on (trust a self-signed endpoint with AWS_CA_BUNDLE)";
        }
        const others = (config?.roles ?? []).filter(
          (r) => r.name !== (initialRole?.name ?? values.name) && !r.managed_by_env,
        );
        return sseKeyEnvError(values.name, others);
      },
    },
  });

  // Populate form when the drawer opens or its inputs change.
  //
  // Edit mode: load the role's values into the form. secret_access_key is
  // surfaced as empty (placeholder hints "leave blank to preserve"); the
  // parent re-attaches the original secret on submit.
  //
  // Create mode: explicitly reseed initial values + current values from
  // EMPTY_ROLE. We can't rely on form.reset() because a previous edit-open
  // called setInitialValues(role) which moved the stored baseline to the
  // edited role. reset() would restore that baseline — leaking the prior
  // role's data into the create form when the user clicks Edit -> Add Role.
  useEffect(() => {
    if (!opened) return;
    if (mode === "edit" && initialRole) {
      // Build the populated payload from EMPTY_ROLE up. Strip any keys whose
      // value is null or undefined on initialRole (e.g. an absent
      // `description` from the API, a legacy `allowed_buckets: null`) —
      // Mantine's setInitialValues / setValues silently drop undefined keys
      // when merging (leaving the previously-edited role's value in form
      // state), and `null` would propagate into form state as-is, breaking
      // controls like TagsInput that expect an array. Stripping both forces
      // EMPTY_ROLE's empty defaults to win for any field the API omits or
      // explicitly nulls. Regression test:
      // "clears stale description even when the next role has
      // description=undefined".
      const cleanedInitial: Partial<AppRole> = Object.fromEntries(
        Object.entries(initialRole).filter(
          ([key, v]) =>
            v !== undefined &&
            v !== null &&
            (initialRole.available !== false || isShowable(key, v)),
        ),
      ) as Partial<AppRole>;
      const populated: AppRole = {
        ...EMPTY_ROLE,
        ...cleanedInitial,
        // Missing is the legacy default; malformed values must never enable deletion.
        allow_delete: roleAllowsDelete(initialRole),
        secret_access_key: "",
        // Hidden by the API like the secret: blank keeps the stored key ID.
        sse_type: cleanedInitial.sse_type ?? null,
        sse_kms_key_id: "",
        sse_kms_key_id_clear: false,
        bucket_access: versioned ? bucketAccess(initialRole) : undefined,
      };
      form.setInitialValues(populated);
      form.setValues(populated);
    } else if (mode === "create") {
      const fresh: AppRole = {
        ...EMPTY_ROLE,
        bucket_access: versioned ? "all" : undefined,
      };
      form.setInitialValues(fresh);
      form.setValues(fresh);
      form.clearErrors();
      setActive(0);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [opened, mode, initialRole, revision]);

  const goNext = (): void => {
    // Step 1 → validate name only. Don't run full form.validate() here — that
    // would also flag still-empty credential fields whose Step 2 inputs the
    // user hasn't seen yet.
    if (active === 0) {
      const nameResult = form.validateField("name");
      if (nameResult.hasError) return;
      setActive(1);
      return;
    }
    if (active === 1) {
      const result = form.validate();
      if (result.hasErrors) return;
    }
    setActive((a) => Math.min(a + 1, 2));
  };

  const goPrev = (): void => {
    setActive((a) => Math.max(a - 1, 0));
  };

  const onCreate = (): void => {
    if (!config) return;
    if (config.roles.some((r) => r.name === form.values.name)) {
      notifications.show({
        message: `A role named "${form.values.name}" already exists.`,
        color: "red",
      });
      setActive(0);
      return;
    }
    onSubmit(stripIrrelevantFields(form.values), { mode: "create" });
  };

  const onEditFormSubmit = form.onSubmit((values) => {
    // A role whose SSE-C key is in the environment goes back as received, plus the three
    // editable fields; the parent's stripIrrelevantFields passes it through unchanged.
    // The same goes for a connection the operator approved.
    const connectionLocked = versioned
      ? lockReason !== undefined
      : initialRole?.sse_key_from_env === true;
    const role =
      initialRole && connectionLocked
        ? managedRoleEdit(initialRole, values)
        : // With versions only the approval locks a connection, not where its key is kept.
          stripIrrelevantFields(
            versioned ? { ...values, sse_key_from_env: false } : values,
          );
    onSubmit(role, {
      mode: "edit",
      previousName: initialRole?.name,
      ...(lockReason ? { connectionLocked: true } : {}),
    });
  });

  // Build the preview JSON with secret masked. Strip fields not applicable to
  // the chosen type — otherwise switching from credentials → default would
  // leave stale credentials in the preview that don't match what `onCreate`
  // actually persists.
  const previewRole = stripIrrelevantFields({ ...form.values });
  if (previewRole.secret_access_key) {
    previewRole.secret_access_key = REDACTED;
  }
  if (previewRole.sse_kms_key_id) {
    previewRole.sse_kms_key_id = REDACTED;
  }
  const previewJson = JSON.stringify(previewRole, null, 2);

  return (
    <Drawer
      opened={opened}
      onClose={onClose}
      closeOnEscape={!confirming && !covered}
      position="right"
      size="xl"
      title={
        mode === "create"
          ? "Create role"
          : `Edit role: ${initialRole?.name ?? ""}`
      }
      // Make the drawer body a flex column so the form can stretch and the
      // footer can stick to the bottom regardless of content height.
      // `calc(100% - 60px)` accounts for the Mantine Drawer header.
      styles={{
        body: {
          display: "flex",
          flexDirection: "column",
          height: "calc(100% - 60px)",
          overflow: "hidden",
        },
      }}
    >
      {mode === "create" ? (
        <>
          <Stack
            gap="md"
            style={{ flex: 1, overflowY: "auto", paddingRight: 4 }}
          >
            <Stepper
              active={active}
              // Allow only stepping back — forward navigation goes through
              // goNext which validates.
              onStepClick={(s) => {
                if (s < active && !loading) setActive(s);
              }}
            >
              <Stepper.Step label="Choose type" description="Pick role kind">
                <Stack gap="md" mt="md">
                  <RoleFormFields
                    form={form}
                    disabled={readOnly}
                    mode="create"
                    step="type"
                  />
                </Stack>
              </Stepper.Step>
              <Stepper.Step
                label="Scope & details"
                description="Buckets, credentials, description"
              >
                <Stack gap="md" mt="md">
                  <RoleFormFields
                    form={form}
                    disabled={readOnly}
                    mode="create"
                    step="credentials"
                    secretsLocked={secretsLocked}
                    bucketAccess={bucketChoice}
                  />
                </Stack>
              </Stepper.Step>
              <Stepper.Step
                label="Review & save"
                description="Confirm and save"
              >
                <Stack gap="md" mt="md">
                  <Title order={4}>Review</Title>
                  <JsonInput
                    label="Role JSON (secrets masked)"
                    autosize
                    minRows={8}
                    value={previewJson}
                    readOnly
                  />
                </Stack>
              </Stepper.Step>
            </Stepper>
            {notice}
          </Stack>
          <div
            style={{
              paddingTop: 12,
              marginTop: 12,
              borderTop: "1px solid var(--mantine-color-default-border)",
            }}
          >
            <Group justify="space-between">
              <Button variant="subtle" onClick={onClose}>
                Cancel
              </Button>
              <Group>
                {active > 0 && (
                  <Button variant="subtle" onClick={goPrev} disabled={loading}>
                    Previous
                  </Button>
                )}
                {active < 2 && <Button onClick={goNext}>Next</Button>}
                {active === 2 && (
                  <Button
                    onClick={onCreate}
                    loading={loading}
                    disabled={loading || saveBlocked}
                  >
                    Save role
                  </Button>
                )}
              </Group>
            </Group>
          </div>
        </>
      ) : (
        <form
          onSubmit={onEditFormSubmit}
          style={{
            display: "flex",
            flexDirection: "column",
            flex: 1,
            minHeight: 0,
          }}
        >
          <Stack
            gap="md"
            style={{ flex: 1, overflowY: "auto", paddingRight: 4 }}
          >
            {problem && (
              <Alert color="yellow" title={problem.label}>
                {problem.hint}
              </Alert>
            )}
            <RoleFormFields
              form={form}
              disabled={readOnly}
              mode="edit"
              connectionLocked={
                versioned
                  ? lockReason !== undefined
                  : initialRole?.sse_key_from_env === true
              }
              lockReason={lockReason}
              secretsLocked={secretsLocked}
              bucketAccess={bucketChoice}
              invalidDeletePermission={
                initialRole !== undefined &&
                Object.prototype.hasOwnProperty.call(initialRole, "allow_delete") &&
                typeof initialRole.allow_delete !== "boolean"
              }
              step="all"
            />
            {notice}
          </Stack>
          <div
            style={{
              paddingTop: 12,
              marginTop: 12,
              borderTop: "1px solid var(--mantine-color-default-border)",
            }}
          >
            <Group justify="space-between">
              <Button variant="subtle" onClick={onClose}>
                Cancel
              </Button>
              <Button
                type="submit"
                disabled={readOnly || loading || saveBlocked}
                loading={loading}
              >
                Save changes
              </Button>
            </Group>
          </div>
        </form>
      )}
    </Drawer>
  );
}
