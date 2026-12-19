import { describe, it, expect } from "vitest";
import { render, screen, renderHook, within } from "@testing-library/react";
import { MantineProvider } from "@mantine/core";
import { useForm } from "@mantine/form";
import { RoleFormFields } from "@/components/Admin/RoleFormFields";
import type { AppRole } from "@/types/api";

function makeForm(initial: Partial<AppRole>) {
  // Hook must be invoked inside a renderHook so React state lives.
  const { result } = renderHook(() =>
    useForm<AppRole>({
      initialValues: {
        name: "",
        type: "default",
        use_ssl: true,
        verify_ssl: true,
        addressing_style: "auto",
        allowed_buckets: [],
        secret_access_key: "",
        ...initial,
      } as AppRole,
    }),
  );
  return result.current;
}

function renderFields(props: {
  initial?: Partial<AppRole>;
  step: "type" | "credentials" | "all";
  mode?: "create" | "edit";
  disabled?: boolean;
  lockReason?: string;
}) {
  const form = makeForm(props.initial ?? {});
  return render(
    <MantineProvider>
      <RoleFormFields
        form={form}
        step={props.step}
        mode={props.mode ?? "create"}
        disabled={props.disabled}
        lockReason={props.lockReason}
      />
    </MantineProvider>,
  );
}

describe("RoleFormFields", () => {
  describe('step="type"', () => {
    it("shows Name + Description + RoleTypePicker; hides credential fields", () => {
      renderFields({ step: "type" });
      expect(screen.getByLabelText(/^Name\s*\*?$/)).toBeInTheDocument();
      // Description is meta — moved here from Step 2 so it's filled once for any role type
      expect(screen.getByLabelText(/^description$/i)).toBeInTheDocument();
      expect(screen.getByText(/AWS credential chain/i)).toBeInTheDocument();
      expect(screen.queryByLabelText(/^access key id/i)).not.toBeInTheDocument();
      expect(screen.queryByLabelText(/^secret access key/i)).not.toBeInTheDocument();
      expect(screen.queryByLabelText(/^region/i)).not.toBeInTheDocument();
      expect(screen.queryByLabelText(/^endpoint url/i)).not.toBeInTheDocument();
      expect(screen.queryByLabelText(/^profile name/i)).not.toBeInTheDocument();
      expect(screen.queryByLabelText(/^role arn/i)).not.toBeInTheDocument();
    });
  });

  describe('step="credentials" with type=credentials', () => {
    it("shows credential + scope fields + RoleTypeSummary; hides Name and Description (meta is on Step 1)", () => {
      renderFields({ step: "credentials", initial: { type: "credentials" } });
      expect(screen.getByLabelText(/^access key id/i)).toBeInTheDocument();
      expect(screen.getByLabelText(/^secret access key/i)).toBeInTheDocument();
      // Autocomplete renders the input + dropdown options under the same label;
      // narrow to the input only.
      expect(screen.getByRole("combobox", { name: /^region/i })).toBeInTheDocument();
      expect(screen.getByRole("radiogroup", { name: /bucket access/i })).toBeInTheDocument();
      // RoleTypeSummary surfaces the picked type at the top of Step 2 so the
      // user doesn't have to remember it.
      expect(screen.getByText(/Static access key \+ secret/i)).toBeInTheDocument();
      expect(screen.getByText(/^selected$/i)).toBeInTheDocument();
      // Name + Description are meta — they live on Step 1, not Step 2
      expect(screen.queryByLabelText(/^name$/i)).not.toBeInTheDocument();
      expect(screen.queryByLabelText(/^description$/i)).not.toBeInTheDocument();
    });
  });

  describe('step="all" with type=s3_compatible', () => {
    it("shows everything: Name + RoleTypePicker + endpoint + SSL toggles + addressing style + creds + scope", () => {
      renderFields({ step: "all", initial: { type: "s3_compatible" } });
      expect(screen.getByLabelText(/^Name\s*\*?$/)).toBeInTheDocument();
      expect(screen.getByText(/AWS credential chain/i)).toBeInTheDocument();
      expect(screen.getByLabelText(/^endpoint url/i)).toBeInTheDocument();
      expect(screen.getByLabelText(/^use ssl/i)).toBeInTheDocument();
      expect(screen.getByLabelText(/^verify ssl/i)).toBeInTheDocument();
      expect(screen.getAllByLabelText(/^addressing style/i).length).toBeGreaterThan(0);
      expect(screen.getByLabelText(/^access key id/i)).toBeInTheDocument();
      expect(screen.getByLabelText(/^secret access key/i)).toBeInTheDocument();
      expect(screen.getByRole("combobox", { name: /^region/i })).toBeInTheDocument();
      expect(screen.getByRole("radiogroup", { name: /bucket access/i })).toBeInTheDocument();
      expect(screen.getByLabelText(/^description$/i)).toBeInTheDocument();
    });
  });

  describe("edit mode", () => {
    it("disables every radio in the RoleTypePicker (type cannot change in edit)", () => {
      renderFields({ step: "all", mode: "edit", initial: { type: "credentials" } });
      const radios = within(
        screen.getAllByRole("radiogroup")[0]!,
      ).getAllByRole("radio");
      expect(radios.length).toBe(5);
      radios.forEach((r) => expect(r).toBeDisabled());
    });

    it("disables Name input and shows the 'Cannot be changed' description in edit mode", () => {
      renderFields({ step: "all", mode: "edit", initial: { type: "default" } });
      expect(screen.getByLabelText(/^Name\s*\*?$/)).toBeDisabled();
      expect(screen.getByText(/cannot be changed after creation/i)).toBeInTheDocument();
    });

    it("makes the secret optional in edit mode (placeholder hints to leave empty)", () => {
      renderFields({ step: "credentials", mode: "edit", initial: { type: "credentials" } });
      const secret = screen.getByLabelText(/^secret access key/i) as HTMLInputElement;
      expect(secret.placeholder).toMatch(/leave empty to keep existing secret/i);
    });
  });
});


it.each(["default", "profile", "assume_role", "credentials", "s3_compatible"] as const)("defaults deletion on for %s", (type) => {
  renderFields({ step: "all", initial: { type } });
  expect(screen.getByRole("switch", { name: /^Allow deleting files/ })).toBeChecked();
});

it("preserves a disabled delete permission in read-only mode", () => {
  renderFields({ step: "all", initial: { allow_delete: false }, disabled: true });
  const control = screen.getByRole("switch", { name: /^Allow deleting files/ });
  expect(control).not.toBeChecked();
  expect(control).toBeDisabled();
  expect(screen.getByText(/admins included/)).toBeInTheDocument();
});


it.each([null, "false", 0, undefined])("renders present invalid delete value %s as off", (value) => {
  renderFields({ step: "all", initial: { allow_delete: value } as unknown as Partial<AppRole> });
  expect(screen.getByRole("switch", { name: /^Allow deleting files/ })).not.toBeChecked();
});

describe("RoleFormFields encryption", () => {
  it("shows no key fields while encryption is off", () => {
    renderFields({ step: "all", initial: { type: "default" } });
    expect(screen.getByDisplayValue("Off")).toBeInTheDocument();
    expect(screen.queryByLabelText(/KMS key ID/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Key variable/)).not.toBeInTheDocument();
  });

  it("SSE-KMS: optional key ID, with a keep-current hint when one is stored", () => {
    renderFields({
      step: "all",
      mode: "edit",
      initial: { type: "default", sse_type: "SSE-KMS", sse_kms_key_id: "", sse_kms_key_id_set: true },
    });
    expect(screen.getByLabelText(/KMS key ID \(optional\)/)).toHaveAttribute(
      "placeholder",
      "Leave empty to keep the current key ID",
    );
  });

  it("SSE-KMS on a new role: empty means the bucket's default key", () => {
    renderFields({ step: "all", initial: { type: "default", sse_type: "SSE-KMS" } });
    expect(screen.getByLabelText(/KMS key ID \(optional\)/)).toHaveAttribute(
      "placeholder",
      "Leave empty for the bucket's default key",
    );
  });

  it("SSE-C: the key variable is derived from the role name and read-only", () => {
    renderFields({ step: "all", initial: { type: "default", name: "team-a", sse_type: "SSE-C" } });
    const variable = screen.getByLabelText(/Key variable/);
    expect(variable).toHaveValue("ASM_SSE_KEY_TEAM_A");
    expect(variable).toHaveAttribute("readonly");
    expect(screen.queryByLabelText(/KMS key ID/)).not.toBeInTheDocument();
  });
});

describe("RoleFormFields operator-approved SSE-C role", () => {
  const managed: Partial<AppRole> = {
    type: "s3_compatible",
    name: "vault",
    endpoint_url: "https://minio:9000",
    sse_type: "SSE-C",
  };

  it("locks connection and encryption fields, keeps description, buckets and delete editable", () => {
    renderFields({ step: "all", mode: "edit", initial: managed, lockReason: "Approved." });
    expect(screen.getByText("Approved.")).toBeInTheDocument();
    expect(screen.getByLabelText(/Endpoint URL/)).toBeDisabled();
    expect(screen.getByLabelText(/Access key ID/)).toBeDisabled();
    expect(screen.getByLabelText("Verify SSL")).toBeDisabled();
    expect(screen.getByLabelText(/^Description/)).not.toBeDisabled();
    expect(screen.getByRole("switch", { name: /Allow deleting files/ })).not.toBeDisabled();
    expect(screen.getByLabelText(/Key variable/)).toHaveValue("ASM_SSE_KEY_VAULT");
  });

  it("says which variable the role needs", () => {
    renderFields({ step: "all", initial: managed });
    expect(
      screen.getByText(
        /works only while ASM_SSE_KEY_VAULT holds exactly 32 bytes; restart ASM after setting it/,
      ),
    ).toBeInTheDocument();
  });

  it("offers the bucket's default key when a KMS key ID is stored", () => {
    renderFields({
      step: "all",
      mode: "edit",
      initial: { type: "default", sse_type: "SSE-KMS", sse_kms_key_id_set: true },
    });
    expect(
      screen.getByLabelText("Use the bucket's default key instead of the stored key ID"),
    ).toBeInTheDocument();
  });
});
