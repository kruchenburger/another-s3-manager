import {
  Alert,
  Button,
  Container,
  PasswordInput,
  Stack,
  Title,
} from "@mantine/core";
import { AlertTriangle, Info } from "lucide-react";
import { useForm } from "@mantine/form";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useChangeMyPassword } from "@/features/auth/hooks/useChangeMyPassword";
import { useMe } from "@/features/auth/hooks/useMe";
import { usePasswordPolicy } from "@/features/auth/hooks/usePasswordPolicy";
import {
  PasswordRequirementsList,
  meetsPolicy,
} from "@/components/Auth/PasswordRequirementsList";
import { runWithToasts } from "@/utils/mutationToast";
import { safeReturnTo } from "@/features/auth/utils/safeReturnTo";

export function ChangePasswordPage() {
  const navigate = useNavigate();
  const returnTo = safeReturnTo(
    new URLSearchParams(useLocation().search).get("return_to"),
  );
  const mutation = useChangeMyPassword();
  const { data: me } = useMe();
  const { data: policy, isError: policyFailed } = usePasswordPolicy();

  const form = useForm({
    initialValues: { current: "", next: "", confirm: "" },
    validate: {
      current: (value) => (value.length === 0 ? "Required" : null),
      next: (value) => {
        if (!policy) return null; // server is source of truth; let it through
        return meetsPolicy(value, policy)
          ? null
          : "Password does not meet policy";
      },
      confirm: (value, values) =>
        value === values.next ? null : "Does not match new password",
    },
  });

  if (me?.auth_source === "oidc") return <Navigate to="/" replace />;

  const handleSubmit = (values: typeof form.values): void => {
    runWithToasts(
      mutation,
      { current_password: values.current, new_password: values.next },
      "Password changed. Sign in again with your new password.",
      // A return target (the MCP app consent page) survives the forced re-sign-in.
      () =>
        navigate(
          returnTo === "/" ? "/login" : `/login?return_to=${encodeURIComponent(returnTo)}`,
          { replace: true },
        ),
    );
  };

  return (
    <Container size="xs" py="xl">
      <Stack gap="md">
        {me?.must_change_password && (
          <Alert color="yellow" icon={<Info size={16} />}>
            Your password was set or reset by an administrator. Please choose a
            new one before using the app.
          </Alert>
        )}
        <Title order={2}>Change password</Title>
        <form onSubmit={form.onSubmit(handleSubmit)}>
          <Stack gap="md">
            <PasswordInput
              label="Current password"
              required
              {...form.getInputProps("current")}
            />
            <PasswordInput
              label="New password"
              required
              {...form.getInputProps("next")}
            />
            {policy && (
              <PasswordRequirementsList
                password={form.values.next}
                policy={policy}
              />
            )}
            {policyFailed && (
              <Alert
                color="yellow"
                variant="light"
                icon={<AlertTriangle size={16} />}
              >
                Couldn't load password policy — the server will validate your
                new password on save.
              </Alert>
            )}
            <PasswordInput
              label="Confirm new password"
              required
              {...form.getInputProps("confirm")}
            />
            <Button
              type="submit"
              loading={mutation.isPending}
              disabled={!policy && !policyFailed}
            >
              Change password
            </Button>
          </Stack>
        </form>
      </Stack>
    </Container>
  );
}
