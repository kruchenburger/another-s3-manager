import { Stack, Text, Title } from "@mantine/core";
import { useLocation } from "react-router-dom";
import { AuthCard } from "@/components/AuthCard/AuthCard";
import { oauthStateText } from "@/features/oauth/oauthCopy";

/**
 * /oauth/error?code=<CODE>: where the server sends an app connection it refused before
 * the app's return address was checked. Only fixed codes arrive; anything else reads as
 * a malformed request, and nothing from the address is shown.
 */
export function OAuthErrorPage() {
  const code = new URLSearchParams(useLocation().search).get("code");
  const text = oauthStateText(code);
  return (
    <AuthCard>
      <Stack gap="sm" role="status">
        <Title order={3}>{text.title}</Title>
        <Text c="dimmed">{text.message}</Text>
      </Stack>
    </AuthCard>
  );
}
