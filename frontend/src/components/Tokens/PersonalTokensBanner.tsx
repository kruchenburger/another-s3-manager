import { Alert, Anchor, Text } from "@mantine/core";
import { AlertCircle } from "lucide-react";
import { docsPage } from "@/constants/links";

/**
 * Shown on the MCP tokens page when the server's personal-token setting refuses this
 * account's tokens (spec 7). Says what happened, that the tokens are kept, and the way out.
 */
export function PersonalTokensBanner({ connectApps }: { connectApps: boolean }) {
  return (
    <Alert
      color="yellow"
      icon={<AlertCircle size={16} />}
      title="Personal tokens are turned off for your account"
    >
      <Text size="sm">
        The server settings don't allow personal MCP tokens for your account, so the
        tokens below don't work and you can't create new ones. They are kept and work
        again if the setting changes.
      </Text>
      {connectApps ? (
        <Text size="sm" mt="xs">
          Connect your MCP app with SSO instead: add this server's MCP address to the app
          and approve it in the browser.{" "}
          <Anchor href={docsPage("mcp-setup")} target="_blank" rel="noopener noreferrer">
            Connect with SSO
          </Anchor>
        </Text>
      ) : (
        <Text size="sm" mt="xs">
          Ask your administrator if you need MCP access.
        </Text>
      )}
    </Alert>
  );
}
