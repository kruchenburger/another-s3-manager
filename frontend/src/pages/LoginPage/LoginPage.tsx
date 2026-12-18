import { useEffect, useState } from "react";
import {
  Alert,
  Collapse,
  Anchor,
  Button,
  Card,
  Group,
  PasswordInput,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useForm } from "@mantine/form";
import { AlertCircle, BookOpen, Github } from "lucide-react";
import { useNavigate, useLocation } from "react-router-dom";
import { CONSENT_PATH } from "@/features/oauth/consentRequest";
import { useLogin } from "@/features/auth/hooks/useLogin";
import { useMe } from "@/features/auth/hooks/useMe";
import { useAppInfo } from "@/hooks/useAppInfo";
import { CubeLogo } from "@/components/CubeLogo/CubeLogo";
import { DOCS_URL, GITHUB_URL } from "@/constants/links";
import { getErrorMessage } from "@/utils/apiError";
import classes from "./LoginPage.module.css";

import { safeReturnTo } from "@/features/auth/utils/safeReturnTo";
import { oidcStartUrl } from "@/features/auth/api/authApi";
import { useSessionIdentity } from "@/features/auth/hooks/useSessionIdentity";

interface LocationState {
  from?: string;
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Secure cookies are dropped over plain HTTP (browsers exempt only localhost). */
export function cookieDroppedOverHttp(
  cookieSecure: boolean | undefined,
  where: Pick<Location, "protocol" | "hostname"> = window.location,
): boolean {
  return (
    cookieSecure === true &&
    where.protocol === "http:" &&
    !LOCAL_HOSTS.has(where.hostname)
  );
}

const SSO_ERRORS: Record<string, string> = {
  expired: "This sign-in expired or was already used. Start a new sign-in.",
  no_access:
    "Your identity provider account has no matching ASM access. Contact your administrator.",
  disabled: "This ASM account is disabled. Contact your administrator.",
  idp_unavailable:
    "Your identity provider is unavailable. Start a new sign-in when it recovers.",
  invalid_token:
    "ASM could not verify this sign-in. Try again or contact your administrator.",
  username_conflict:
    "ASM could not create an account for this sign-in. Contact your administrator.",
  access_denied:
    "Your identity provider declined this sign-in. Start again if this was unexpected.",
  login_required: "Your identity provider requires a new sign-in. Try again.",
  OIDC_CLIENT_REJECTED:
    "Single sign-on is misconfigured. Ask your administrator to check the SSO client secret.",
};

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { data: me, isSuccess: meIsValid } = useMe();
  const { data: appInfo, isError: appInfoFailed } = useAppInfo();
  const login = useLogin();
  const [localOpen, setLocalOpen] = useState(false);
  const { blocked } = useSessionIdentity();
  const auth = appInfo?.auth;
  const returnTo = safeReturnTo(
    new URLSearchParams(location.search).get("return_to") ??
      (location.state as LocationState | null)?.from,
  );
  const ssoError = new URLSearchParams(location.search).get("sso_error");

  const appName = appInfo?.app_name ?? "Another S3 Manager";

  const form = useForm({
    initialValues: { username: "", password: "" },
    validate: {
      username: (v) => (v.trim().length === 0 ? "Username is required" : null),
      password: (v) => (v.length === 0 ? "Password is required" : null),
    },
  });

  // If already authenticated (e.g. user navigated back to /login), bounce to home.
  //
  // Gate on isSuccess, NOT just `me` being truthy: when a session expires, the
  // /api/me query keeps its last-good `data` while a background refetch (fired by
  // refetchOnWindowFocus when the user returns to the tab) errors with 401. At
  // that moment AuthGuard sees the error and redirects here, but `me` is still
  // the stale object — bouncing on `me` alone would send the user straight back
  // to the app, which redirects here again: a tight redirect loop that flickers
  // the address bar and freezes the page. isSuccess is false while the query is
  // in that errored state, so we stay on /login and let the user re-auth.
  useEffect(() => {
    if (me && meIsValid && !blocked) {
      const from = returnTo;
      navigate(from, { replace: true });
    }
  }, [me, meIsValid, returnTo, blocked, navigate]);

  const handleSubmit = form.onSubmit((values) => {
    login.mutate(values, {
      onSuccess: () => {
        const from = returnTo;
        navigate(from, { replace: true });
      },
    });
  });

  return (
    <div className={classes.shell}>
      <Card className={classes.card} padding="xl">
        <div className={classes.brand}>
          <CubeLogo size={96} mode="static" />
          <Title order={2}>{appName}</Title>
        </div>
        {returnTo === CONSENT_PATH && (
          <Text size="sm" c="dimmed" ta="center" mb="md">
            Sign in to review the app's request. Nothing is connected until you allow it.
          </Text>
        )}
        {!auth && (
          <Text size="sm" c="dimmed">
            {appInfoFailed
              ? "Sign-in options are unavailable. Reload this page to try again."
              : "Loading sign-in options…"}
          </Text>
        )}
        {cookieDroppedOverHttp(appInfo?.cookie_secure) && (
          <Alert color="yellow" icon={<AlertCircle size={16} />} mb="md">
            This page is open over plain HTTP, so your browser won't keep the
            sign-in. Open ASM over HTTPS, or set COOKIE_SECURE=false on a
            trusted network.
          </Alert>
        )}
        {auth?.oidc_enabled && (
          <Stack gap="sm" mb="md">
            <Button
              component="a"
              role="button"
              href={auth.oidc_available ? oidcStartUrl(returnTo) : undefined}
              aria-disabled={!auth.oidc_available}
              tabIndex={auth.oidc_available ? 0 : -1}
              disabled={!auth.oidc_available}
              fullWidth
            >
              Sign in with {auth.oidc_display_name}
            </Button>
            {!auth.oidc_available && (
              <Alert color="yellow">
                SSO is unavailable. Try again shortly or contact your
                administrator.
              </Alert>
            )}
            {ssoError && !(me && meIsValid) && (
              <Alert color="red">
                {SSO_ERRORS[ssoError] ??
                  "Sign-in could not be completed. Start a new sign-in or contact your administrator."}
              </Alert>
            )}
          </Stack>
        )}
        {auth?.local_login === "admins" && (
          <Button
            variant="subtle"
            fullWidth
            onClick={() => setLocalOpen(!localOpen)}
            aria-expanded={localOpen}
          >
            Local administrator sign-in
          </Button>
        )}
        {(auth?.local_login === "all" || auth?.local_login === "admins") && (
          <Collapse
            keepMounted={false}
            expanded={auth.local_login === "all" || localOpen}
          >
            <form onSubmit={handleSubmit}>
              <Stack gap="sm">
                {login.isError && (
                  <Alert color="red" icon={<AlertCircle size={16} />}>
                    {getErrorMessage(login.error)}
                  </Alert>
                )}
                <TextInput
                  label="Username"
                  autoComplete="username"
                  autoFocus
                  {...form.getInputProps("username")}
                />
                <PasswordInput
                  label="Password"
                  autoComplete="current-password"
                  {...form.getInputProps("password")}
                />
                {/* Subtle variant matches the mockup — the login card already
                has plenty of weight from the brand stack at the top, so a
                solid-blue CTA fights for attention. `subtle` reads as the
                primary affordance without becoming the focal point. */}
                <Button
                  type="submit"
                  fullWidth
                  loading={login.isPending}
                  variant="subtle"
                  mt="xs"
                >
                  Sign in
                </Button>
              </Stack>
            </form>
          </Collapse>
        )}
      </Card>
      <Group justify="center" gap="xs" mt="md" className={classes.footer}>
        {appInfo?.app_version && (
          <>
            <Text size="xs" c="dimmed" ff="monospace">
              v{appInfo.app_version}
            </Text>
            <Text size="xs" c="dimmed">
              ·
            </Text>
          </>
        )}
        <Anchor
          href={GITHUB_URL}
          target="_blank"
          rel="noopener noreferrer"
          size="xs"
          c="dimmed"
        >
          <Group gap={4} wrap="nowrap" align="center">
            {/* Inline Github mark next to the link so the footer reads as
                a clickable affordance instead of bare grey text. Matches
                the mockup in design/footer-mockup.png. Sized 12 to align
                with the xs-size text x-height; aria-hidden because the
                link label already says "GitHub". */}
            <Github size={12} aria-hidden="true" />
            <span>Source on GitHub</span>
          </Group>
        </Anchor>
        <Text size="xs" c="dimmed">
          ·
        </Text>
        <Anchor
          href={DOCS_URL}
          target="_blank"
          rel="noopener noreferrer"
          size="xs"
          c="dimmed"
        >
          <Group gap={4} wrap="nowrap" align="center">
            <BookOpen size={12} aria-hidden="true" />
            <span>Documentation</span>
          </Group>
        </Anchor>
      </Group>
    </div>
  );
}
