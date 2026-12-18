import { useEffect, useState, type ReactNode } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Group,
  Loader,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import { AlertCircle, ShieldAlert } from "lucide-react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { AuthCard } from "@/components/AuthCard/AuthCard";
import { oidcStartUrl } from "@/features/auth/api/authApi";
import { useLogout } from "@/features/auth/hooks/useLogout";
import { useMe } from "@/features/auth/hooks/useMe";
import { useSessionIdentity } from "@/features/auth/hooks/useSessionIdentity";
import {
  CONSENT_PATH,
  captureConsentRequest,
  clearConsentRequest,
} from "@/features/oauth/consentRequest";
import { useOAuthDecision } from "@/features/oauth/hooks/useOAuthDecision";
import { useOAuthRequest } from "@/features/oauth/hooks/useOAuthRequest";
import {
  clientLabel,
  destinationLabel,
  oauthStateText,
  refusalText,
} from "@/features/oauth/oauthCopy";
import { useAppInfo } from "@/hooks/useAppInfo";
import type { MeResponse, OAuthRequestInfo } from "@/types/api";
import { ApiError, getErrorCode, getErrorMessage } from "@/utils/apiError";
import { formatLocaleDateTime } from "@/utils/formatDate";

/** Codes whose state is final for this request: the app has to start again. */
const FINAL_CODES = new Set([
  "OAUTH_REQUEST_EXPIRED",
  "OAUTH_REQUEST_DECIDED",
  "OAUTH_OTHER_BROWSER",
]);

function errorReason(error: unknown): string | null {
  if (!(error instanceof ApiError)) return null;
  const detail = (error.body as { detail?: { reason?: unknown } } | null)
    ?.detail;
  return detail && typeof detail.reason === "string" ? detail.reason : null;
}

/** The fixed state code for a failed consent read or decision, or null when it is unknown. */
export function consentErrorCode(
  error: unknown,
  mcp: MeResponse["mcp"],
): string | null {
  const code = getErrorCode(error);
  if (code === "OAUTH_UNAVAILABLE" || (error instanceof ApiError && error.status === 404 && !code)) {
    return mcp && !mcp.enabled ? "MCP_OFF" : "OAUTH_OFF";
  }
  if (code && (FINAL_CODES.has(code) || code === "BUSY")) return code;
  return null;
}

function stateLine(code: string): string {
  const text = oauthStateText(code);
  return `${text.title}. ${text.message}`;
}

/** The inline text for a decision error the page does not turn into a whole state. */
function decisionErrorText(error: unknown, mcp: MeResponse["mcp"]): string | null {
  if (!error) return null;
  if (!(error instanceof ApiError)) {
    // The session coordinator refused it: the account changed in another tab.
    return "Your sign-in changed in another tab. Reload this page.";
  }
  const state = consentErrorCode(error, mcp);
  // A busy decision keeps the request, so the buttons stay and the person retries here.
  if (state === "BUSY") return stateLine("DECISION_BUSY");
  if (state) return null;
  const code = getErrorCode(error);
  if (code === "OAUTH_RECENT_SIGN_IN_REQUIRED" || code === "PASSWORD_CHANGE_REQUIRED") return null;
  return getErrorMessage(error);
}

function Waiting({ label }: { label: string }) {
  return (
    <Group gap="sm" justify="center" aria-busy="true" aria-live="polite" py="md">
      <Loader size="sm" />
      <Text size="sm" c="dimmed">
        {label}
      </Text>
    </Group>
  );
}

function StateMessage({
  title,
  message,
  children,
}: {
  title: string;
  message: string;
  children?: ReactNode;
}) {
  return (
    <Stack gap="sm" role="status">
      <Title order={3}>{title}</Title>
      <Text c="dimmed">{message}</Text>
      {children}
    </Stack>
  );
}

/**
 * /oauth/consent: approve or deny an MCP app connecting to this account (spec 5.4, 9).
 *
 * The request ID comes in the URL fragment and is kept in sessionStorage across the
 * sign-in round trip; the API binds the decision to this browser and this session.
 */
export function OAuthConsentPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const [requestId] = useState(() => captureConsentRequest(location.hash));
  const me = useMe();
  const { blocked } = useSessionIdentity();
  const { data: appInfo } = useAppInfo();
  const logout = useLogout();
  const [allowWrite, setAllowWrite] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [finalCode, setFinalCode] = useState<string | null>(null);
  const [refusalOverride, setRefusalOverride] = useState<string | null>(null);
  const [ssoUnavailable, setSsoUnavailable] = useState(false);

  const mcp = me.data?.mcp;
  const mustChangePassword =
    me.data?.auth_source !== "oidc" && me.data?.must_change_password === true;
  const blockedBySettings = mcp !== undefined && (!mcp.enabled || !mcp.connect_apps);
  const request = useOAuthRequest(
    requestId,
    me.isSuccess && !mustChangePassword && !blockedBySettings,
  );
  const decision = useOAuthDecision(requestId);

  const authError =
    (me.error instanceof ApiError && me.error.isAuthError()) ||
    (request.error instanceof ApiError && request.error.isAuthError()) ||
    (decision.error instanceof ApiError && decision.error.isAuthError());

  // Drop the fragment from the address bar once the ID is stored (not while the page
  // is sending the visitor to sign in: that navigation wins).
  useEffect(() => {
    if (location.hash && !authError) navigate(CONSENT_PATH, { replace: true });
  }, [location.hash, authError, navigate]);

  const signOutAndContinue = () => {
    logout.mutate(undefined, {
      onSettled: () =>
        navigate("/login", { replace: true, state: { from: CONSENT_PATH } }),
    });
  };

  // Repeat the way this session signed in: an admin who used the password while SSO
  // is down must not be sent to SSO.
  const confirmItsYou = () => {
    if (me.data?.session_amr === "oidc") {
      if (appInfo?.auth?.oidc_available === true) {
        window.location.assign(oidcStartUrl(CONSENT_PATH));
      } else {
        setSsoUnavailable(true);
      }
      return;
    }
    signOutAndContinue();
  };

  const decide = (approve: boolean) => {
    setRefusalOverride(null);
    decision.mutate(
      { approve, allow_write: approve && allowWrite },
      {
        onSuccess: ({ redirect }) => {
          clearConsentRequest();
          setLeaving(true);
          window.location.assign(redirect);
        },
        onError: (error) => {
          const code = getErrorCode(error);
          if (code === "OAUTH_RECENT_SIGN_IN_REQUIRED") {
            void request.refetch();
            return;
          }
          if (code === "PASSWORD_CHANGE_REQUIRED") {
            // Reset mid-consent: reload the account so the page offers the password change.
            void me.refetch();
            return;
          }
          if (code === "OAUTH_NOT_ALLOWED" || code === "OAUTH_GRANT_LIMIT") {
            setRefusalOverride(errorReason(error) ?? "NOT_ALLOWED");
            return;
          }
          const state = consentErrorCode(error, mcp);
          if (state && state !== "BUSY") setFinalCode(state);
        },
      },
    );
  };

  if (authError) {
    return <Navigate to="/login" replace state={{ from: CONSENT_PATH }} />;
  }

  let body: ReactNode;
  const readCode = request.error ? consentErrorCode(request.error, mcp) : null;
  const stateCode =
    finalCode ??
    (!requestId
      ? "OAUTH_REQUEST_EXPIRED"
      : mcp && !mcp.enabled
        ? "MCP_OFF"
        : mcp && !mcp.connect_apps
          ? "OAUTH_OFF"
          : readCode);

  if (leaving) {
    body = <Waiting label="Returning you to the app…" />;
  } else if (blocked) {
    // Another tab is switching accounts; wait for the session to settle (as AuthGuard does).
    body = <Waiting label="Checking your sign-in…" />;
  } else if (me.isPending) {
    body = <Waiting label="Loading the request…" />;
  } else if (me.error) {
    body = (
      <StateMessage title="Couldn't load your account" message={getErrorMessage(me.error)}>
        <Button variant="default" onClick={() => void me.refetch()}>
          Try again
        </Button>
      </StateMessage>
    );
  } else if (stateCode) {
    const text = oauthStateText(stateCode);
    body = <StateMessage title={text.title} message={text.message} />;
  } else if (mustChangePassword) {
    const text = oauthStateText("PASSWORD_CHANGE");
    body = (
      <StateMessage title={text.title} message={text.message}>
        <Group gap="sm">
          <Button
            component={Link}
            to={`/change-password?return_to=${encodeURIComponent(CONSENT_PATH)}`}
          >
            Change password
          </Button>
          <Button variant="default" onClick={signOutAndContinue} loading={logout.isPending}>
            Sign out and continue
          </Button>
        </Group>
      </StateMessage>
    );
  } else if (request.isPending) {
    body = <Waiting label="Loading the request…" />;
  } else if (request.error) {
    body = (
      <StateMessage
        title="Couldn't load this request"
        message={getErrorMessage(request.error)}
      >
        <Button variant="default" onClick={() => void request.refetch()}>
          Try again
        </Button>
      </StateMessage>
    );
  } else {
    const info = request.data;
    const refusal = refusalOverride ?? (info.allowed ? null : info.refusal);
    body =
      refusal !== null ? (
        <RefusalState
          refusal={refusal}
          ssoName={
            appInfo?.auth?.oidc_available ? appInfo.auth.oidc_display_name : null
          }
          onSignOut={signOutAndContinue}
          signingOut={logout.isPending}
        />
      ) : (
        <ConsentForm
          info={info}
          allowWrite={allowWrite}
          onAllowWriteChange={setAllowWrite}
          onApprove={() => decide(true)}
          onDeny={() => decide(false)}
          onConfirmItsYou={confirmItsYou}
          onSignOut={signOutAndContinue}
          pending={decision.isPending ? (decision.variables?.approve ? "approve" : "deny") : null}
          signingOut={logout.isPending}
          error={ssoUnavailable ? stateLine("SSO_UNAVAILABLE") : decisionErrorText(decision.error, mcp)}
        />
      );
  }

  return <AuthCard>{body}</AuthCard>;
}

function RefusalState({
  refusal,
  ssoName,
  onSignOut,
  signingOut,
}: {
  refusal: string;
  ssoName: string | null;
  onSignOut: () => void;
  signingOut: boolean;
}) {
  return (
    <StateMessage title="You can't connect this app" message={refusalText(refusal)}>
      {refusal === "PASSWORD_SIGN_IN_NOT_ALLOWED" && ssoName && (
        <Button component="a" href={oidcStartUrl(CONSENT_PATH)}>
          Sign in with {ssoName}
        </Button>
      )}
      {refusal === "ADMIN_NOT_ALLOWED" && (
        <Button variant="default" onClick={onSignOut} loading={signingOut}>
          Sign out and continue
        </Button>
      )}
      {refusal === "GRANT_LIMIT" && (
        <Button component={Link} to="/api-tokens" variant="default">
          Open MCP tokens
        </Button>
      )}
    </StateMessage>
  );
}

function ConsentForm({
  info,
  allowWrite,
  onAllowWriteChange,
  onApprove,
  onDeny,
  onConfirmItsYou,
  onSignOut,
  pending,
  signingOut,
  error,
}: {
  info: OAuthRequestInfo;
  allowWrite: boolean;
  onAllowWriteChange: (value: boolean) => void;
  onApprove: () => void;
  onDeny: () => void;
  onConfirmItsYou: () => void;
  onSignOut: () => void;
  pending: "approve" | "deny" | null;
  signingOut: boolean;
  error: string | null;
}) {
  const until = formatLocaleDateTime(
    new Date(Date.now() + info.access_days * 86_400_000).toISOString(),
  );
  const roles = info.account.roles;
  const busy = pending !== null || signingOut;
  return (
    <Stack gap="md">
      {info.client_kind === "unknown" ? (
        // An unknown app's name is only what it claims: quote it and lead with the warning.
        <Stack gap="xs">
          <Title order={3}>Connect “{info.client_name}”?</Title>
          <Alert color="yellow" icon={<ShieldAlert size={16} />}>
            <Text size="sm" style={{ overflowWrap: "anywhere" }}>
              {clientLabel(info)}
            </Text>
          </Alert>
        </Stack>
      ) : (
        <Stack gap={4}>
          <Title order={3}>Connect {info.client_name}?</Title>
          <Text size="sm" c="dimmed">
            {clientLabel(info)}
          </Text>
        </Stack>
      )}

      <Stack gap={0}>
        <Text size="sm">After you approve, access goes to</Text>
        <Text size="xl" fw={700} style={{ overflowWrap: "anywhere" }}>
          {destinationLabel(info.redirect_host)}
        </Text>
      </Stack>

      <Group gap="xs" wrap="wrap">
        <Text size="sm">
          Signed in as <strong>{info.account.username}</strong> · {roles}{" "}
          {roles === 1 ? "role" : "roles"}
        </Text>
        <Button
          variant="subtle"
          size="compact-sm"
          onClick={onSignOut}
          loading={signingOut}
          disabled={pending !== null}
        >
          Not you? Sign out and continue
        </Button>
      </Group>

      {roles === 0 && (
        <Alert color="yellow" icon={<AlertCircle size={16} />}>
          You have no storage roles yet, so this app will see nothing.
        </Alert>
      )}
      {info.account.is_admin && (
        <Alert color="yellow" icon={<ShieldAlert size={16} />}>
          This app will get access to every bucket you can see as an admin.
        </Alert>
      )}

      <Text size="sm">
        The app will list and read files in the buckets you can open.
      </Text>
      <Checkbox
        checked={allowWrite}
        onChange={(event) => onAllowWriteChange(event.currentTarget.checked)}
        disabled={busy}
        // Mantine's unticked border is near invisible on the dark card; dimmed is over 3:1
        // on it in both schemes (themeContrast.test.ts). Ticked keeps the filled border.
        styles={
          allowWrite ? undefined : { input: { borderColor: "var(--mantine-color-dimmed)" } }
        }
        label="Allow this app to change and delete files"
        description="Leave it unticked and the app can only read. To change this later, disconnect the app and connect it again."
      />
      <Text size="sm" c="dimmed">
        The connection lasts {info.access_days} {info.access_days === 1 ? "day" : "days"}, until{" "}
        {until}. Then the app asks you to sign in again.
      </Text>

      {info.needs_recent_sign_in && (
        <Alert color="blue" title="Confirm it's you">
          You signed in a while ago. Sign in again to approve this app.
        </Alert>
      )}
      {error && (
        <Alert color="red" icon={<AlertCircle size={16} />}>
          {error}
        </Alert>
      )}

      <Group justify="flex-end" gap="sm">
        <Button
          variant="default"
          onClick={onDeny}
          loading={pending === "deny"}
          disabled={busy && pending !== "deny"}
        >
          Deny
        </Button>
        {info.needs_recent_sign_in ? (
          <Button onClick={onConfirmItsYou} loading={signingOut} disabled={pending !== null}>
            Confirm it's you
          </Button>
        ) : (
          <Button
            onClick={onApprove}
            loading={pending === "approve"}
            disabled={busy && pending !== "approve"}
          >
            Allow
          </Button>
        )}
      </Group>
    </Stack>
  );
}
