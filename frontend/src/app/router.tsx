import { createBrowserRouter, Navigate } from "react-router-dom";
import { BASE_PATH } from "@/app/basePath";
import { AdminGuard } from "@/components/AdminLayout/AdminGuard";
import { AdminLayout } from "@/components/AdminLayout/AdminLayout";
import { AppShellLayout } from "@/components/AppShell/AppShellLayout";
import { AuthGuard } from "@/components/AuthGuard/AuthGuard";
import { RequireFreshPassword } from "@/components/Auth/RequireFreshPassword";
import { ErrorPage } from "@/pages/ErrorPage";
import { HomePage } from "@/pages/HomePage";
import { LoginPage } from "@/pages/LoginPage/LoginPage";
import { OAuthConsentPage } from "@/pages/OAuth/OAuthConsentPage";
import { OAuthErrorPage } from "@/pages/OAuth/OAuthErrorPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { RolePage } from "@/pages/RolePage";
import { BucketPage } from "@/pages/BucketPage";
import { ApiTokensPage } from "@/pages/ApiTokensPage";
import { ChangePasswordPage } from "@/pages/ChangePasswordPage";
import { BansPage } from "@/pages/admin/BansPage";
import { RolesPage } from "@/pages/admin/RolesPage";
import { SettingsPage } from "@/pages/admin/SettingsPage";
import { UsersPage } from "@/pages/admin/UsersPage";
import { AdminApiTokensPage } from "@/pages/admin/AdminApiTokensPage";

export const router = createBrowserRouter(
  [
    {
      path: "/login",
      element: <LoginPage />,
      errorElement: <ErrorPage />,
    },
    // MCP app connection (1.8.0). Outside AuthGuard: the consent page keeps the request
    // from the URL fragment before it sends the visitor to sign in, and the error page
    // needs no session.
    {
      path: "/oauth/consent",
      element: <OAuthConsentPage />,
      errorElement: <ErrorPage />,
    },
    {
      path: "/oauth/error",
      element: <OAuthErrorPage />,
      errorElement: <ErrorPage />,
    },
    {
      element: <AuthGuard />,
      errorElement: <ErrorPage />,
      children: [
        {
          element: <RequireFreshPassword />,
          children: [
            {
              element: <AppShellLayout />,
              children: [
                { path: "/", element: <HomePage /> },
                { path: "/r/:roleId", element: <RolePage /> },
                { path: "/r/:roleId/b/:bucket", element: <BucketPage /> },
                { path: "/r/:roleId/b/:bucket/p/*", element: <BucketPage /> },
                { path: "/change-password", element: <ChangePasswordPage /> },
                { path: "/api-tokens", element: <ApiTokensPage /> },
              ],
            },
            {
              element: <AdminGuard />,
              children: [
                {
                  element: <AdminLayout />,
                  children: [
                    // Pre-Phase-7 the vanilla admin page lived at bare /admin —
                    // keep old bookmarks working by landing them on Users.
                    {
                      path: "/admin",
                      element: <Navigate to="/admin/users" replace />,
                    },
                    { path: "/admin/users", element: <UsersPage /> },
                    { path: "/admin/bans", element: <BansPage /> },
                    { path: "/admin/roles", element: <RolesPage /> },
                    { path: "/admin/roles/new", element: <RolesPage /> },
                    { path: "/admin/roles/:roleName", element: <RolesPage /> },
                    { path: "/admin/settings", element: <SettingsPage /> },
                    { path: "/admin/api-tokens", element: <AdminApiTokensPage /> },
                  ],
                },
              ],
            },
          ],
        },
      ],
    },
    {
      path: "*",
      element: <NotFoundPage />,
    },
  ],
  // Served under a sub-path (ASM-86): routes, navigate() and <Link> stay base-free.
  { basename: BASE_PATH || "/" },
);
