import type { ReactNode } from "react";
import { Card, Title } from "@mantine/core";
import { CubeLogo } from "@/components/CubeLogo/CubeLogo";
import { useAppInfo } from "@/hooks/useAppInfo";
// The sign-in page shell, reused as is: same card, logo and theming (spec 9).
import classes from "@/pages/LoginPage/LoginPage.module.css";

/** The sign-in card for pages outside the app shell (MCP app consent and its errors). */
export function AuthCard({ children }: { children: ReactNode }) {
  const { data: appInfo } = useAppInfo();
  return (
    <div className={classes.shell}>
      <Card className={classes.card} padding="xl">
        <div className={classes.brand}>
          <CubeLogo size={64} mode="static" />
          <Title order={2}>{appInfo?.app_name ?? "Another S3 Manager"}</Title>
        </div>
        {children}
      </Card>
    </div>
  );
}
