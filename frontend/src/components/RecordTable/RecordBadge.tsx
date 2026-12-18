import { Badge, type BadgeProps } from "@mantine/core";

/** A badge that keeps its whole label: a narrow column must not cut it to "RE…". */
export function RecordBadge(props: BadgeProps) {
  return <Badge miw="max-content" {...props} />;
}
