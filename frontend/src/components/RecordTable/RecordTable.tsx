import type { ReactNode } from "react";
import { Box, Group, Paper, Stack, Table, useMantineTheme } from "@mantine/core";
import { useMediaQuery } from "@mantine/hooks";
import classes from "@/components/rowActions.module.css";

export interface RecordColumn<T> {
  header: string;
  cell: (record: T) => ReactNode;
}

interface RecordTableProps<T> {
  records: T[];
  getKey: (record: T) => string | number;
  /** The first column names the record: it becomes the title of a stacked record. */
  columns: RecordColumn<T>[];
  /** The row's controls, or null when the record has none. */
  actions: (record: T) => ReactNode;
  /** In the table, hide the actions until the row is hovered or focused (rowActions.module.css). */
  revealActionsOnHover?: boolean;
  isDimmed?: (record: T) => boolean;
  /** Below this width the table scrolls inside its own container. */
  minWidth: number;
}

/**
 * One column list, two layouts: a table from the `sm` breakpoint up, scrolling inside its
 * own container so it never widens the page, and stacked label/value records below it.
 * Only one layout is mounted, so every control exists once for tests and assistive tech.
 */
export function RecordTable<T>({
  records,
  getKey,
  columns,
  actions,
  revealActionsOnHover = false,
  isDimmed = () => false,
  minWidth,
}: RecordTableProps<T>) {
  const theme = useMantineTheme();
  // The exact complement of Mantine's `visibleFrom="sm"`.
  const stacked = useMediaQuery(
    `not all and (min-width: ${theme.breakpoints.sm})`,
    undefined,
    { getInitialValueInEffect: false },
  );
  const [title, ...fields] = columns;

  if (stacked) {
    return (
      <Stack gap="sm" role="list">
        {records.map((record) => {
          const controls = actions(record);
          return (
            <Paper
              key={getKey(record)}
              role="listitem"
              withBorder
              p="sm"
              fz="sm"
              c={isDimmed(record) ? "dimmed" : undefined}
              style={{ overflowWrap: "anywhere" }}
            >
              <Box fw={600}>{title.cell(record)}</Box>
              <Stack component="dl" gap={6} mt="xs" mb={0}>
                {fields.map((field) => (
                  <Group key={field.header} gap="sm" wrap="nowrap" align="flex-start">
                    <Box component="dt" c="dimmed" w={110} flex="none">
                      {field.header}
                    </Box>
                    <Box component="dd" m={0} miw={0} flex={1}>
                      {field.cell(record)}
                    </Box>
                  </Group>
                ))}
              </Stack>
              {controls && (
                <Group gap="xs" justify="flex-end" mt="xs">
                  {controls}
                </Group>
              )}
            </Paper>
          );
        })}
      </Stack>
    );
  }

  return (
    <Table.ScrollContainer minWidth={minWidth} type="native">
      <Table striped highlightOnHover withTableBorder>
        <Table.Thead>
          <Table.Tr>
            {columns.map((column) => (
              <Table.Th key={column.header}>{column.header}</Table.Th>
            ))}
            <Table.Th aria-label="Actions" />
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {records.map((record) => {
            const controls = actions(record);
            return (
              <Table.Tr
                key={getKey(record)}
                c={isDimmed(record) ? "dimmed" : undefined}
                className={classes.row}
              >
                {columns.map((column) => (
                  <Table.Td key={column.header}>{column.cell(record)}</Table.Td>
                ))}
                <Table.Td>
                  {controls && (
                    <Group
                      gap="xs"
                      wrap="nowrap"
                      className={revealActionsOnHover ? classes.actions : undefined}
                    >
                      {controls}
                    </Group>
                  )}
                </Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  );
}
