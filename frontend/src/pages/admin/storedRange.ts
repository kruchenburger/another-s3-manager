import type { UseFormReturnType } from "@mantine/form";
import type { SettingsFormValues } from "./SettingsPage";

type NumberField = {
  [K in keyof SettingsFormValues]: SettingsFormValues[K] extends number
    ? K
    : never;
}[keyof SettingsFormValues];

/**
 * The range of a number input, widened to the stored value. An ASM 1.x file may
 * have brought in a value outside the range, and the input would otherwise replace
 * it with the nearest allowed one as soon as it loses focus.
 */
export function storedRange(
  form: UseFormReturnType<SettingsFormValues>,
  field: NumberField,
  min: number,
  max: number,
): { min: number; max: number } {
  const stored = form.getInitialValues()[field];
  return { min: Math.min(min, stored), max: Math.max(max, stored) };
}

const MB = 1024 * 1024;

/** The exact size, when a field in megabytes with so many decimals can't show it (512 bytes). */
export function exactSize(bytes: number, decimals = 0): string | undefined {
  return (bytes * 10 ** decimals) % MB === 0
    ? undefined
    : `Stored value: ${bytes.toLocaleString("en-US")} bytes.`;
}
