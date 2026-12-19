import { useState } from "react";
import { Radio, Stack, TagsInput } from "@mantine/core";
import type { UseFormReturnType } from "@mantine/form";
import { ConfirmDeleteModal } from "@/components/Confirm/ConfirmDeleteModal";
import type { AppRole, BucketAccess } from "@/types/api";

interface Props {
  form: UseFormReturnType<AppRole>;
  disabled?: boolean;
  /** People may already use the role: taking every bucket away asks first. */
  confirmNone: boolean;
  /** The surrounding drawer must not close on the Escape that closes the question. */
  onConfirming: (open: boolean) => void;
}

/** Every bucket, only the listed ones, or none (a versioned configuration only). */
export function BucketAccessField({
  form,
  disabled,
  confirmNone,
  onConfirming,
}: Props) {
  const [confirming, setConfirming] = useState(false);
  const access = form.values.bucket_access ?? "all";

  const ask = (open: boolean) => {
    setConfirming(open);
    onConfirming(open);
  };
  const choose = (next: BucketAccess) => {
    form.setFieldValue("bucket_access", next);
    form.clearFieldError("allowed_buckets");
  };

  return (
    <Stack gap="xs">
      <Radio.Group
        label="Bucket access"
        value={access}
        onChange={(next) =>
          next === "none" && access !== "none" && confirmNone
            ? ask(true)
            : choose(next as BucketAccess)
        }
      >
        <Stack gap={6} mt={4}>
          <Radio
            value="all"
            label="All buckets"
            description="Every bucket the credentials can list."
            disabled={disabled}
          />
          <Radio
            value="selected"
            label="Selected buckets"
            description="Required for R2 and other scoped tokens that cannot list all buckets."
            disabled={disabled}
          />
          <Radio value="none" label="No buckets" disabled={disabled} />
        </Stack>
      </Radio.Group>
      {access === "selected" && (
        <TagsInput
          label="Bucket names"
          // Not `required`: the browser would block the save with its own message.
          withAsterisk
          disabled={disabled}
          {...form.getInputProps("allowed_buckets")}
        />
      )}
      <ConfirmDeleteModal
        opened={confirming}
        onClose={() => ask(false)}
        onConfirm={() => {
          choose("none");
          ask(false);
        }}
        items={[]}
        title="Remove bucket access?"
        confirmLabel="Set no buckets"
        message="People keep this role, but it will no longer allow access to any bucket."
      />
    </Stack>
  );
}
