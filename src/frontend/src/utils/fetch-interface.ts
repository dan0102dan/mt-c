/** Kernel device names accepted by the subscription downloader. An empty
 * value deliberately restores the system route; profiles are not devices. */
export function isFetchInterface(value: unknown): value is string {
  return (
    typeof value === "string" &&
    (value === "" ||
      (/^[A-Za-z0-9_.-]{1,15}$/.test(value) &&
        value !== "." &&
        value !== ".." &&
        value !== "blackhole"))
  );
}
