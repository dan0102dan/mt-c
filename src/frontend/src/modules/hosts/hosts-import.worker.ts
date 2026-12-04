import { HostsDataError, parseHostGroupImport } from "./hosts-data";

export type HostImportRequest = { text: string; ipv4: string; ipv6: string };
export type HostImportResponse =
  | { value: ReturnType<typeof parseHostGroupImport> }
  | { error: string; line?: number };

self.onmessage = (event: MessageEvent<HostImportRequest>) => {
  const { text, ipv4, ipv6 } = event.data;
  let result: HostImportResponse;
  try {
    result = { value: parseHostGroupImport(text, { ipv4, ipv6 }) };
  } catch (error) {
    result =
      error instanceof HostsDataError
        ? { error: error.message, line: error.line }
        : { error: "Failed to import rules" };
  }
  self.postMessage(result);
};
