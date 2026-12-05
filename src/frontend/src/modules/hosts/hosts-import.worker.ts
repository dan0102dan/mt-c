import { HostsDataError, parseHostGroupImport, type HostRuleType } from "./hosts-data";

export type HostImportRequest = {
  text: string;
  ruleType: HostRuleType;
};
export type HostImportResponse =
  | { value: ReturnType<typeof parseHostGroupImport> }
  | { error: string; line?: number };

self.onmessage = (event: MessageEvent<HostImportRequest>) => {
  const { text, ruleType } = event.data;
  let result: HostImportResponse;
  try {
    result = { value: parseHostGroupImport(text, ruleType) };
  } catch (error) {
    result =
      error instanceof HostsDataError
        ? { error: error.message, line: error.line }
        : { error: "Failed to import rules" };
  }
  self.postMessage(result);
};
