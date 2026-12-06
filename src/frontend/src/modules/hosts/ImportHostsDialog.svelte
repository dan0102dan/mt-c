<script lang="ts">
  import RuleListImportDialog from "../../components/RuleListImportDialog.svelte";
  import { t } from "../../data/locale.svelte";

  import { RULE_TYPES, type Rule } from "../../types";
  import { RuleListParserClient } from "../groups/rule-list-parser-client";
  import {
    HostsDataError,
    isHostRuleType,
    type HostGroupEditor,
    type HostGroupImport,
  } from "./hosts-data";

  type Props = {
    open: boolean;
    group: HostGroupEditor;
    revision: number;
    onclose: () => void;
    onimport: (value: HostGroupImport, signal: AbortSignal) => Promise<void>;
  };
  let { open, group, revision, onclose, onimport }: Props = $props();
  const ruleTypes = RULE_TYPES.filter(({ value }) => isHostRuleType(value));
  const parser = new RuleListParserClient(
    () => new Worker(new URL("./hosts-import.worker.ts", import.meta.url), { type: "module" }),
  );

  async function importRules(rules: Rule[], signal: AbortSignal) {
    const imported: HostGroupImport["rules"] = [];
    for (const { type, rule, name, enable } of rules) {
      if (!isHostRuleType(type)) throw new HostsDataError("Unsupported hosts rule type");
      imported.push({ type, rule, address: name, enable });
    }
    await onimport({ rules: imported }, signal);
  }

  function formatImportError(error: unknown) {
    return error instanceof HostsDataError
      ? `${t(error.message)}${error.line ? `: ${error.line}` : ""}`
      : t("Failed to import rules");
  }
</script>

<RuleListImportDialog
  {open}
  {parser}
  {ruleTypes}
  contextVersion={`${group.id}:${revision}`}
  placeholder="Insert hosts entries, one per line: IP address and domain or pattern"
  inputLabel="Rule list or hosts text"
  autoFocus
  onimport={importRules}
  {onclose}
  {formatImportError}
/>
