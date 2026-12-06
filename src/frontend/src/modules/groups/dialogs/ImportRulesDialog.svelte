<script lang="ts">
  import { createEventDispatcher } from "svelte";

  import RuleListImportDialog from "../../../components/RuleListImportDialog.svelte";

  import type { Rule } from "../../../types";
  import { RuleListParserClient } from "../rule-list-parser-client";

  type Props = {
    open?: boolean;
    group_index?: number | null;
    onImportRules?: (groupIndex: number, rules: Rule[], signal: AbortSignal) => Promise<void>;
  };
  let { open = $bindable(false), group_index = null, onImportRules }: Props = $props();
  const dispatch = createEventDispatcher<{
    close: void;
    import: { group_index: number; rules: Rule[] };
  }>();
  const parser = new RuleListParserClient(
    () => new Worker(new URL("../rule-list-parser.worker.ts", import.meta.url), { type: "module" }),
  );

  async function importRules(rules: Rule[], signal: AbortSignal) {
    if (group_index === null) return;
    if (onImportRules) await onImportRules(group_index, rules, signal);
    else dispatch("import", { group_index, rules });
  }
</script>

<RuleListImportDialog
  {open}
  {parser}
  contextVersion={group_index ?? "none"}
  canImport={group_index !== null}
  onimport={importRules}
  onclose={() => dispatch("close")}
/>
