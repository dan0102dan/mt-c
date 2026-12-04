<script lang="ts">
  import { onDestroy } from "svelte";

  import Button from "../../components/ui/Button.svelte";
  import GenericDialog from "../../components/ui/GenericDialog.svelte";
  import Select from "../../components/ui/Select.svelte";
  import { t } from "../../data/locale.svelte";

  import { RULE_TYPES } from "../../types";
  import {
    HostsDataError,
    isHostRuleType,
    type HostGroupEditor,
    type HostGroupImport,
    type HostRuleType,
  } from "./hosts-data";
  import type { HostImportRequest, HostImportResponse } from "./hosts-import.worker";

  let {
    open,
    group,
    revision,
    onclose,
    onimport,
  }: {
    open: boolean;
    group: HostGroupEditor;
    revision: number;
    onclose: () => void;
    onimport: (value: HostGroupImport, signal: AbortSignal) => Promise<void>;
  } = $props();
  const ruleTypes = RULE_TYPES.filter(({ value }) => isHostRuleType(value));
  const placeholders: Record<HostRuleType, string> = {
    domain: "149.154.167.220 my.telegram.org\n149.154.167.220 desktop.telegram.org",
    namespace: "example.com\nexample.org",
    wildcard: "*.example.com\napi?.example.org",
    regex: "^api[0-9]+\\.example\\.com$",
  };
  let ruleType = $state<HostRuleType>("domain");
  let text = $state("");
  const hasText = $derived(/[^\t-\r ]/.test(text));
  let error = $state("");
  let busy = $state(false);
  let input: HTMLTextAreaElement;
  let generation = 0;
  let controller: AbortController | undefined;
  onDestroy(() => controller?.abort());

  function close() {
    ++generation;
    controller?.abort();
    onclose();
  }

  function parse(text: string, signal: AbortSignal) {
    return new Promise<HostGroupImport>((resolve, reject) => {
      const worker = new Worker(new URL("./hosts-import.worker.ts", import.meta.url), {
        type: "module",
      });
      const finish = () => {
        worker.terminate();
        signal.removeEventListener("abort", abort);
      };
      const abort = () => {
        finish();
        reject(new DOMException("Import cancelled", "AbortError"));
      };
      signal.addEventListener("abort", abort, { once: true });
      if (signal.aborted) {
        abort();
        return;
      }
      worker.onmessage = (event: MessageEvent<HostImportResponse>) => {
        finish();
        if ("error" in event.data) reject(new HostsDataError(event.data.error, event.data.line));
        else resolve(event.data.value);
      };
      worker.onerror = () => {
        finish();
        reject(new HostsDataError("Failed to import rules"));
      };
      worker.postMessage({
        text,
        ipv4: group.ipv4,
        ipv6: group.ipv6,
        ruleType,
      } satisfies HostImportRequest);
    });
  }

  async function submit() {
    if (busy || !hasText) return;
    const current = ++generation;
    const initialRevision = revision;
    const groupId = group.id;
    error = "";
    busy = true;
    controller = new AbortController();
    try {
      const value = await parse(text, controller.signal);
      if (current !== generation) return;
      if (initialRevision !== revision || group.id !== groupId)
        throw new HostsDataError("Configuration changed while importing rules");
      await onimport(value, controller.signal);
      if (current === generation) onclose();
    } catch (failure) {
      if (current !== generation) return;
      error =
        failure instanceof HostsDataError
          ? `${t(failure.message)}${failure.line ? `: ${failure.line}` : ""}`
          : t("Failed to import rules");
    } finally {
      if (current === generation) busy = false;
    }
  }
</script>

<GenericDialog
  {open}
  title={t("Import Rule List")}
  maxWidth={600}
  on:close={close}
  on:submit={() => void submit()}
  onOpenAutoFocus={() => input?.focus()}
>
  <div slot="body">
    <textarea
      bind:this={input}
      bind:value={text}
      aria-label={t("Rule list or hosts text")}
      aria-invalid={Boolean(error)}
      aria-describedby={error ? "hosts-import-error" : undefined}
      placeholder={placeholders[ruleType]}
      spellcheck={false}
      autocapitalize="off"
      disabled={busy}
      oninput={() => (error = "")}
    ></textarea>
    {#if error}<p id="hosts-import-error" class="error" role="alert">{error}</p>{/if}
  </div>
  <div slot="actions" class="actions">
    <Select
      options={ruleTypes}
      bind:selected={ruleType}
      disabled={busy}
      ariaLabel={t("Type")}
      onValueChange={() => (error = "")}
    />
    <div class="buttons">
      <Button type="button" onclick={close}>{t("Cancel")}</Button>
      <Button type="submit" disabled={busy || !hasText}>{t("Import")}</Button>
    </div>
  </div>
</GenericDialog>

<style>
  textarea {
    box-sizing: border-box;
    width: 100%;
    min-height: 200px;
    max-height: 50vh;
    resize: vertical;
    padding: 0.75rem 1rem;
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
    background: var(--bg-light);
    color: var(--text);
    font: inherit;
    font-size: 0.95rem;
    line-height: 1.5;
  }
  textarea:focus-visible {
    outline: 1px solid var(--accent);
  }
  textarea[aria-invalid="true"] {
    border-color: var(--red);
  }
  .error {
    color: var(--red);
    font-size: var(--text-small);
    margin: 0.5rem 0 0;
  }
  .actions {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.5rem;
    width: 100%;
  }
  .actions :global([data-select-content]) {
    z-index: 20;
  }
  .actions :global([data-select-trigger]) {
    height: 2.5rem;
    font-size: 0.95rem;
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
    background-color: var(--bg-light);
  }
  .buttons {
    display: flex;
    gap: 0.5rem;
    margin-left: auto;
  }
</style>
