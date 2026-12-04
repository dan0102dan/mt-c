<script lang="ts">
  import { onDestroy } from "svelte";

  import Button from "../../components/ui/Button.svelte";
  import GenericDialog from "../../components/ui/GenericDialog.svelte";
  import { t } from "../../data/locale.svelte";

  import { HostsDataError, type HostGroupEditor } from "./hosts-data";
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
    onimport: (
      value: { ipv4: string; ipv6: string; domains: string[] },
      signal: AbortSignal,
    ) => Promise<void>;
  } = $props();
  let text = $state("");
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
    return new Promise<{ ipv4: string; ipv6: string; domains: string[] }>((resolve, reject) => {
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
      worker.postMessage({ text, ipv4: group.ipv4, ipv6: group.ipv6 } satisfies HostImportRequest);
    });
  }

  async function submit() {
    if (busy || !text.trim()) return;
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
      aria-label={t("Domain list or hosts text")}
      aria-invalid={Boolean(error)}
      aria-describedby={error ? "hosts-import-error" : undefined}
      placeholder={"149.154.167.220 my.telegram.org\n149.154.167.220 desktop.telegram.org"}
      spellcheck={false}
      autocapitalize="off"
      disabled={busy}
      oninput={() => (error = "")}
    ></textarea>
    {#if error}<p id="hosts-import-error" class="error" role="alert">{error}</p>{/if}
  </div>
  <div slot="actions" class="actions">
    <Button type="button" onclick={close}>{t("Cancel")}</Button>
    <Button type="submit" disabled={busy || !text.trim()}>{t("Import")}</Button>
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
    justify-content: flex-end;
    gap: 0.5rem;
    width: 100%;
  }
</style>
