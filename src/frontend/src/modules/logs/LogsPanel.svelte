<script lang="ts">
  // Design port: MagiTrickle/MagiTrickle@4f94aa6 by shevernitskiy.
  // The application store owns transport/history, never this virtualized view.
  import { tick, untrack } from "svelte";

  import Button from "../../components/ui/Button.svelte";
  import PanelSurface from "../../components/ui/PanelSurface.svelte";
  import SearchField from "../../components/ui/SearchField.svelte";
  import Tooltip from "../../components/ui/Tooltip.svelte";
  import VirtualList from "../../components/ui/VirtualList.svelte";
  import { persistedState } from "../../utils/persisted-state.svelte";

  import { Clear, ScrollToBottom, WrapText } from "../../components/ui/icons";
  import { LOG_LEVELS, logLevel, logText, logTokens, matchesLog, type LogEntry } from "./log-view";

  type Props = {
    entries: readonly LogEntry[];
    revision?: number;
    onclear: () => void;
    labels: {
      filter: string;
      clear: string;
      wrap: string;
      scrollToBottom: string;
      results: string;
      empty: string;
      session?: string;
    };
  };

  let { entries, revision = 0, onclear, labels }: Props = $props();
  const LINE_HEIGHT = 16;
  const SCROLL_TO_BOTTOM_DELTA = 40;
  const wrapPreference = persistedState("log_wrap", false);
  const wrap = $derived(wrapPreference.current === true);
  let filter = $state("");
  let container = $state<HTMLDivElement>();
  let container_height = $state(0);
  let follow_tail = $state(true);
  let measurements = $state(0);

  let items_filtered = $derived.by(() => {
    void revision; // Plain ingest array is published once per batch, not per record.
    return entries.filter((item) => matchesLog(item, filter));
  });
  let hasEntries = $derived.by(() => {
    void revision;
    return entries.length > 0;
  });

  function scrollTopChanges() {
    if (!container) return;
    follow_tail =
      container.scrollHeight - container.clientHeight - container.scrollTop <
      SCROLL_TO_BOTTOM_DELTA;
  }

  function scrollToBottom() {
    if (!container) return;
    follow_tail = true;
    container.focus({ preventScroll: true });
    container.scrollTop = container.scrollHeight;
  }

  function resetScroll() {
    follow_tail = false;
    if (container) container.scrollTop = 0;
  }

  $effect(() => {
    void items_filtered.at(-1)?.id;
    void items_filtered.length;
    void container_height;
    void measurements;
    void wrap;
    const target = container;
    const follow = untrack(() => follow_tail);
    let cancelled = false;
    if (target && follow) {
      void tick().then(() => {
        if (!cancelled && untrack(() => follow_tail)) {
          target.scrollTop = target.scrollHeight;
        }
      });
    }
    return () => {
      cancelled = true;
    };
  });

  function clearLines() {
    if (!entries.length) return;
    onclear();
    resetScroll();
    follow_tail = true;
  }
</script>

{#snippet highlighted(value: string, keys = true)}
  {#each logTokens(value, keys) as token}
    {#if token.kind === "text"}{token.text}{:else}<span class={token.kind}>{token.text}</span>{/if}
  {/each}
{/snippet}

<PanelSurface class="logs-panel">
  {#snippet header()}
    <div class="logs-controls">
      <SearchField
        class="logs-search"
        label={labels.filter}
        bind:value={filter}
        oninput={resetScroll}
      />
      <div class="logs-controls-actions">
        <Tooltip value={labels.wrap}>
          <Button
            type="button"
            onclick={() => (wrapPreference.current = !wrap)}
            aria-label={labels.wrap}
            aria-pressed={wrap}
          >
            <WrapText size={22} />
          </Button>
        </Tooltip>
        <Tooltip value={labels.clear}>
          <Button
            type="button"
            onclick={clearLines}
            aria-label={labels.clear}
            disabled={!hasEntries}
          >
            <Clear size={22} />
          </Button>
        </Tooltip>
        <Tooltip value={labels.scrollToBottom}>
          <Button type="button" onclick={scrollToBottom} aria-label={labels.scrollToBottom}>
            <ScrollToBottom size={22} />
          </Button>
        </Tooltip>
      </div>
    </div>
  {/snippet}

  <div
    bind:this={container}
    bind:clientHeight={container_height}
    onscroll={scrollTopChanges}
    class="container"
    class:wrap
    role="region"
    aria-label={labels.results}
    tabindex="-1"
  >
    {#if hasEntries && filter.trim() && !items_filtered.length}
      <div class="empty">{labels.empty}</div>
    {/if}
    {#key wrap}
      <VirtualList
        count={items_filtered.length}
        getKey={(index) => items_filtered[index].id}
        estimateSize={wrap ? LINE_HEIGHT * 3 : LINE_HEIGHT}
        scrollElement={container}
        revision={items_filtered}
        onmeasure={() => measurements++}
      >
        {#snippet children(index)}
          {@const item = items_filtered[index]}
          <div class="line" class:session={item.kind === "session"}>
            <span class="time">{logText(item.fields.time)}</span>
            {#if item.kind === "session"}
              {labels.session ?? item.message}
            {:else}
              <span class={Object.hasOwn(LOG_LEVELS, item.level) ? item.level : "unknown"}
                >{logLevel(item.level)[1]}</span
              >
              {@render highlighted(item.message)}
              {#each Object.entries(item.fields) as [key, value]}
                {#if key !== "time"}
                  {" "}<span class="key">{logText(key)}=</span><span class="value"
                    >{@render highlighted(value, false)}</span
                  >
                {/if}
              {/each}
            {/if}
          </div>
        {/snippet}
      </VirtualList>
    {/key}
  </div>
</PanelSurface>

<style>
  .container {
    position: relative;
    height: calc(100vh - 310px);
    min-height: 12rem;
    overflow: auto;
    overflow-anchor: none;
    padding: 5px 0.5rem;
    border-radius: 0 0 var(--radius-panel) var(--radius-panel);
    background-color: var(--bg-dark-extra);
  }
  .logs-controls {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
  .logs-controls-actions {
    display: flex;
    align-items: center;
    justify-content: end;
    gap: 0.5rem;
    flex-shrink: 0;
  }
  .logs-controls :global(.logs-search) {
    flex: 1;
  }
  .logs-controls-actions :global(button[aria-pressed="true"]) {
    color: var(--blue);
  }
  .line {
    min-height: 16px;
    line-height: 16px;
    font-family: var(--font-mono);
    font-size: 0.8rem;
    white-space: pre;
  }
  .wrap .line {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .time,
  .empty,
  .unknown,
  .session {
    color: var(--text-2);
  }
  .empty {
    position: absolute;
    top: 0.5rem;
  }
  .key {
    color: var(--blue);
  }
  .ip {
    color: var(--orange);
  }
  .value {
    color: var(--text);
  }
  .trace {
    color: #00aaff;
  }
  .debug {
    color: var(--text-2);
  }
  .info {
    color: #66bb6a;
  }
  .warn {
    color: #ffd600;
  }
  .error {
    color: #ff3d3d;
  }
  .fatal {
    color: #ff4500;
  }
  .panic {
    color: #ff1493;
  }
  @media (max-width: 700px) {
    .logs-controls {
      flex-wrap: wrap;
    }
    .logs-controls :global(.logs-search) {
      flex-basis: 100%;
    }
    .logs-controls-actions {
      margin-left: auto;
    }
  }
</style>
