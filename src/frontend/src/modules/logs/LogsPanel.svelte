<script lang="ts">
  // Design port: MagiTrickle/MagiTrickle@4f94aa6 by shevernitskiy.
  // The application store owns transport/history, never this virtualized view.
  import { onDestroy, tick, untrack } from "svelte";

  import Button from "../../components/ui/Button.svelte";
  import PanelSurface from "../../components/ui/PanelSurface.svelte";
  import SearchField from "../../components/ui/SearchField.svelte";
  import Tooltip from "../../components/ui/Tooltip.svelte";
  import VirtualList from "../../components/ui/VirtualList.svelte";
  import { hide } from "../../lib/tooltip/tooltip.svelte";
  import { persistedState } from "../../utils/persisted-state.svelte";

  import { Clear, Collapse, Expand, ScrollToBottom, WrapText } from "../../components/ui/icons";
  import { LOG_LEVELS, logLevel, logText, logTokens, matchesLog, type LogEntry } from "./log-view";

  type Props = {
    active?: boolean;
    entries: readonly LogEntry[];
    revision?: number;
    onclear: () => void;
    labels: {
      filter: string;
      clear: string;
      wrap: string;
      expand: string;
      collapse: string;
      scrollToBottom: string;
      results: string;
      empty: string;
      session?: string;
    };
  };

  let { active = true, entries, revision = 0, onclear, labels }: Props = $props();
  const panelId = $props.id();
  const LINE_HEIGHT = 16;
  const SCROLL_TO_BOTTOM_DELTA = 40;
  const wrapPreference = persistedState("log_wrap", false);
  const wrap = $derived(wrapPreference.current === true);
  let filter = $state("");
  let container = $state<HTMLDivElement>();
  let container_height = $state(0);
  let follow_tail = $state(true);
  let measurements = $state(0);
  let expanded = $state(false);
  let floating = $state(false);
  let moving = $state(false);
  let controls_height = $state(0);
  let frame: HTMLDivElement;
  let viewport: HTMLDivElement;
  let reveal: HTMLDivElement;
  let content: HTMLDivElement;
  let searchReveal: HTMLDivElement;
  let actions: HTMLDivElement;
  let list = $state<{
    refresh: () => void;
    scrollToIndex: (
      index: number,
      align?: "start" | "center" | "nearest",
      signal?: AbortSignal,
    ) => Promise<void>;
  }>();
  let motion: Animation | undefined;
  let companionMotions: Animation[] = [];
  let releasePage: (() => void) | undefined;
  let restoring = false;
  let restoreController: AbortController | undefined;
  let restoreVersion = 0;
  let restoreTask = Promise.resolve();
  let motionVersion = 0;
  let userScrolledDuringMotion = false;

  type ScrollAnchor = { index: number; offset: number; left: number; follow: boolean };
  function scrollAnchor(): ScrollAnchor {
    const top = container?.getBoundingClientRect().top ?? 0;
    const rows = container?.querySelectorAll<HTMLElement>("[data-virtual-index]") ?? [];
    const row = Array.from(rows).find((item) => item.getBoundingClientRect().bottom > top + 5);
    return {
      index: Number(row?.dataset.virtualIndex ?? 0),
      offset: row ? top + 5 - row.getBoundingClientRect().top : 0,
      left: container?.scrollLeft ?? 0,
      follow: follow_tail,
    };
  }

  async function restoreAnchor(anchor: ScrollAnchor) {
    restoreController?.abort();
    const controller = new AbortController();
    restoreController = controller;
    const version = ++restoreVersion;
    restoring = true;
    try {
      await tick();
      if (!active || version !== restoreVersion || !container || !list) return;
      list.refresh();
      // Let the new spacer height reach the DOM before changing scrollTop.
      // Otherwise a wrapped tail can be clamped against the old width's total.
      await tick();
      if (!active || version !== restoreVersion || !container || !list) return;
      follow_tail = anchor.follow;
      await list.scrollToIndex(
        anchor.follow
          ? items_filtered.length - 1
          : Math.min(anchor.index, items_filtered.length - 1),
        anchor.follow ? "nearest" : "start",
        controller.signal,
      );
      if (!active || version !== restoreVersion || !container) return;
      if (anchor.follow) container.scrollTop = container.scrollHeight;
      else {
        const row = container.querySelector<HTMLElement>(`[data-virtual-index="${anchor.index}"]`);
        if (row) {
          const bounds = row.getBoundingClientRect();
          container.scrollTop +=
            bounds.top -
            container.getBoundingClientRect().top -
            5 +
            Math.min(anchor.offset, Math.max(0, bounds.height - 1));
        }
      }
      container.scrollLeft = anchor.left;
      follow_tail = anchor.follow;
    } finally {
      if (restoreController === controller) {
        restoring = false;
        restoreController = undefined;
      }
    }
  }

  function cancelAnchorRestore() {
    if (!restoring && !moving) return;
    userScrolledDuringMotion = true;
    restoreController?.abort();
    restoreController = undefined;
    restoreVersion++;
    restoring = false;
    follow_tail = false;
  }

  function lockPage() {
    if (releasePage) return;
    const root = document.documentElement;
    const overflow = root.style.overflow;
    const scroll = { x: window.scrollX, y: window.scrollY };
    const inert: [HTMLElement, boolean][] = [];
    // Keep the panel in place; only sibling page controls become unavailable.
    let branch: HTMLElement | null = frame;
    const main = frame.closest("main");
    while (branch?.parentElement && branch !== main) {
      for (const sibling of branch.parentElement.children) {
        if (sibling !== branch && sibling instanceof HTMLElement) {
          inert.push([sibling, sibling.inert]);
          sibling.inert = true;
        }
      }
      branch = branch.parentElement;
    }
    root.style.overflow = "hidden";
    releasePage = () => {
      root.style.overflow = overflow;
      for (const [element, wasInert] of inert) element.inert = wasInert;
      window.scrollTo(scroll.x, scroll.y);
      releasePage = undefined;
    };
  }

  function cancelMotion() {
    motionVersion++;
    motion?.cancel();
    for (const animation of companionMotions) animation.cancel();
    motion = undefined;
    companionMotions = [];
  }

  async function finishMotion(version: number) {
    if (version !== motionVersion) return;
    cancelMotion();
    const settledVersion = motionVersion;
    if (!expanded) {
      const anchor = scrollAnchor();
      floating = false;
      releasePage?.();
      await tick();
      if (settledVersion !== motionVersion || !active) return;
      restoreTask = restoreAnchor(anchor);
    }
    await restoreTask;
    // Browser scroll events from the last size/anchor adjustment arrive in the
    // next rendering opportunity; they must not change the user's follow mode.
    await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
    if (settledVersion !== motionVersion) return;
    moving = false;
    if (!expanded && active) {
      viewport
        .querySelector<HTMLButtonElement>("[data-log-expand]")
        ?.focus({ preventScroll: true });
    }
  }

  function startMotion(compact: DOMRect, opening: boolean) {
    const version = ++motionVersion;
    const width = viewport.clientWidth;
    const height = viewport.clientHeight;
    const remainingWidth = Math.max(0, width - compact.width);
    const remainingHeight = Math.max(0, height - compact.height);
    const duration = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 240;
    const options: KeyframeAnimationOptions = {
      duration,
      easing: "ease-in-out",
      fill: "both",
      direction: opening ? "normal" : "reverse",
    };
    // Fixed-size overflow clips move in opposite directions: their intersection
    // reveals the panel, while the content's net translation stays unchanged.
    // Every animated property is a transform; text and list geometry never scale.
    motion = viewport.animate(
      [
        { transform: `translate3d(${compact.left}px, ${compact.top}px, 0)` },
        { transform: "translate3d(0, 0, 0)" },
      ],
      options,
    );
    companionMotions = [
      reveal.animate(
        [
          { transform: `translate3d(${-remainingWidth}px, ${-remainingHeight}px, 0)` },
          { transform: "translate3d(0, 0, 0)" },
        ],
        options,
      ),
      content.animate(
        [
          { transform: `translate3d(${remainingWidth}px, ${remainingHeight}px, 0)` },
          { transform: "translate3d(0, 0, 0)" },
        ],
        options,
      ),
      actions.animate(
        [
          { transform: `translate3d(${-remainingWidth}px, 0, 0)` },
          { transform: "translate3d(0, 0, 0)" },
        ],
        options,
      ),
      searchReveal.animate(
        [
          { transform: `translate3d(${-remainingWidth}px, 0, 0)` },
          { transform: "translate3d(0, 0, 0)" },
        ],
        options,
      ),
    ];
    // The bottom clip moves up as the panel shrinks. Follow it only as far
    // as the compact list will scroll, so short logs stay aligned at the top.
    if (follow_tail && container) {
      const rows = container.querySelector<HTMLElement>("[data-virtual-list]");
      const style = getComputedStyle(container);
      const padding = parseFloat(style.paddingTop) + parseFloat(style.paddingBottom);
      const overflow = (rows?.offsetHeight ?? 0) + padding - container.clientHeight;
      const shift = Math.min(remainingHeight, remainingHeight + overflow);
      if (shift > 0)
        companionMotions.push(
          container.animate(
            [
              { transform: `translate3d(0, ${-shift}px, 0)` },
              { transform: "translate3d(0, 0, 0)" },
            ],
            options,
          ),
        );
    }
    const search = searchReveal.querySelector<HTMLElement>(".logs-search");
    if (search)
      companionMotions.push(
        search.animate(
          [
            { transform: `translate3d(${remainingWidth}px, 0, 0)` },
            { transform: "translate3d(0, 0, 0)" },
          ],
          options,
        ),
      );
    // Animations created together start on the same rendering opportunity.
    // Keep their start pending while the new layout and rows are prepared;
    // assigning this frame's timeline time would spend motion time on that work.
    motion.onfinish = () => void finishMotion(version);
  }

  async function toggleExpanded() {
    if (!active) return;
    hide();
    expanded = !expanded;
    moving = true;
    if (motion) {
      motion.reverse();
      for (const animation of companionMotions) animation.reverse();
      return;
    }
    userScrolledDuringMotion = false;
    const compact = frame.getBoundingClientRect();
    if (!floating) {
      const anchor = scrollAnchor();
      const version = motionVersion;
      floating = true;
      lockPage();
      await tick();
      if (!active || !floating || !expanded || version !== motionVersion) return;
      startMotion(compact, true);
      restoreTask = restoreAnchor(anchor);
    } else startMotion(compact, false);
  }

  function closeExpansion() {
    cancelMotion();
    restoreController?.abort();
    restoreController = undefined;
    restoreVersion++;
    restoring = false;
    expanded = floating = moving = false;
    releasePage?.();
  }
  function expansionKeydown(event: KeyboardEvent) {
    if (!active || !floating || event.defaultPrevented) return;
    if (event.key === "Escape" && expanded) {
      event.preventDefault();
      void toggleExpanded();
    } else if (
      event.target === container &&
      ["ArrowUp", "ArrowDown", "PageUp", "PageDown", "Home", "End", " "].includes(event.key)
    ) {
      cancelAnchorRestore();
    } else if (event.key === "Tab") {
      const controls = Array.from(
        viewport.querySelectorAll<HTMLElement>(
          'button:not(:disabled), input:not(:disabled), [tabindex="0"]',
        ),
      ).filter((element) => element.getClientRects().length);
      const first = controls[0];
      const last = controls.at(-1);
      if (
        document.activeElement === container ||
        !viewport.contains(document.activeElement) ||
        (event.shiftKey && document.activeElement === first) ||
        (!event.shiftKey && document.activeElement === last)
      ) {
        event.preventDefault();
        (event.shiftKey ? last : first)?.focus({ preventScroll: true });
      }
    }
  }
  function resizeExpansion() {
    if (!floating) return;
    // A resize invalidates the old animation endpoints. Settle the requested
    // state, then let the same measured list adapt to the new viewport.
    if (motion) void finishMotion(motionVersion);
  }
  $effect(() => {
    if (!active) untrack(closeExpansion);
  });
  onDestroy(closeExpansion);

  let items_filtered = $derived.by(() => {
    void revision; // Plain ingest array is published once per batch, not per record.
    return entries.filter((item) => matchesLog(item, filter));
  });
  let hasEntries = $derived.by(() => {
    void revision;
    return entries.length > 0;
  });

  function scrollTopChanges() {
    if (!container || restoring || (moving && !userScrolledDuringMotion)) return;
    follow_tail =
      container.scrollHeight - container.clientHeight - container.scrollTop <
      SCROLL_TO_BOTTOM_DELTA;
  }

  function scrollToBottom() {
    if (!container) return;
    cancelAnchorRestore();
    follow_tail = true;
    container.focus({ preventScroll: true });
    container.scrollTop = container.scrollHeight;
  }

  function resetScroll() {
    restoreController?.abort();
    restoreController = undefined;
    restoreVersion++;
    restoring = false;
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
    const follow = untrack(() => follow_tail && !restoring);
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

<svelte:window onkeydown={expansionKeydown} onresize={resizeExpansion} />

{#snippet highlighted(value: string, keys = true)}
  {#each logTokens(value, keys) as token}
    {#if token.kind === "text"}{token.text}{:else}<span class={token.kind}>{token.text}</span>{/if}
  {/each}
{/snippet}

<div bind:this={frame} class="logs-frame" style:--logs-toolbar-height={`${controls_height}px`}>
  <div class="logs-placeholder" hidden={!floating} aria-hidden="true"></div>
  <div
    bind:this={viewport}
    id={panelId}
    class="logs-viewport"
    class:floating
    data-expanded={expanded}
    data-motion={moving}
    role={floating ? "dialog" : undefined}
    aria-modal={floating ? true : undefined}
    aria-label={floating ? labels.results : undefined}
  >
    <div bind:this={reveal} class="logs-reveal">
      <div bind:this={content} class="logs-content">
        <PanelSurface class="logs-panel">
          {#snippet header()}
            <div class="logs-controls" bind:clientHeight={controls_height}>
              <div class="logs-search-viewport">
                <div bind:this={searchReveal} class="logs-search-reveal">
                  <SearchField
                    class="logs-search"
                    label={labels.filter}
                    bind:value={filter}
                    oninput={resetScroll}
                  />
                </div>
              </div>
              <div class="logs-controls-actions" bind:this={actions}>
                <Tooltip value={labels.wrap}>
                  <Button
                    type="button"
                    onclick={() => {
                      cancelAnchorRestore();
                      wrapPreference.current = !wrap;
                    }}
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
                <Tooltip value={expanded ? labels.collapse : labels.expand}>
                  <Button
                    type="button"
                    onclick={() => void toggleExpanded()}
                    aria-label={expanded ? labels.collapse : labels.expand}
                    aria-expanded={expanded}
                    aria-controls={panelId}
                    data-log-expand
                  >
                    {#if expanded}<Collapse size={22} />{:else}<Expand size={22} />{/if}
                  </Button>
                </Tooltip>
              </div>
            </div>
          {/snippet}

          <div class="logs-list-clip">
            <div
              bind:this={container}
              bind:clientHeight={container_height}
              onscroll={scrollTopChanges}
              onwheel={cancelAnchorRestore}
              ontouchstart={cancelAnchorRestore}
              onpointerdown={cancelAnchorRestore}
              class="container"
              class:wrap
              class:following={follow_tail}
              role="region"
              aria-label={labels.results}
              tabindex="-1"
            >
              {#if hasEntries && filter.trim() && !items_filtered.length}
                <div class="empty">{labels.empty}</div>
              {/if}
              {#key wrap}
                <VirtualList
                  bind:this={list}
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
          </div>
        </PanelSurface>
      </div>
    </div>
  </div>
</div>

<style>
  .logs-frame {
    --logs-normal-height: calc(100vh - 310px);
    min-width: 0;
  }
  .logs-placeholder {
    height: calc(
      max(12rem, var(--logs-normal-height)) + var(--logs-toolbar-height) + var(--panel-inset) * 2 +
        12px
    );
  }
  .logs-viewport.floating {
    position: fixed;
    inset: 0;
    height: 100dvh;
    z-index: 12;
    overflow: clip;
  }
  .logs-reveal,
  .logs-content {
    min-width: 0;
  }
  .floating .logs-reveal,
  .floating .logs-content {
    height: 100%;
  }
  .floating .logs-reveal {
    overflow: clip;
    background: var(--bg-dark-extra);
  }
  .logs-viewport[data-motion="true"],
  .logs-viewport[data-motion="true"] .logs-reveal,
  .logs-viewport[data-motion="true"] .logs-content,
  .logs-viewport[data-motion="true"] .logs-search-reveal,
  .logs-viewport[data-motion="true"] :global(.logs-search) {
    will-change: transform;
  }
  .floating :global(.logs-panel) {
    display: grid;
    grid-template-rows: auto minmax(0, 1fr);
    box-sizing: border-box;
    height: 100%;
    border-radius: 0;
  }
  .floating .logs-list-clip {
    overflow: clip;
    min-width: 0;
    min-height: 0;
  }
  .floating .container {
    box-sizing: border-box;
    height: 100%;
    min-height: 0;
    border-radius: 0;
    overscroll-behavior: contain;
  }
  .container {
    position: relative;
    height: var(--logs-normal-height);
    min-height: 12rem;
    overflow: auto;
    overflow-anchor: auto;
    padding: 5px 0.5rem;
    border-radius: 0 0 var(--radius-panel) var(--radius-panel);
    background-color: var(--bg-dark-extra);
  }
  .container.following,
  .logs-viewport[data-motion="true"] .container {
    overflow-anchor: none;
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
  .logs-search-viewport {
    flex: 1;
    min-width: 0;
  }
  .logs-search-viewport,
  .logs-search-reveal {
    overflow: clip;
    border-radius: var(--radius-panel);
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
    .logs-search-viewport {
      flex-basis: 100%;
    }
    .logs-controls-actions {
      margin-left: auto;
    }
  }
</style>
