<script lang="ts">
  import { getContext, setContext, tick, untrack, type Snippet } from "svelte";

  import CollectionNavigation from "../../components/layout/CollectionNavigation.svelte";
  import PageControls from "../../components/layout/PageControls.svelte";
  import Button from "../../components/ui/Button.svelte";
  import Placeholder from "../../components/ui/Placeholder.svelte";
  import VirtualList from "../../components/ui/VirtualList.svelte";
  import { t } from "../../data/locale.svelte";
  import { SizeEstimate, type VirtualMeasurement } from "../../lib/virtual/size-estimate.svelte";
  import SubscriptionPanel, {
    intervals,
  } from "../subscriptions/components/SubscriptionPanel.svelte";
  import SubscriptionSearch from "../subscriptions/components/SubscriptionSearch.svelte";
  import AddSubscriptionDialog from "../subscriptions/dialogs/AddSubscriptionDialog.svelte";
  import {
    SUBSCRIPTIONS_STORE_CONTEXT,
    type SubscriptionDropSlotData,
  } from "../subscriptions/subscriptions.svelte";
  import type { HostSubscriptionsStore } from "./hosts.svelte";

  import { droppable } from "../../lib/dnd";
  import type { SubscriptionRule } from "../../types";
  import { toast } from "../../utils/events";
  import { fetcher } from "../../utils/fetcher";
  import { DEFAULT_SUBSCRIPTION_PRIORITY } from "../../utils/priority";
  import { CONFIG_TRANSFER_CONTEXT, type ConfigTransferControls } from "../config-transfer/context";
  import {
    hostSubscriptionValidationError,
    readHostSubscriptionRules,
    validHostIPv4,
    validHostsUrl,
    type HostSubscriptionRule,
    type HostSubscriptionRuleEditor,
  } from "./hosts-data";

  let {
    active,
    store,
    navigation,
  }: { active: boolean; store: HostSubscriptionsStore; navigation: Snippet } = $props();
  setContext(
    SUBSCRIPTIONS_STORE_CONTEXT,
    untrack(() => store),
  );
  const transfer = getContext<ConfigTransferControls>(CONFIG_TRANSFER_CONTEXT);
  let width = $state(1280);
  let root: HTMLDivElement;
  let list: VirtualList;
  let adding = $state(false);
  const previewRules = new Map<string, HostSubscriptionRule[]>();
  const intervalOptions = [{ value: 0, labelKey: "Manually" }, ...intervals];
  const ruleSize = new SizeEstimate({ desktop: 33, mobile: 108 });
  const panelSize = new SizeEstimate({ desktop: 100, mobile: 100 });
  const ruleEstimate = $derived(ruleSize.forWidth(width));
  const visible = $derived(
    store.searchActive
      ? store.visibleSubscriptions.map((entry) => entry.group_index)
      : store.data.map((_, index) => index),
  );

  function measurePanels(items: readonly VirtualMeasurement[]) {
    panelSize.learn(
      width,
      items.filter(({ index }) => {
        const subscription = store.data[visible[index]];
        return subscription && !store.open_state[subscription.id];
      }),
    );
  }

  function previewKey(url: string, fetchInterface = "") {
    return JSON.stringify([url, fetchInterface]);
  }

  async function loadSummary(url: string, signal: AbortSignal, fetchInterface: string) {
    previewRules.clear();
    const response = await fetcher.get<{ rules: unknown }>(
      `/hosts/subscriptions/rules?url=${encodeURIComponent(url)}&fetchInterface=${encodeURIComponent(fetchInterface)}`,
      { signal, silent: true },
    );
    const rules = readHostSubscriptionRules(response?.rules);
    if (signal.aborted) throw new DOMException("Preview cancelled", "AbortError");
    previewRules.set(previewKey(url, fetchInterface), rules);
    return {
      count: rules.length,
      types: {
        IPv4: rules.filter((rule) => validHostIPv4(rule.address)).length,
        IPv6: rules.filter((rule) => !validHostIPv4(rule.address)).length,
      },
    };
  }

  async function handleAdd(
    event: CustomEvent<{ url: string; name: string; interval: number; fetchInterface?: string }>,
  ) {
    const value = event.detail;
    const rules = previewRules.get(previewKey(value.url, value.fetchInterface));
    if (!rules) {
      toast.error(t("Failed to fetch rules"));
      return;
    }
    store.addHostSubscription({
      ...value,
      rules,
      lastUpdate: 0,
      enable: true,
      priority: DEFAULT_SUBSCRIPTION_PRIORITY,
    });
    previewRules.clear();
    await tick();
    await list?.scrollToIndex(0, "start");
  }

  async function showError() {
    const subscription = store.hostSubscriptions.find((item) =>
      hostSubscriptionValidationError(item),
    );
    if (!subscription) {
      if (store.validationError) toast.error(t(store.validationError));
      return;
    }
    if (store.searchActive) {
      store.searchValue = "";
      await tick();
    }
    const index = store.data.findIndex((item) => item.id === subscription.id);
    await list?.scrollToIndex(index, "nearest");
    await tick();
    const panel = root.querySelector<HTMLElement>(
      `.subscription-panel[data-uuid="${subscription.id}"]`,
    );
    const field = panel?.querySelector<HTMLInputElement>('[aria-invalid="true"]');
    if (field) field.focus();
    else
      toast.error(t(hostSubscriptionValidationError(subscription) ?? "Check subscription fields"));
  }

  async function save() {
    if (transfer.pending()) {
      await transfer.save("hosts");
      return;
    }
    if (store.canSaveHosts) await store.saveChanges();
    else if (store.hasUnsavedChanges) await showError();
  }

  function shortcut(event: KeyboardEvent) {
    if (
      !active ||
      event.defaultPrevented ||
      event.isComposing ||
      event.altKey ||
      event.shiftKey ||
      !(event.ctrlKey || event.metaKey) ||
      event.key.toLowerCase() !== "s" ||
      document.querySelector('[data-dialog-content][data-state="open"]')
    )
      return;
    event.preventDefault();
    void save();
  }

  // The adapter guarantees the additional address field in this store's rows.
  function addressOf(rule: SubscriptionRule) {
    return (rule as HostSubscriptionRuleEditor).address;
  }
</script>

<svelte:window bind:innerWidth={width} onkeydown={shortcut} />

<div bind:this={root}>
  <PageControls
    {active}
    controlsClass="collection-controls"
    addLabel={t("Add Subscription")}
    canAdd={store.dataLoaded &&
      !store.fetchError &&
      !store.saving &&
      !store.syncing &&
      !transfer.busy()}
    onAdd={() => (adding = true)}
    canSave={transfer.pending() ? transfer.canSave("hosts") : store.canSaveHosts}
    hasUnsavedChanges={store.hasUnsavedChanges || transfer.pending()}
    saveBusy={store.saving || store.syncing || (transfer.pending() && transfer.busy())}
    onSave={() => void save()}
    onSaveBlocked={store.validationError ? showError : undefined}
    saveButtonId="save-host-subscriptions"
    saveLabel={t("Save Changes")}
    exportLabel={t("Export Config")}
    onExport={() => void transfer.exportConfig()}
    importLabel={t("Import Config")}
    onImport={(event) => void transfer.importConfig(event)}
  >
    {#snippet search()}
      <CollectionNavigation navigation={active ? navigation : undefined}>
        {#snippet search()}<SubscriptionSearch />{/snippet}
      </CollectionNavigation>
    {/snippet}
  </PageControls>
  {#if store.fetchError || store.conflict}
    <Placeholder
      variant="error"
      minHeight="auto"
      subtitle={t(
        store.conflict
          ? "Reload the latest data; your edits are kept"
          : "Check connection or try again",
      )}
    >
      {t(store.conflict ? "Subscription changed on the server" : "Failed to load subscriptions")}
      {#snippet actions()}<Button onclick={() => void store.load()}>{t("Retry")}</Button>{/snippet}
    </Placeholder>
  {:else if !store.dataLoaded}
    <Placeholder variant="loading" minHeight="auto">{t("Loading subscriptions...")}</Placeholder>
  {:else if store.noVisibleSubscriptions}
    <Placeholder variant="empty" minHeight="auto">{t("No matches found")}</Placeholder>
  {:else if store.isEmptyData}
    <Placeholder variant="empty" minHeight="auto" subtitle={t("Add a subscription to get started")}
      >{t("No subscriptions yet")}</Placeholder
    >
  {/if}
  <div
    class="subscription-list"
    oninput={store.markDataRevision}
    onchange={(event) => {
      if (!(event.target instanceof HTMLInputElement && event.target.type === "text"))
        store.markDataRevision();
    }}
  >
    {#snippet noDestination()}{/snippet}
    {#snippet ruleType()}<span class="host-rule-type">{t("Domain")}</span>{/snippet}
    <VirtualList
      bind:this={list}
      count={visible.length}
      getKey={(index) => store.data[visible[index]].id}
      estimateSize={(index) => {
        const i = visible[index];
        const sub = store.data[i];
        const count = store.searchActive
          ? (store.visibilityMap.get(i)?.length ?? sub.rules.length)
          : sub.rules.length;
        return (
          panelSize.forWidth(width) +
          (store.open_state[sub.id] && count ? 32 + count * ruleEstimate : 0)
        );
      }}
      {active}
      revision={visible}
      onmeasure={measurePanels}
    >
      {#snippet children(index)}
        {@const subscription_index = visible[index]}
        <div class="subscription-wrapper">
          {#if index === 0}<div
              class="drop-slot top"
              aria-hidden="true"
              use:droppable={{
                data: {
                  group_index: subscription_index,
                  insert: "before",
                } as SubscriptionDropSlotData,
                scope: "host-subscription",
                canDrop: () => true,
                dropEffect: "move",
                onDrop: store.handleSubscriptionSlotDrop,
              }}
            ></div>{/if}
          <SubscriptionPanel
            {subscription_index}
            {active}
            {ruleEstimate}
            onmeasureRules={(items) => ruleSize.learn(width, items)}
            destination={noDestination}
            ruleTypeCell={ruleType}
            ruleAddress={addressOf}
            dragScope="host-subscription"
            {intervalOptions}
          />
          <div
            class="drop-slot bottom"
            aria-hidden="true"
            use:droppable={{
              data: {
                group_index: subscription_index,
                insert: "after",
              } as SubscriptionDropSlotData,
              scope: "host-subscription",
              canDrop: () => true,
              dropEffect: "move",
              onDrop: store.handleSubscriptionSlotDrop,
            }}
          ></div>
        </div>
      {/snippet}
    </VirtualList>
  </div>
</div>

<AddSubscriptionDialog
  open={adding}
  showRoute={false}
  requireName
  {intervalOptions}
  validateUrl={validHostsUrl}
  {loadSummary}
  existingUrls={store.data.map((sub) => sub.url)}
  on:close={() => {
    adding = false;
    previewRules.clear();
  }}
  on:add={handleAdd}
/>

<style>
  .subscription-list {
    min-height: 1px;
  }
  .subscription-wrapper {
    position: relative;
    padding-bottom: 1rem;
  }
  .host-rule-type {
    font: 400 1rem var(--font);
    padding: 0.2rem 0.6rem;
    white-space: nowrap;
  }
  .drop-slot {
    position: absolute;
    inset-inline: 0;
    height: 1rem;
    pointer-events: none;
    opacity: 0;
  }
  .drop-slot.top {
    top: -0.75rem;
  }
  .drop-slot.bottom {
    bottom: 0;
  }
  :global(html.dnd-dragging) .drop-slot {
    pointer-events: auto;
  }
  .drop-slot:global([data-dnd-over="true"]) {
    background: color-mix(in oklab, var(--accent) 35%, transparent);
    opacity: 1;
  }
</style>
