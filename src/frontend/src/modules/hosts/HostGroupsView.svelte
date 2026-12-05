<script lang="ts">
  import { getContext, setContext, tick, untrack, type Snippet } from "svelte";

  import CollectionNavigation from "../../components/layout/CollectionNavigation.svelte";
  import PageControls from "../../components/layout/PageControls.svelte";
  import Button from "../../components/ui/Button.svelte";
  import Placeholder from "../../components/ui/Placeholder.svelte";
  import VirtualList from "../../components/ui/VirtualList.svelte";
  import { t } from "../../data/locale.svelte";
  import { SizeEstimate, type VirtualMeasurement } from "../../lib/virtual/size-estimate.svelte";
  import GroupPanel from "../groups/components/GroupPanel.svelte";
  import Search from "../groups/components/Search.svelte";
  import { GROUPS_STORE_CONTEXT, type GroupDropSlotData } from "../groups/groups.svelte";
  import type { HostGroupsStore } from "./hosts.svelte";
  import ImportHostsDialog from "./ImportHostsDialog.svelte";

  import { droppable } from "../../lib/dnd";
  import { RULE_TYPES, type Rule } from "../../types";
  import { copyRulePatternsToClipboard } from "../../utils/copy-rule-patterns";
  import { randomId } from "../../utils/defaults";
  import { ipAddressColumnWidth } from "../../utils/ip-address-column";
  import { toast } from "../../utils/events";
  import { CONFIG_TRANSFER_CONTEXT, type ConfigTransferControls } from "../config-transfer/context";
  import {
    hostGroupValidationError,
    hostRuleKey,
    HostsDataError,
    isHostRuleType,
    makeHostRule,
    normalizeHostPattern,
    serializeHostRules,
    validHostIPv4,
    validHostIPv6,
    validHostRulePattern,
    type HostGroupImport,
  } from "./hosts-data";

  let {
    active,
    store,
    navigation,
  }: { active: boolean; store: HostGroupsStore; navigation: Snippet } = $props();
  setContext(
    GROUPS_STORE_CONTEXT,
    untrack(() => store),
  );
  const transfer = getContext<ConfigTransferControls>(CONFIG_TRANSFER_CONTEXT);
  const types = RULE_TYPES.filter(({ value }) => isHostRuleType(value));
  let width = $state(1280);
  let list: VirtualList;
  let root: HTMLDivElement;
  const ruleSize = new SizeEstimate({ desktop: 38, mobile: 112 });
  const panelSize = new SizeEstimate({ desktop: 72, mobile: 112 });
  const ruleEstimate = $derived(ruleSize.forWidth(width));
  const visible = $derived(
    store.searchActive
      ? store.visibleGroups.map((entry) => entry.group_index)
      : store.data.map((_, index) => index),
  );
  let importingGroupId = $state<string>();
  const importingGroup = $derived(store.hostGroups.find((group) => group.id === importingGroupId));

  untrack(() => {
    store.ensureGroupVisible = async (id) => {
      if (store.searchActive) {
        store.forceVisibleGroup(id);
        store.performSearch();
      }
      await tick();
      const index = store.data.findIndex((group) => group.id === id);
      const position = visible.indexOf(index);
      if (position >= 0) await list?.scrollToIndex(position, "nearest");
    };
  });

  function measurePanels(items: readonly VirtualMeasurement[]) {
    panelSize.learn(
      width,
      items.filter(({ index }) => {
        const group = store.data[visible[index]];
        return group && !store.open_state[group.id];
      }),
    );
  }

  async function showError() {
    const group = store.hostGroups.find((item) => hostGroupValidationError(item));
    if (!group) return;
    if (store.searchActive) {
      store.searchValue = "";
      await tick();
    }
    await store.ensureGroupVisible?.(group.id);
    const rule = group.rules.find((item) => !store.isRuleValid(group.id, item));
    if (rule) {
      store.open_state[group.id] = true;
      await tick();
      await store.ruleScrollers.get(group.id)?.(rule.id);
    }
    await tick();
    const panel = root.querySelector<HTMLElement>(`.group[data-uuid="${group.id}"]`);
    const field = panel?.querySelector<HTMLInputElement>('[aria-invalid="true"]');
    if (field) {
      field.focus();
      field.scrollIntoView({ block: "nearest" });
    } else toast.error(t(hostGroupValidationError(group) ?? "Check group fields"));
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

  async function importRules(value: HostGroupImport, signal: AbortSignal) {
    const index = store.hostGroups.findIndex((group) => group.id === importingGroupId);
    if (index < 0) return;
    const group = store.hostGroups[index];
    const existing = new Set(group.rules.map(hostRuleKey));
    const rules = value.rules.filter((rule) => !existing.has(hostRuleKey(rule)));
    await store.addRulesToGroup(
      index,
      rules.map(({ rule, type, address, enable }) =>
        makeHostRule(rule, randomId(), type, address, enable),
      ),
      { signal },
    );
    if (rules.length) {
      const filled = group.rules.filter(
        (rule) => rule.name.trim() || normalizeHostPattern(rule.rule, rule.type),
      );
      if (filled.length !== group.rules.length) store.tracker.replaceArray(group.rules, filled);
    }
    store.open_state[group.id] = true;
    store.markDataRevision();
    toast.success(`${t("Imported rules")}: ${rules.length}`);
  }
  function copyRules(rules: Rule[]) {
    try {
      copyRulePatternsToClipboard([{ rule: serializeHostRules(rules) }]);
    } catch (error) {
      toast.error(t(error instanceof HostsDataError ? error.message : "Failed to copy"));
    }
  }

  function addressValid(rule: Rule) {
    return (
      (!rule.name.trim() && !normalizeHostPattern(rule.rule, rule.type)) ||
      validHostIPv4(rule.name) ||
      validHostIPv6(rule.name)
    );
  }

  function patternValid(rule: Rule) {
    return (
      (!rule.name.trim() && !normalizeHostPattern(rule.rule, rule.type)) ||
      validHostRulePattern(rule.rule, rule.type)
    );
  }
</script>

<svelte:window bind:innerWidth={width} onkeydown={shortcut} />

<div bind:this={root}>
  <PageControls
    {active}
    controlsClass="collection-controls"
    addLabel={t("Add Group")}
    canAdd={store.dataLoaded && !store.fetchError && !store.saving && !transfer.busy()}
    onAdd={() => void store.addGroup()}
    canSave={transfer.pending() ? transfer.canSave("hosts") : store.canSaveHosts}
    hasUnsavedChanges={store.hasUnsavedChanges || transfer.pending()}
    saveBusy={store.saving ||
      (store.hasUnsavedChanges && store.validationPending) ||
      (transfer.pending() && transfer.busy())}
    onSave={() => void save()}
    onSaveBlocked={store.validationError ? showError : undefined}
    saveButtonId="save-host-groups"
    saveLabel={t("Save Changes")}
    exportLabel={t("Export Config")}
    onExport={() => void transfer.exportConfig()}
    importLabel={t("Import Config")}
    onImport={(event) => void transfer.importConfig(event)}
  >
    {#snippet search()}
      <CollectionNavigation navigation={active ? navigation : undefined}>
        {#snippet search()}<Search />{/snippet}
      </CollectionNavigation>
    {/snippet}
  </PageControls>

  {#if store.fetchError}
    <Placeholder variant="error" minHeight="auto" subtitle={t("Check connection or try again")}>
      {t("Failed to load groups")}
      {#snippet actions()}<Button onclick={() => void store.load()}>{t("Retry")}</Button>{/snippet}
    </Placeholder>
  {:else if !store.dataLoaded}
    <Placeholder variant="loading" minHeight="auto">{t("Loading groups...")}</Placeholder>
  {:else if store.noVisibleGroups}
    <Placeholder variant="empty" minHeight="auto">{t("No matches found")}</Placeholder>
  {:else if store.isEmptyData}
    <Placeholder variant="empty" minHeight="auto" subtitle={t("Create a new group to get started")}
      >{t("No groups yet")}</Placeholder
    >
  {/if}

  <div
    class="group-list"
    oninput={store.markDataRevision}
    onchange={(event) => {
      if (!(event.target instanceof HTMLInputElement && event.target.type === "text"))
        store.markDataRevision();
    }}
  >
    <VirtualList
      bind:this={list}
      count={visible.length}
      getKey={(index) => store.data[visible[index]].id}
      estimateSize={(index) => {
        const i = visible[index];
        const group = store.data[i];
        const count = store.searchActive
          ? (store.visibilityMap.get(i)?.length ?? group.rules.length)
          : group.rules.length;
        return (
          panelSize.forWidth(width) +
          (store.open_state[group.id] && count ? 28 + count * ruleEstimate : 0)
        );
      }}
      {active}
      revision={visible}
      onmeasure={measurePanels}
    >
      {#snippet children(index)}
        {@const group_index = visible[index]}
        {@const group = store.hostGroups[group_index]}
        <div class="group-wrapper">
          {#if index === 0}<div
              class="drop-slot top"
              aria-hidden="true"
              use:droppable={{
                data: { group_index, insert: "before" } as GroupDropSlotData,
                scope: "host-group",
                canDrop: store.canDropGroup,
                dropEffect: "move",
                onDrop: store.handleGroupSlotDrop,
              }}
            ></div>{/if}
          <GroupPanel
            {group_index}
            {active}
            {ruleEstimate}
            onmeasureRules={(items) => ruleSize.learn(width, items)}
            showDestination={false}
            ruleNameLabel="IP address"
            ruleNamePlaceholder="IPv4 or IPv6"
            ruleNameColumnWidth={(rules) => ipAddressColumnWidth(rules, (rule) => rule.name)}
            isRuleNameValid={addressValid}
            isRulePatternValid={patternValid}
            onCopyRules={copyRules}
            ruleTypes={types}
            groupScope="host-group"
            ruleScope="host-rule"
            on:importRules={() => (importingGroupId = group.id)}
          />
          <div
            class="drop-slot bottom"
            aria-hidden="true"
            use:droppable={{
              data: { group_index, insert: "after" } as GroupDropSlotData,
              scope: "host-group",
              canDrop: store.canDropGroup,
              dropEffect: "move",
              onDrop: store.handleGroupSlotDrop,
            }}
          ></div>
        </div>
      {/snippet}
    </VirtualList>
  </div>
</div>

{#if importingGroup}
  <ImportHostsDialog
    open
    group={importingGroup}
    revision={store.dataRevision}
    onclose={() => (importingGroupId = undefined)}
    onimport={importRules}
  />
{/if}

<style>
  .group-list {
    min-height: 1px;
  }
  .group-wrapper {
    position: relative;
    padding-bottom: 1rem;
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
