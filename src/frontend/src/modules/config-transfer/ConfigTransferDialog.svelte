<script lang="ts">
  import { Tabs } from "bits-ui";
  import { onMount, untrack } from "svelte";

  import Button from "../../components/ui/Button.svelte";
  import Checkbox from "../../components/ui/Checkbox.svelte";
  import GenericDialog from "../../components/ui/GenericDialog.svelte";
  import Placeholder from "../../components/ui/Placeholder.svelte";
  import SectionTabs from "../../components/ui/SectionTabs.svelte";
  import Select from "../../components/ui/Select.svelte";
  import Switch from "../../components/ui/Switch.svelte";
  import Tooltip from "../../components/ui/Tooltip.svelte";
  import { t } from "../../data/locale.svelte";

  import { Check, Scan } from "../../components/ui/icons";
  import { unsupportedSettings } from "./adapter";
  import type { ImportPreview, PlannerRequest, PlannerResponse } from "./import-planner";
  import {
    conflictKey,
    hostsImportItems,
    sections,
    selectedHosts,
    type Choice,
    type ImportPlan,
    type PortableConfig,
    type Section,
    type Snapshot,
  } from "./model";

  type ImportTab = "routing" | "hosts" | "settings";
  type Subsection = "groups" | "subscriptions";
  type ImportEntry = {
    key: string;
    section: Section;
    subsection?: Subsection;
    index: number;
    name: string;
    meta: string;
  };
  const tabs: ImportTab[] = ["routing", "hosts", "settings"];
  const subsections: Subsection[] = ["groups", "subscriptions"];
  const tabFor = (section: Section): ImportTab =>
    section === "groups" || section === "subscriptions"
      ? "routing"
      : section === "profiles"
        ? "settings"
        : section;
  type ChoiceMap = Record<string, Choice>;
  type Props = {
    open: boolean;
    initialSection: "groups" | "subscriptions" | "hosts" | "settings";
    initialSubsection?: Subsection;
    imported: PortableConfig;
    current: Snapshot;
    policies: { id: string; name: string; available: boolean }[];
    policySupported: boolean;
    busy?: boolean;
    onclose: () => void;
    onapply: (plan: ImportPlan) => Promise<void>;
  };
  let {
    open,
    initialSection,
    initialSubsection = "groups",
    imported,
    current,
    policies,
    policySupported,
    busy = false,
    onclose,
    onapply,
  }: Props = $props();

  const names: Record<Section, string> = $derived({
    groups: t("Groups"),
    subscriptions: t("Subscriptions"),
    profiles: t("Profiles"),
    settings: t("Settings"),
    hosts: t("Domain addresses"),
  });
  const tabNames: Record<ImportTab, string> = $derived({
    routing: t("Routing"),
    hosts: names.hosts,
    settings: names.settings,
  });
  const settingNames: Record<string, string> = $derived({
    keeneticPolicy: t("Routing policy"),
  });
  const choiceOptions = $derived([
    { value: "keep", label: t("Keep current") },
    { value: "replace", label: t("Use imported") },
    { value: "copy", label: t("Create a copy") },
  ]);
  let replaceMode = $state(false);
  const mode = $derived(replaceMode ? "replace" : "merge");
  function showTab(value: string) {
    if (!working && tabs.includes(value as ImportTab)) activeTab = value as ImportTab;
  }
  function showSubsection(tab: "routing" | "hosts", value: string) {
    if (!working && (value === "groups" || value === "subscriptions"))
      activeSubsections[tab] = value;
  }
  const entries = $derived(
    sections.flatMap<ImportEntry>((section) => {
      if (imported[section] === undefined) return [];
      if (section === "settings")
        return Object.keys(imported.settings ?? {}).map((field) => ({
          key: `settings:${field}`,
          section,
          index: -1,
          name: settingNames[field] ?? field,
          meta: "",
        }));
      if (section === "hosts") {
        const items: ImportEntry[] = hostsImportItems(imported.hosts).map((item, index) => ({
          key: `hosts:${index}`,
          section,
          subsection: item.kind === "group" ? "groups" : "subscriptions",
          index,
          name:
            item.name ||
            `${names[item.kind === "group" ? "groups" : "subscriptions"]} ${index + 1}`,
          meta:
            item.kind === "group"
              ? `#${item.value.rules.length}`
              : visibleValue("url" in item.value ? item.value.url : "", "url"),
        }));
        for (const subsection of subsections) {
          if (!imported.hosts![subsection].length)
            items.push({
              key: `hosts:${subsection}:empty`,
              section,
              subsection,
              index: -1,
              name: names[subsection],
              meta: "",
            });
        }
        return items;
      }
      const subsection = section === "groups" || section === "subscriptions" ? section : undefined;
      const items = imported[section] ?? [];
      // An explicit empty collection is an importable instruction in Replace
      // mode. Give it a checkbox; an absent section still has no entry.
      if (!items.length)
        return [
          {
            key: `${section}:empty`,
            section,
            subsection,
            index: -1,
            name: names[section],
            meta: "",
          },
        ];
      return items.map((item, index) => ({
        key: `${section}:${index}`,
        section,
        subsection,
        index,
        name: item.name || `${names[section]} ${index + 1}`,
        meta:
          section === "groups"
            ? `#${imported.groups![index].rules.length}`
            : section === "profiles"
              ? imported.profiles![index].interfaces.join(" → ")
              : visibleValue(imported.subscriptions![index].url, "url"),
      }));
    }),
  );
  // Full exports include empty collections. Prefer actual objects/fields over
  // empty placeholders so a profile export opened from Groups selects profiles.
  // Empty-only files still preserve the source page for explicit Replace.
  const initial = untrack(() => {
    const populated = entries.filter((entry) => entry.index >= 0 || entry.section === "settings");
    const available = populated.length ? populated : entries;
    const requestedTab = tabFor(initialSection);
    const tab = available.some((entry) => tabFor(entry.section) === requestedTab)
      ? requestedTab
      : (tabs.find((candidate) => available.some((entry) => tabFor(entry.section) === candidate)) ??
        requestedTab);
    function subsectionFor(tab: "routing" | "hosts", preferred: Subsection): Subsection {
      const matching = entries.filter((entry) => tabFor(entry.section) === tab);
      const populated = matching.filter((entry) => entry.index >= 0);
      const available = populated.length ? populated : matching;
      return available.some((entry) => entry.subsection === preferred)
        ? preferred
        : (available[0]?.subsection ?? preferred);
    }
    return {
      tab,
      subsections: {
        routing: subsectionFor(
          "routing",
          initialSection === "subscriptions" ? "subscriptions" : "groups",
        ),
        hosts: subsectionFor("hosts", initialSubsection),
      },
    };
  });
  let activeTab = $state<ImportTab>(initial.tab);
  let activeSubsections = $state(initial.subsections);
  let excluded = $state(
    new Set<string>(
      untrack(() =>
        entries
          .filter(
            (entry) =>
              tabFor(entry.section) !== initial.tab ||
              (initial.tab !== "settings" && entry.subsection !== initial.subsections[initial.tab]),
          )
          .map((entry) => entry.key),
      ),
    ),
  );
  const visibleEntries = $derived(
    entries.filter(
      (entry) =>
        tabFor(entry.section) === activeTab &&
        (activeTab === "settings" || entry.subsection === activeSubsections[activeTab]),
    ),
  );
  const selectedCounts = $derived.by(() => {
    const counts: Record<ImportTab, number> = {
      routing: 0,
      hosts: 0,
      settings: 0,
    };
    for (const entry of entries) {
      if (!excluded.has(entry.key)) counts[tabFor(entry.section)]++;
    }
    return counts;
  });
  const subsectionCounts = $derived.by(() => {
    const counts = {
      routing: { groups: 0, subscriptions: 0 },
      hosts: { groups: 0, subscriptions: 0 },
    };
    for (const entry of entries) {
      const tab = tabFor(entry.section);
      if (tab !== "settings" && entry.subsection && !excluded.has(entry.key))
        counts[tab][entry.subsection]++;
    }
    return counts;
  });
  const tabEntriesSelected = $derived(
    visibleEntries.filter((entry) => !excluded.has(entry.key)).length,
  );
  const selectedCount = $derived(tabs.reduce((count, tab) => count + selectedCounts[tab], 0));
  function toggleEntry(key: string, checked: boolean) {
    const next = new Set(excluded);
    if (checked) next.delete(key);
    else next.add(key);
    excluded = next;
  }
  function selectAll(value: boolean) {
    const next = new Set(excluded);
    for (const entry of visibleEntries) {
      if (value) next.delete(entry.key);
      else next.add(entry.key);
    }
    excluded = next;
  }
  const selected = $derived(
    new Set(entries.filter((entry) => !excluded.has(entry.key)).map((entry) => entry.section)),
  );
  const input = $derived.by(() => {
    const groups = imported.groups?.filter(
      (_, index) => selected.has("groups") && !excluded.has(`groups:${index}`),
    );
    const subscriptions = imported.subscriptions?.filter(
      (_, index) => selected.has("subscriptions") && !excluded.has(`subscriptions:${index}`),
    );
    const referenced = new Set(
      [...(groups ?? []), ...(subscriptions ?? [])].map((item) => item.profile),
    );
    return {
      ...imported,
      hosts: selected.has("hosts") ? selectedHosts(imported.hosts, excluded) : undefined,
      settings:
        imported.settings === undefined
          ? undefined
          : Object.fromEntries(
              Object.entries(imported.settings).filter(
                ([field]) => !excluded.has(`settings:${field}`),
              ),
            ),
      groups,
      subscriptions,
      profiles: imported.profiles?.filter(
        (item, index) =>
          (selected.has("profiles") && !excluded.has(`profiles:${index}`)) ||
          referenced.has(item.id),
      ),
    };
  });
  let choices = $state<ChoiceMap>({});
  let policyId = $state("");
  let worker = $state.raw<Worker>();
  let version = 0;
  let planning = $state(true);
  let applying = $state(false);
  let planError = $state("");
  let preparedKey = $state("");
  let requestedKey = "";
  const selectionKey = $derived(
    JSON.stringify({
      mode,
      excluded: [...excluded],
      choices: Object.entries(choices),
      policyId,
    }),
  );
  const working = $derived(busy || applying);
  const pending = $derived(!planError && (planning || preparedKey !== selectionKey));
  let plan = $state.raw<ImportPreview>({
    problems: [],
    conflicts: [],
    changes: [],
    next: { groups: [], subscriptions: [], profiles: [] },
  });

  onMount(() => {
    let alive = true;
    try {
      const planner = new Worker(new URL("./import-planner.worker.ts", import.meta.url), {
        type: "module",
      });
      planner.onmessage = (event: MessageEvent<PlannerResponse>) => {
        const message = event.data;
        if (!alive || message.version !== version) return;
        if (message.type === "preview") {
          plan = message.preview;
          preparedKey = requestedKey;
          planning = false;
          planError = "";
        } else if (message.type === "error") {
          planning = false;
          applying = false;
          planError = t("Failed to import configuration");
          console.error("Import planner failed", message.message);
        } else if (applying && preparedKey === selectionKey) {
          void onapply(message.plan).finally(() => {
            applying = false;
          });
        } else {
          applying = false;
        }
      };
      planner.onerror = () => {
        if (!alive) return;
        planning = false;
        applying = false;
        planError = t("Failed to import configuration");
      };
      planner.postMessage({ type: "init", current, imported } satisfies PlannerRequest);
      worker = planner;
      return () => {
        alive = false;
        worker = undefined;
        planner.terminate();
      };
    } catch (error) {
      planning = false;
      planError = t("Failed to import configuration");
      console.error("Import planner could not start", error);
    }
  });

  $effect(() => {
    const key = selectionKey;
    if (!worker) return;
    requestedKey = key;
    planning = true;
    planError = "";
    const request: PlannerRequest = {
      type: "plan",
      version: ++version,
      mode,
      excluded: [...excluded],
      choices: Object.entries(choices),
      policyId: policyId || undefined,
    };
    worker.postMessage(request);
  });

  function applyPlan() {
    if (working || pending || !selectedCount || errors.length || !worker) return;
    applying = true;
    worker.postMessage({ type: "apply", version } satisfies PlannerRequest);
  }

  const inputPolicy = $derived.by(() => {
    if (!selected.has("settings")) return undefined;
    const source = input.settings?.keeneticPolicy;
    if (!source || typeof source !== "object" || Array.isArray(source)) return undefined;
    return source as { enabled?: boolean; policyId?: string; mode?: string };
  });
  const missingPolicy = $derived.by(() => {
    if (!inputPolicy) return false;
    if (!policySupported) return true;
    if (!inputPolicy.enabled) return false;
    const id = policyId || inputPolicy.policyId;
    return !id;
  });
  const errors = $derived([
    ...(planError ? [planError] : []),
    ...plan.problems.map(problemMessage),
    ...(selected.has("settings")
      ? unsupportedSettings(input.settings ?? {}, current.settings).map(
          (key) => `${t("Unsupported setting")}: ${key}`,
        )
      : []),
    ...(missingPolicy
      ? [policySupported ? t("Select policy") : t("This build does not support Keenetic policies")]
      : []),
  ]);
  function problemMessage(problem: string) {
    if (
      problem === "Policy ID must be shorter than 128 UTF-8 bytes and contain no control characters"
    ) {
      return t(problem);
    }
    const separator = problem.indexOf(": ");
    const reason = problem.slice(0, separator);
    const value = problem.slice(separator + 2);
    if (reason === "Invalid routing profile") {
      const split = value.indexOf(": ");
      const id = value.slice(0, split);
      const error = value.slice(split + 2);
      const profile = plan.next.profiles.find((item) => item.id === id);
      return `${t("Profile")} ${profile?.name.trim() || id}: ${t(error)}`;
    }
    if (reason === "Missing routing profile") {
      const removedProfile = current.profiles.some((profile) => profile.id === value);
      const changedRoutes = new Set(
        plan.changes
          .filter(
            (change) =>
              (change.section === "groups" || change.section === "subscriptions") &&
              change.kind !== "unchanged",
          )
          .map((change) => change.id),
      );
      const objects = [...plan.next.groups, ...plan.next.subscriptions]
        .filter(
          (route) => route.profile === value && (removedProfile || changedRoutes.has(route.id)),
        )
        .map((route) => route.name || names["groups"]);
      return `${t("Routing profiles are missing for")}: ${objects.join(", ")}. ${t("Deselect these objects or include their profiles in the file.")}`;
    }
    if (reason === "Profile contains duplicate interfaces after mapping")
      return `${t(reason)}: ${value}`;
    return `${t("Duplicate object ID")}: ${value}`;
  }
  function visibleValue(value: unknown, field: string) {
    if (value === undefined) return "—";
    if (/token|password|secret|key|credential/i.test(field)) return "••••";
    let printed = typeof value === "string" ? value : JSON.stringify(value);
    printed = printed.replace(/([?&](?:token|key|password|secret)=)[^&#]+/gi, "$1•••");
    return printed;
  }
  function setChoice(key: string, choice: string) {
    choices = { ...choices, [key]: choice as Choice };
  }
</script>

{#snippet selectionList()}
  <div class="controls-row">
    <div class="controls">
      <Button
        type="button"
        disabled={working || !visibleEntries.length}
        onclick={() => selectAll(true)}
      >
        <Check size={16} /><span class="with-icon">{t("All")}</span>
      </Button>
      <Button
        type="button"
        disabled={working || !visibleEntries.length}
        onclick={() => selectAll(false)}
      >
        <Scan size={16} /><span class="with-icon">{t("Reset")}</span>
      </Button>
    </div>
    <div class="selected-count">{tabEntriesSelected} / {visibleEntries.length}</div>
  </div>
  <div class="import-list">
    {#each sections as section}
      {#if visibleEntries.some((entry) => entry.section === section)}
        <section aria-label={names[section]}>
          {#if section === "profiles"}<h3>{names[section]}</h3>{/if}
          {#each visibleEntries.filter((entry) => entry.section === section) as entry (entry.key)}
            <label class="group-option">
              <Checkbox
                ariaLabel={entry.name}
                checked={!excluded.has(entry.key)}
                disabled={working}
                on:change={(event) => toggleEntry(entry.key, event.detail.checked)}
              />
              <div
                class="group-info"
                class:subscription-info={entry.subsection === "subscriptions"}
              >
                <span class="group-name">{entry.name}</span>
                {#if entry.meta}<span class="group-meta">{entry.meta}</span>{/if}
              </div>
            </label>
          {/each}
        </section>
      {/if}
    {/each}
    {#if !visibleEntries.length}<Placeholder variant="empty" compact iconSize={22} minHeight="120px"
        >{t("This file has no data for this section")}</Placeholder
      >{/if}
  </div>
{/snippet}

<GenericDialog {open} title={t("Import Config")} maxWidth={480} on:close={onclose}>
  <div slot="body" class="import-config" aria-busy={working || pending}>
    <Tabs.Root value={activeTab} onValueChange={showTab}>
      {#snippet child({ props })}
        <!-- Keep keyboard navigation within this row; nested tabs have their own root. -->
        <div {...props} class="import-tabs">
          <Tabs.List aria-label={t("Import sections")}>
            {#each tabs as tab}
              <Tabs.Trigger value={tab} disabled={working} aria-label={tabNames[tab]}>
                {tabNames[tab]}
                <span class="selected-count" aria-hidden="true">{selectedCounts[tab]}</span>
              </Tabs.Trigger>
            {/each}
          </Tabs.List>
        </div>
        {#each tabs as tab}
          {#if activeTab === tab}
            <Tabs.Content value={tab}>
              {#if tab === "settings"}
                {@render selectionList()}
              {:else}
                <Tabs.Root
                  value={activeSubsections[tab]}
                  onValueChange={(value) => showSubsection(tab, value)}
                >
                  <SectionTabs
                    label={tab === "routing" ? t("Routing") : t("Domain address sources")}
                    items={subsections.map((subsection) => ({
                      value: subsection,
                      label: names[subsection],
                      count: subsectionCounts[tab][subsection],
                    }))}
                    disabled={working}
                  />
                  {#each subsections as subsection}
                    {#if activeSubsections[tab] === subsection}
                      <Tabs.Content value={subsection} class="import-subtab-content">
                        {@render selectionList()}
                      </Tabs.Content>
                    {/if}
                  {/each}
                </Tabs.Root>
              {/if}
            </Tabs.Content>
          {/if}
        {/each}
      {/snippet}
    </Tabs.Root>
    {#if inputPolicy?.enabled && policySupported}
      <section class="mapping" aria-label={t("Policy mapping")}>
        <h3>{t("Routing policy")}</h3>
        <p>{t("Original policy")}: <code>{inputPolicy.policyId || t("Not specified")}</code></p>
        <Select
          class="form-select"
          selected={policyId || inputPolicy.policyId || ""}
          options={[
            { value: "", label: t("Select policy") },
            ...(inputPolicy.policyId && !policies.some((item) => item.id === inputPolicy.policyId)
              ? [{ value: inputPolicy.policyId, label: inputPolicy.policyId }]
              : []),
            ...policies.map((item) => ({
              value: item.id,
              label: item.name || item.id,
            })),
          ]}
          onValueChange={(value) => (policyId = value)}
          ariaLabel={t("Keenetic policy mapping")}
          disabled={working}
        />
      </section>
    {/if}

    {#if pending && !preparedKey}
      <Placeholder variant="loading" compact iconSize={22} minHeight="auto"
        >{t("Loading...")}</Placeholder
      >
    {/if}
    {#if plan.conflicts.length && mode === "merge"}
      <section class="mapping" aria-label={t("Conflicts")}>
        <h3>{t("Objects already exist")}</h3>
        {#each plan.conflicts as conflict (conflictKey(conflict.section, conflict.id))}
          <label class="mapping-line">
            <span>{conflict.name} <small>({names[conflict.section]})</small></span>
            <Select
              class="form-select"
              selected={choices[conflictKey(conflict.section, conflict.id)] || "keep"}
              options={choiceOptions}
              onValueChange={(value) =>
                setChoice(conflictKey(conflict.section, conflict.id), value)}
              ariaLabel={`${t("Resolve conflict for")} ${conflict.name}`}
              disabled={working}
            />
          </label>
        {/each}
      </section>
    {/if}
  </div>
  <div slot="actions" class="dialog-actions">
    <div class="mode-toggle">
      <span class:active={!replaceMode}>{t("Append")}</span>
      <Switch bind:checked={replaceMode} disabled={working} aria-label={t("Replace")} />
      <span class:active={replaceMode}>{t("Replace")}</span>
    </div>
    <div class="buttons">
      <Button type="button" onclick={onclose} disabled={working}>{t("Cancel")}</Button>
      <Tooltip value={errors.join("\n") || t("Import")}
        ><Button
          type="button"
          aria-description={errors.length ? errors.join("\n") : undefined}
          disabled={working || pending || !selectedCount || !!errors.length}
          onclick={applyPlan}
        >
          {working ? t("Applying…") : t("Import")}
        </Button></Tooltip
      >
    </div>
  </div>
</GenericDialog>

<style>
  .import-config {
    display: flex;
    flex-direction: column;
    gap: 1rem;
    min-width: 0;
    padding: 0.25rem 0.2rem;
    max-height: 60vh;
    overflow-y: auto;
    overflow-wrap: anywhere;
  }

  .controls-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
  }

  .controls {
    display: inline-flex;
    gap: 0.5rem;
  }

  .with-icon {
    margin-left: 0.25rem;
  }

  .mode-toggle {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.85rem;
    color: var(--text-2);
  }

  .mode-toggle span {
    transition: color 0.2s ease;
  }

  .mode-toggle span.active {
    color: var(--text);
    font-weight: 500;
  }

  .import-list {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
    padding: 0.5rem 0;
  }

  .group-option {
    display: flex;
    gap: 0.75rem;
    align-items: center;
    padding: 0.75rem 1rem;
    border-radius: 0.55rem;
    border: 1px solid var(--bg-light-extra);
    background-color: var(--bg-light);
    position: relative;
  }

  .group-info {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    flex: 1;
    min-width: 0;
  }

  .group-name {
    font-weight: 600;
    color: var(--text);
    word-break: break-word;
    flex: 1;
  }

  .group-meta {
    font-size: 0.8rem;
    color: var(--text-2);
    overflow-wrap: anywhere;
    max-width: 55%;
    min-width: 0;
    font-variant-numeric: tabular-nums;
  }

  .subscription-info {
    flex-direction: column;
    align-items: stretch;
    gap: 0.25rem;
  }

  .subscription-info .group-meta {
    max-width: 100%;
  }

  .dialog-actions {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-top: 0.75rem;
  }

  @media (max-width: 500px) {
    .dialog-actions {
      flex-direction: column;
      align-items: stretch;
      gap: 1rem;
    }

    .mode-toggle {
      justify-content: center;
    }

    .buttons {
      display: flex;
      width: 100%;
      justify-content: space-between;
    }
  }

  .buttons {
    display: flex;
    gap: 0.5rem;
  }

  .selected-count {
    font-size: 0.85rem;
    color: var(--text-2);
  }

  .import-list section {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }
  h3 {
    margin: 0;
    font-size: 1rem;
  }
  .mapping {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }
  .mapping p {
    margin: 0;
  }
  .mapping-line {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
    min-width: 0;
  }
  .import-config :global(.form-select) {
    width: 100%;
    min-width: 0;
  }
  .import-config :global(.form-select [data-select-trigger]) {
    width: 100%;
    box-sizing: border-box;
    background: var(--bg-dark-extra);
    border: 1px solid var(--bg-light-extra);
    padding: 0.75rem;
  }
  .import-config :global(.form-select .selected) {
    width: 100%;
    justify-content: space-between;
  }
  .import-config :global(.checkbox .box) {
    pointer-events: none;
  }
  .import-tabs :global([data-tabs-list]) {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
  }
  .import-tabs :global([data-tabs-trigger]) {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    min-width: 0;
    max-width: 100%;
    padding: 0.6rem;
    border: 1px solid var(--bg-light-extra);
    border-radius: 0.5rem;
    background: var(--bg-light);
    color: var(--text-2);
    font: 400 1rem var(--font);
    overflow-wrap: anywhere;
    cursor: pointer;
  }
  .import-tabs :global([data-tabs-trigger][data-state="active"]),
  .import-tabs :global([data-tabs-trigger]:hover) {
    background: var(--bg-light-extra);
    color: var(--text);
  }
  .import-tabs :global([data-tabs-trigger]:focus-visible) {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .import-config :global(.import-subtab-content) {
    margin-top: 0.75rem;
  }
</style>
