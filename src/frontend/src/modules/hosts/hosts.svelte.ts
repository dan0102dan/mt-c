import { tick } from "svelte";

import { t } from "../../data/locale.svelte";
import { GroupsStore } from "../groups/groups.svelte";
import { SubscriptionsStore } from "../subscriptions/subscriptions.svelte";

import type { Rule, SubscriptionRule } from "../../types";
import { defaultGroup, randomId } from "../../utils/defaults";
import { overlay, toast } from "../../utils/events";
import { isFetchInterface } from "../../utils/fetch-interface";
import { fetcher } from "../../utils/fetcher";
import {
  appliedHostsConfig,
  buildHostGroups,
  buildHostSubscriptions,
  hostGroupsSnapshot,
  hostGroupToEditor,
  hostGroupValidationError,
  hostRuleKey,
  hostRuleValidationError,
  HostsDataError,
  hostSubscriptionNeedsSaveForSync,
  hostSubscriptionsSnapshot,
  hostSubscriptionToEditor,
  isHostSubscriptionConflict,
  normalizeHostPattern,
  readHostGroups,
  readHostSubscriptions,
  validHostDomain,
  validHostIPv4,
  validHostIPv6,
  validHostsUrl,
  type HostGroup,
  type HostGroupEditor,
  type HostSubscription,
  type HostSubscriptionEditor,
} from "./hosts-data";
import { retainHostsDraft, retainHostSubscriptionsDraft } from "./hosts-draft";

function reportDataError(error: unknown) {
  if (error instanceof HostsDataError) toast.error(t(error.message));
}

function freshId(items: readonly { id: string; rules: readonly { id: string }[] }[]) {
  const used = new Set(items.flatMap((item) => [item.id, ...item.rules.map((rule) => rule.id)]));
  let id = randomId();
  while (used.has(id)) id = randomId();
  return id;
}

export class HostGroupsStore extends GroupsStore {
  private generation = 0;
  private focusGeneration = 0;
  private saved: HostGroup[] = [];

  // Every load/create/import into this store goes through a hosts adapter.
  get hostGroups(): HostGroupEditor[] {
    return this.data as HostGroupEditor[];
  }
  get snapshot(): HostGroup[] {
    return hostGroupsSnapshot(this.hostGroups);
  }
  get baseline(): HostGroup[] {
    return structuredClone(this.saved);
  }

  validationError = $derived(
    this.hostGroups
      .map((group) => hostGroupValidationError({ ...group, rules: [] }))
      .find(Boolean) ??
      (this.duplicateRuleIds.size ? "Duplicate hosts rule in a group" : undefined) ??
      (!this.valid_rules ? "Check group fields" : undefined),
  );
  canSaveHosts = $derived(
    this.hasUnsavedChanges && !this.saving && !this.validationPending && !this.validationError,
  );

  override isRuleValid = (_groupId: string, rule: Rule) => !hostRuleValidationError(rule);
  override getRuleDuplicateKey = (rule: Rule, groupId: string) =>
    `${groupId}\n${hostRuleKey(rule)}`;

  stageHosts(baseline: HostGroup[], draft: HostGroup[]) {
    ++this.generation;
    this.saved = structuredClone(baseline);
    this.stageImport(baseline.map(hostGroupToEditor), draft.map(hostGroupToEditor));
  }

  acceptHosts(
    baseline: HostGroup[],
    draft: HostGroup[] = baseline,
    { persisted = true }: { persisted?: boolean } = {},
  ) {
    this.stageHosts(baseline, draft);
    if (persisted) this.persistencePending = false;
  }

  async load() {
    if (this.saving) return;
    const generation = ++this.generation;
    this.fetchError = false;
    try {
      const response = await fetcher.get<{ groups: unknown }>("/hosts/groups");
      const groups = readHostGroups(response?.groups);
      if (generation !== this.generation) return;
      const editors = groups.map(hostGroupToEditor);
      const retained = this.dataLoaded
        ? retainHostsDraft(
            this.saved.map(hostGroupToEditor),
            $state.snapshot(this.hostGroups),
            editors,
          )
        : editors;
      this.stageHosts(groups, hostGroupsSnapshot(retained));
    } catch (error) {
      if (generation === this.generation) {
        this.fetchError = true;
        reportDataError(error);
      }
    } finally {
      if (generation === this.generation) this.dataLoaded = true;
    }
  }

  override async addGroup() {
    const focusGeneration = ++this.focusGeneration;
    const origin = document.activeElement;
    const id = freshId(this.hostGroups);
    const group: HostGroupEditor = {
      ...defaultGroup(),
      id,
      interface: "",
    };
    group.rules.push({
      id: freshId([...this.hostGroups, group]),
      name: "",
      rule: "",
      type: "domain",
      enable: true,
    });
    this.data.unshift(group);
    this.open_state[id] = true;
    this.markDataRevision();
    this.forceVisibleGroup(id);
    await tick();
    await this.ensureGroupVisible?.(id);
    await tick();
    if (
      focusGeneration === this.focusGeneration &&
      (document.activeElement === origin ||
        document.activeElement === document.body ||
        !document.activeElement?.isConnected)
    )
      document.querySelector<HTMLInputElement>(`.group[data-uuid="${id}"] .group-name`)?.focus();
  }

  override async addRuleToGroup(index: number, rule: Rule, focus = false) {
    await super.addRuleToGroup(
      index,
      {
        ...rule,
        // Keep the existing default for an empty Add row; imported or supplied
        // patterns retain their explicit type.
        type:
          !rule.name.trim() && !normalizeHostPattern(rule.rule, rule.type) ? "domain" : rule.type,
        id: freshId(this.hostGroups),
      },
      focus,
    );
  }

  override async saveChanges() {
    if (!this.canSaveHosts) return;
    const submitted = $state.snapshot(this.hostGroups);
    let groups: HostGroup[];
    try {
      groups = buildHostGroups(submitted);
    } catch (error) {
      reportDataError(error);
      return;
    }
    ++this.generation;
    this.saving = true;
    overlay.show(t("saving changes..."));
    const accept = (canonical: HostGroup[], persisted: boolean) => {
      const retained = retainHostsDraft(
        submitted,
        $state.snapshot(this.hostGroups),
        canonical.map(hostGroupToEditor),
      );
      this.stageHosts(canonical, hostGroupsSnapshot(retained));
      this.persistencePending = !persisted;
    };
    try {
      const response = await fetcher.put<{ groups: unknown }>("/hosts/groups", { groups });
      accept(readHostGroups(response?.groups), true);
      toast.success(t("Saved"));
    } catch (error) {
      const applied = appliedHostsConfig(error)?.groups;
      if (applied) accept(applied, false);
      else reportDataError(error);
    } finally {
      overlay.hide();
      this.saving = false;
    }
  }

  override destroy() {
    ++this.generation;
    ++this.focusGeneration;
    super.destroy();
  }
}

export class HostSubscriptionsStore extends SubscriptionsStore {
  private generation = 0;
  private saved: HostSubscription[] = [];
  syncing = $state(false);
  conflict = $state(false);

  get hostSubscriptions(): HostSubscriptionEditor[] {
    return this.data as HostSubscriptionEditor[];
  }
  get snapshot(): HostSubscription[] {
    return hostSubscriptionsSnapshot(this.hostSubscriptions);
  }
  get baseline(): HostSubscription[] {
    return structuredClone(this.saved);
  }

  validationError = $derived.by(() => {
    if (this.hasValidationErrors) return "Check subscription fields";
    for (const subscription of this.hostSubscriptions) {
      if (!validHostsUrl(subscription.url)) return "Enter an HTTP or HTTPS hosts file URL";
      if (!isFetchInterface(subscription.fetchInterface ?? "")) return "Invalid download interface";
      if (new TextEncoder().encode(subscription.name.trim()).length > 255)
        return "Enter a subscription name of up to 255 bytes";
      if (
        !Number.isSafeInteger(subscription.interval) ||
        (subscription.interval ?? -1) < 0 ||
        (subscription.interval ?? 0) > 0xffffffff
      )
        return "Invalid update interval";
    }
  });
  canSaveHosts = $derived(
    this.hasUnsavedChanges &&
      !this.saving &&
      !this.syncing &&
      !this.conflict &&
      !this.validationError,
  );

  stageHosts(baseline: HostSubscription[], draft: HostSubscription[]) {
    ++this.generation;
    this.saved = baseline.map((item) => ({
      ...structuredClone(item),
      fetchInterface: item.fetchInterface ?? "",
    }));
    // The routing adapter fills absent overrides with []. Hosts distinguishes
    // absence (retain historical exceptions) from [] (deliberately clear them).
    this.tracker.reset(baseline.map(hostSubscriptionToEditor));
    this.tracker.replaceDraft(draft.map(hostSubscriptionToEditor));
    this.fetchError = false;
    this.conflict = false;
    this.dataLoaded = true;
    this.markDataRevision();
  }

  override isRuleValid = (_subscriptionId: string, rule: SubscriptionRule) => {
    const address = (rule as HostSubscriptionEditor["rules"][number]).address;
    return (
      rule.type === "domain" &&
      validHostDomain(rule.rule) &&
      typeof address === "string" &&
      (validHostIPv4(address) || validHostIPv6(address))
    );
  };

  acceptHosts(
    baseline: HostSubscription[],
    draft: HostSubscription[] = baseline,
    { persisted = true }: { persisted?: boolean } = {},
  ) {
    this.stageHosts(baseline, draft);
    if (persisted) this.persistencePending = false;
  }

  async load() {
    if (this.saving || this.syncing) return;
    const generation = ++this.generation;
    this.fetchError = false;
    try {
      const response = await fetcher.get<{ subscriptions: unknown }>("/hosts/subscriptions");
      const subscriptions = readHostSubscriptions(response?.subscriptions);
      if (generation !== this.generation) return;
      const retained = this.dataLoaded
        ? retainHostSubscriptionsDraft(this.saved, this.snapshot, subscriptions)
        : subscriptions;
      this.stageHosts(subscriptions, retained);
    } catch (error) {
      if (generation === this.generation) {
        this.fetchError = true;
        reportDataError(error);
      }
    } finally {
      if (generation === this.generation) this.dataLoaded = true;
    }
  }

  addHostSubscription(subscription: Omit<HostSubscription, "id">) {
    const used = new Set(
      this.hostSubscriptions.flatMap((item) => [item.id, ...item.rules.map((rule) => rule.id)]),
    );
    const unique = () => {
      let id = randomId();
      while (used.has(id)) id = randomId();
      used.add(id);
      return id;
    };
    const rules = subscription.rules.map((rule) => {
      const id = used.has(rule.id) ? unique() : rule.id;
      used.add(id);
      return { ...rule, id };
    });
    const editor = hostSubscriptionToEditor({
      ...subscription,
      rules,
      id: unique(),
    });
    this.data.unshift(editor);
    this.open_state[editor.id] = true;
    this.markDataRevision();
    this.forceVisibleGroup(editor.id);
  }

  override async deleteSubscription(index: number, confirmed = false) {
    if (this.saving || this.syncing || (!confirmed && !confirm(t("Delete this subscription?"))))
      return;
    const removed = this.data[index];
    if (!removed) return;
    this.data.splice(index, 1);
    delete this.open_state[removed.id];
    this.removeForcedGroup(removed.id);
    this.markDataRevision();
  }

  override performSearch() {
    super.performSearch();
    const query = this.normalizedSearch;
    if (!query) return;
    const visible = new Map(this.visibleSubscriptions.map((entry) => [entry.group_index, entry]));
    for (let index = 0; index < this.hostSubscriptions.length; index++) {
      const existing = visible.get(index);
      if (existing?.ruleIndices === null) continue;
      const matches = new Set(existing?.ruleIndices ?? []);
      this.hostSubscriptions[index].rules.forEach((rule, ruleIndex) => {
        if (rule.address.toLowerCase().includes(query)) matches.add(ruleIndex);
      });
      if (matches.size)
        visible.set(index, { group_index: index, ruleIndices: [...matches].sort((a, b) => a - b) });
    }
    this.visibleSubscriptions = [...visible.values()].sort((a, b) => a.group_index - b.group_index);
  }

  override async syncSubscription(index: number) {
    if (this.saving || this.syncing) return;
    if (this.importPending) {
      toast.info(t("Save the imported configuration before syncing subscriptions."));
      return;
    }
    const subscription = this.hostSubscriptions[index];
    if (!subscription) return;
    if (
      hostSubscriptionNeedsSaveForSync(
        this.saved.find((item) => item.id === subscription.id),
        subscription,
      ) ||
      this.persistencePending
    ) {
      toast.info(t("Save subscription changes before syncing"));
      return;
    }
    if (!isFetchInterface(subscription.fetchInterface ?? "")) {
      toast.error(t("Invalid download interface"));
      return;
    }
    ++this.generation;
    this.syncing = true;
    overlay.show(t("syncing..."));
    try {
      const response = await fetcher.post<unknown>(`/hosts/subscriptions/${subscription.id}/sync`, {
        fetchInterface: subscription.fetchInterface ?? "",
      });
      const [canonical] = readHostSubscriptions([response]);
      if (canonical.id !== subscription.id)
        throw new HostsDataError("Invalid domain addresses response");
      const saved = this.saved.map((item) => (item.id === canonical.id ? canonical : item));
      const retained = retainHostSubscriptionsDraft(this.saved, this.snapshot, saved);
      this.stageHosts(saved, retained);
      toast.success(t("Synced"));
    } catch (error) {
      const applied = appliedHostsConfig(error)?.subscriptions;
      if (applied) {
        const retained = retainHostSubscriptionsDraft(this.saved, this.snapshot, applied);
        this.stageHosts(applied, retained);
        this.persistencePending = true;
      } else {
        if (isHostSubscriptionConflict(error)) this.conflict = true;
        reportDataError(error);
      }
    } finally {
      overlay.hide();
      this.syncing = false;
    }
  }

  override async saveChanges() {
    if (!this.canSaveHosts) return;
    const submittedEditors = $state.snapshot(this.hostSubscriptions);
    const submitted = hostSubscriptionsSnapshot(submittedEditors);
    let subscriptions: HostSubscription[];
    try {
      subscriptions = buildHostSubscriptions(submittedEditors);
    } catch (error) {
      reportDataError(error);
      return;
    }
    ++this.generation;
    this.saving = true;
    overlay.show(t("saving changes..."));
    const accept = (canonical: HostSubscription[], persisted: boolean) => {
      const retained = retainHostSubscriptionsDraft(submitted, this.snapshot, canonical);
      this.stageHosts(canonical, retained);
      this.persistencePending = !persisted;
    };
    try {
      const response = await fetcher.put<{ subscriptions: unknown }>("/hosts/subscriptions", {
        subscriptions,
      });
      accept(readHostSubscriptions(response?.subscriptions), true);
      toast.success(t("Saved"));
    } catch (error) {
      const applied = appliedHostsConfig(error)?.subscriptions;
      if (applied) accept(applied, false);
      else {
        if (isHostSubscriptionConflict(error)) this.conflict = true;
        reportDataError(error);
      }
    } finally {
      overlay.hide();
      this.saving = false;
    }
  }

  override destroy() {
    ++this.generation;
    super.destroy();
  }
}
