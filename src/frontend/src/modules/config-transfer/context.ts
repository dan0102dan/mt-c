import type { GroupsStore } from "../groups/groups.svelte";
import type { SubscriptionsStore } from "../subscriptions/subscriptions.svelte";

import type { Profile } from "../../types";
import type { HostsConfig } from "../hosts/hosts-data";
import type { TransferPolicy } from "./adapter";

export type ImportSaveSection = "groups" | "subscriptions" | "hosts" | "settings";

export type HostsDraftSource = {
  load: () => Promise<void>;
  get: (freshBaseline?: HostsConfig) => Partial<HostsConfig>;
  loaded: () => boolean;
  dirty: () => boolean;
  saving: () => boolean;
  valid: () => boolean;
  stage: (baseline: HostsConfig, draft: HostsConfig) => void;
  accept: (baseline: HostsConfig, draft: HostsConfig, options?: { persisted?: boolean }) => void;
};

export const CONFIG_TRANSFER_CONTEXT = Symbol("config-transfer");

export type PolicyDraftSource = {
  get: () => { enabled: boolean; policy_id: string; mode: "include" | "exclude" } | undefined;
  dirty: () => boolean;
  saving: () => boolean;
  valid: () => boolean;
  stage: (baseline: TransferPolicy, draft: TransferPolicy) => void;
  accept: (baseline: TransferPolicy, draft: TransferPolicy) => void;
  refresh: () => Promise<void>;
};

export type ConfigTransferControls = {
  registerGroups: (store: GroupsStore) => () => void;
  registerSubscriptions: (store: SubscriptionsStore) => () => void;
  registerPolicy: (source: PolicyDraftSource) => () => void;
  registerHosts: (source: HostsDraftSource) => () => void;
  connectionChangeBlocked: () => boolean;
  pending: () => boolean;
  busy: () => boolean;
  canSave: (section: ImportSaveSection) => boolean;
  save: (section: ImportSaveSection) => Promise<void>;
  routeProfiles: () => readonly Profile[];
  exportConfig: () => Promise<void>;
  importConfig: (event: Event) => Promise<void>;
};
