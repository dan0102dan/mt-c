<script lang="ts">
  import { Tabs } from "bits-ui";

  import SectionTabs from "../../components/ui/SectionTabs.svelte";
  import { t } from "../../data/locale.svelte";
  import SubscriptionsView from "../subscriptions/SubscriptionsView.svelte";
  import GroupsView from "./GroupsView.svelte";

  let {
    active = true,
    selected = $bindable("groups"),
    onGroupsReady,
    onSubscriptionsReady,
  }: {
    active?: boolean;
    selected?: string;
    onGroupsReady?: () => void;
    onSubscriptionsReady?: () => void;
  } = $props();

  const tabs = $derived([
    { value: "groups", label: t("Groups") },
    { value: "subscriptions", label: t("Subscriptions") },
  ]);
</script>

{#snippet navigation()}
  <SectionTabs items={tabs} label={t("Routing")} />
{/snippet}

<Tabs.Root bind:value={selected}>
  <Tabs.Content value="groups">
    <GroupsView
      {navigation}
      active={active && selected === "groups"}
      onRenderComplete={onGroupsReady}
    />
  </Tabs.Content>
  <Tabs.Content value="subscriptions">
    <SubscriptionsView
      {navigation}
      active={active && selected === "subscriptions"}
      onRenderComplete={onSubscriptionsReady}
    />
  </Tabs.Content>
</Tabs.Root>
