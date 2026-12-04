<script lang="ts">
  import { Tabs } from "bits-ui";

  type Props = {
    items: readonly { value: string; label: string }[];
    label: string;
    class?: string;
  };
  let { items, label, class: className = "" }: Props = $props();
</script>

<Tabs.List class={`section-tabs ${className}`} aria-label={label}>
  {#each items as item (item.value)}
    <Tabs.Trigger value={item.value}>{item.label}</Tabs.Trigger>
  {/each}
</Tabs.List>

<style>
  :global(.section-tabs) {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
  }
  :global(.section-tabs [data-tabs-trigger]) {
    border: 0;
    border-bottom: 2px solid transparent;
    border-radius: 0;
    padding: 0.5rem;
    background: transparent;
    color: var(--text-2);
    font: 400 1.1rem / 1.4 var(--font);
    cursor: pointer;
  }
  :global(.section-tabs [data-tabs-trigger][data-state="active"]) {
    color: var(--blue-light-extra);
    border-bottom-color: var(--blue-light-extra);
  }
  :global(.section-tabs [data-tabs-trigger]:hover) {
    color: var(--text);
  }
  :global(.section-tabs [data-tabs-trigger]:focus-visible) {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  @media (max-width: 700px) {
    :global(.section-tabs) {
      gap: var(--space-1);
    }
    :global(.section-tabs [data-tabs-trigger]) {
      padding-inline: 0.35rem;
      font-size: var(--text-small);
    }
  }
</style>
