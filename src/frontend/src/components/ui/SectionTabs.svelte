<script lang="ts">
  import { Tabs } from "bits-ui";

  type Props = {
    items: readonly { value: string; label: string; count?: number }[];
    label: string;
    class?: string;
    disabled?: boolean;
  };
  let { items, label, class: className = "", disabled = false }: Props = $props();
</script>

<Tabs.List class={`section-tabs ${className}`} aria-label={label}>
  {#each items as item (item.value)}
    <Tabs.Trigger value={item.value} aria-label={item.label} {disabled}>
      {item.label}
      {#if item.count !== undefined}
        <span class="section-tab-count" aria-hidden="true">{item.count}</span>
      {/if}
    </Tabs.Trigger>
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
  .section-tab-count {
    margin-left: 0.25rem;
    font-size: 0.85em;
    color: var(--text-2);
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
