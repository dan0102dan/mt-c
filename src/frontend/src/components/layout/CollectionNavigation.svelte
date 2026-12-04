<script lang="ts">
  import type { Snippet } from "svelte";

  let { navigation, search }: { navigation?: Snippet; search: Snippet } = $props();
</script>

<div class="collection-navigation" class:with-tabs={Boolean(navigation)}>
  {#if navigation}<div class="navigation">{@render navigation()}</div>{/if}
  <div class="collection-search">{@render search()}</div>
</div>

<style>
  .collection-navigation {
    display: flex;
    align-items: center;
    gap: 1rem;
    min-width: 0;
  }
  .navigation {
    flex: 0 0 auto;
  }
  .collection-search {
    min-width: 0;
    flex: 1;
  }
  :global(.page-controls.collection-controls .page-controls-search) {
    flex: 1;
  }
  @media (max-width: 700px) {
    .with-tabs {
      position: relative;
      padding-top: 3rem;
    }
    .with-tabs .navigation {
      position: absolute;
      top: 0;
      left: 0;
      width: max-content;
      max-width: calc(100vw - 1rem);
    }
    :global(.page-controls.collection-controls) {
      align-items: flex-end;
    }
  }
  @media (max-width: 570px) {
    :global(.page-controls.collection-controls .page-controls-actions) {
      margin-top: 3rem;
    }
  }
</style>
