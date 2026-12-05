<script lang="ts">
  import { t } from "../../data/locale.svelte";

  import {
    hostAddressesFromInput,
    hostAddressInputValue,
    validHostIPv4,
    validHostIPv6,
    type HostGroupEditor,
  } from "./hosts-data";

  let { group, oninput }: { group: HostGroupEditor; oninput?: () => void } = $props();
  // Preserve spacing, address order and the caret while typing. A changed
  // external DTO immediately takes precedence over this presentation state.
  let inputDraft = $state<{ value: string; ipv4: string; ipv6: string }>();
  const value = $derived(
    inputDraft?.ipv4 === group.ipv4 && inputDraft?.ipv6 === group.ipv6
      ? inputDraft.value
      : hostAddressInputValue(group),
  );
  const invalid = $derived(
    (!group.ipv4.trim() && !group.ipv6.trim()) ||
      (Boolean(group.ipv4.trim()) && !validHostIPv4(group.ipv4)) ||
      (Boolean(group.ipv6.trim()) && !validHostIPv6(group.ipv6)),
  );

  function updateAddress(event: Event & { currentTarget: HTMLInputElement }) {
    const value = event.currentTarget.value;
    const addresses = hostAddressesFromInput(value);
    group.ipv4 = addresses.ipv4;
    group.ipv6 = addresses.ipv6;
    inputDraft = { value, ...addresses };
    oninput?.();
  }
</script>

<input
  class="host-address-field"
  aria-label={`${t("IP address")}: ${group.name}`}
  aria-invalid={invalid}
  title={invalid ? t("Enter a valid IPv4 or IPv6 address") : t("IP address")}
  placeholder={t("IPv4 or IPv6")}
  class:invalid
  {value}
  oninput={updateAddress}
  spellcheck={false}
  autocapitalize="off"
  autocomplete="off"
/>

<style>
  .host-address-field {
    width: 11rem;
    max-width: 12rem;
    min-width: 0;
    margin-right: 0.3rem;
    padding: 0.3rem 0;
    border: 0;
    border-bottom: 1px solid var(--bg-light-extra);
    color: var(--text);
    background: transparent;
    font: 400 var(--text-small) var(--font);
  }
  .host-address-field:focus-visible {
    outline: none;
    border-bottom-color: var(--accent);
  }
  .host-address-field.invalid {
    border-bottom-color: var(--red);
  }
  .host-address-field::placeholder {
    color: var(--text-2);
    opacity: 0.6;
  }
  @media (max-width: 700px) {
    .host-address-field {
      flex: 1;
      margin-right: 0.1rem;
    }
  }
</style>
