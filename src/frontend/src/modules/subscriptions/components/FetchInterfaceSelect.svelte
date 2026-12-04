<script lang="ts">
  import Select from "../../../components/ui/Select.svelte";
  import { interfaces } from "../../../data/interfaces.svelte";
  import { t } from "../../../data/locale.svelte";

  import { isFetchInterface } from "../../../utils/fetch-interface";

  type Props = {
    value?: string;
    disabled?: boolean;
    class?: string;
  };
  let {
    value = $bindable<string | undefined>(),
    disabled = false,
    class: className,
  }: Props = $props();

  const options = $derived([
    { value: "system", label: t("System routing") },
    ...interfaces.list
      .filter((item) => item.id && isFetchInterface(item.id))
      .map((item) => ({
        value: `interface/${item.id}`,
        label: item.id,
        description: item.name,
      })),
  ]);
</script>

<Select
  {options}
  selected={value ? `interface/${value}` : "system"}
  onValueChange={(selected) => {
    value = selected === "system" ? "" : selected.slice("interface/".length);
  }}
  ariaLabel={t("Download via")}
  missingLabel={value}
  {disabled}
  compact
  bounded
  class={className}
/>
