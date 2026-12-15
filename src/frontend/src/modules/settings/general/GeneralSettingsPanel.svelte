<script lang="ts">
  import { Collapsible } from "bits-ui";
  import { getContext, onDestroy, tick, untrack } from "svelte";

  import Button from "../../../components/ui/Button.svelte";
  import FormField from "../../../components/ui/FormField.svelte";
  import FormSection from "../../../components/ui/FormSection.svelte";
  import GenericDialog from "../../../components/ui/GenericDialog.svelte";
  import Placeholder from "../../../components/ui/Placeholder.svelte";
  import Select from "../../../components/ui/Select.svelte";
  import SwitchField from "../../../components/ui/SwitchField.svelte";
  import { fetchInterfaces, interfaces } from "../../../data/interfaces.svelte";
  import { t } from "../../../data/locale.svelte";
  import SettingsSection from "../SettingsSection.svelte";
  import { GeneralSettingsState, type PreparedSettingsSave } from "./settings-state.svelte";

  import { Add, GroupCollapse, GroupExpand } from "../../../components/ui/icons";
  import {
    CONFIG_TRANSFER_CONTEXT,
    type ConfigTransferControls,
  } from "../../config-transfer/context";
  import type { SectionControls } from "../section-controls";
  import {
    changesWebAccess,
    fieldForPath,
    formatInterfaceNames,
    logLevels,
    parseInterfaceNames,
    UINT32_MAX,
    webTarget,
    webTargetUrl,
    type DraftField,
    type GeneralDraft,
    type SwitchField as SwitchKey,
    type TextField,
  } from "./config";

  type Props = { active: boolean; pageSaving?: boolean };
  let { active, pageSaving = false }: Props = $props();
  const transfer = getContext<ConfigTransferControls | undefined>(CONFIG_TRANSFER_CONTEXT);
  const config = new GeneralSettingsState();
  let confirmation = $state(false);
  let preparedSave = $state.raw<PreparedSettingsSave>();
  let advancedOpen = $state(false);
  let interfaceCandidate = $state("");
  let submittedDraft = $state.raw<GeneralDraft>();
  let resolveConfirmation: ((confirmed: boolean) => void) | undefined;
  const proposed = $derived(config.built.settings);
  const connectionChange = $derived(
    Boolean(config.snapshot && proposed && changesWebAccess(config.snapshot.settings, proposed)),
  );
  const blocked = $derived(connectionChange && Boolean(transfer?.connectionChangeBlocked()));
  const externalApplication = $derived(
    !config.pending && config.snapshot?.operation?.state === "applying",
  );
  const formDisabled = $derived(pageSaving || config.busy || externalApplication);
  const invalid = $derived(!proposed);
  const logLabels: Record<(typeof logLevels)[number], string> = {
    trace: "Trace",
    debug: "Debug",
    info: "Info",
    warn: "Warnings",
    error: "Errors",
    fatal: "Fatal errors",
    panic: "Panic",
    nolevel: "No level",
    disabled: "Disabled",
  };
  const logOptions = $derived(logLevels.map((value) => ({ value, label: t(logLabels[value]) })));
  const dnsModeOptions = $derived([
    { value: "proxy", label: t("DNS proxy") },
    { value: "nfqueue", label: t("NFQUEUE (experimental)") },
  ]);
  const proxyFieldsInvalid = $derived(
    (
      [
        "upstreamAddress",
        "upstreamPort",
        "dnsAddress",
        "dnsPort",
        "timeoutMs",
        "maxConcurrent",
        "maxIdleConns",
      ] as const
    ).some((key) => fieldError(key)),
  );
  const enteredInterfaces = $derived(parseInterfaceNames(config.draft.links));
  const interfaceOptions = $derived(
    [
      ...new Set([
        ...interfaces.list.map((item) => item.id),
        ...(config.snapshot?.settings.link ?? []),
      ]),
    ]
      .filter((id) => id !== "blackhole" && !enteredInterfaces.includes(id))
      .map((id) => ({
        value: id,
        label: id,
        description: interfaces.list.find((item) => item.id === id)?.name,
      })),
  );

  async function addInterface(id: string) {
    if (!formDisabled && interfaceOptions.some((item) => item.value === id)) {
      config.draft.links = formatInterfaceNames([...enteredInterfaces, id]);
    }
    await tick();
    interfaceCandidate = "";
  }
  const proposedUrl = $derived(
    proposed ? webTargetUrl(webTarget(proposed), window.location.href) : undefined,
  );
  const nextUrl = $derived(
    config.nextWeb ? webTargetUrl(config.nextWeb, window.location.href) : undefined,
  );
  const addressChanges = $derived(
    Boolean(
      config.snapshot &&
      proposed &&
      (config.snapshot.settings.httpWeb.host.address !== proposed.httpWeb.host.address ||
        config.snapshot.settings.httpWeb.host.port !== proposed.httpWeb.host.port),
    ),
  );
  const authChanges = $derived(
    Boolean(
      config.snapshot &&
      proposed &&
      config.snapshot.settings.httpWeb.auth.enabled !== proposed.httpWeb.auth.enabled,
    ),
  );
  const disablingWeb = $derived(
    Boolean(config.snapshot?.settings.httpWeb.enabled && proposed && !proposed.httpWeb.enabled),
  );
  const accessWarning = $derived(disablingWeb || addressChanges || authChanges);

  $effect(() => {
    if (active) untrack(() => void config.load());
  });
  $effect(() => {
    if (
      config.snapshot &&
      (fieldError("timeoutMs") || fieldError("maxConcurrent") || fieldError("maxIdleConns"))
    )
      advancedOpen = true;
  });

  function answerConfirmation(confirmed: boolean) {
    const resolve = resolveConfirmation;
    resolveConfirmation = undefined;
    confirmation = false;
    if (!confirmed) preparedSave = undefined;
    resolve?.(confirmed);
  }

  async function confirmSave(): Promise<boolean> {
    if (!config.canSave || blocked) return false;
    preparedSave = undefined;
    submittedDraft = { ...config.draft };
    const plan = config.prepareSave();
    if (!plan) return false;
    preparedSave = plan;
    if (!plan.dnsRestartRequired && !accessWarning) return true;
    confirmation = true;
    return new Promise((resolve) => {
      resolveConfirmation = resolve;
    });
  }

  async function save(onBackground: () => void) {
    if (blocked)
      throw new Error("Save changes in Groups and Subscriptions before changing web access.");
    const previous = config.snapshot?.settings.showAllInterfaces;
    const plan = preparedSave;
    preparedSave = undefined;
    if (!plan) throw new Error("Settings cannot be saved yet.");
    submittedDraft = { ...config.draft };
    await config.save(plan, onBackground);
    if (previous !== config.snapshot?.settings.showAllInterfaces) void fetchInterfaces();
  }

  async function checkApplication() {
    const previous = config.snapshot?.settings.showAllInterfaces;
    await config.checkApplication();
    if (config.outcome === "succeeded" && previous !== config.snapshot?.settings.showAllInterfaces)
      void fetchInterfaces();
  }

  function fieldError(key: DraftField): string | undefined {
    return (
      config.built.errors[key] ??
      (config.error?.field &&
      fieldForPath(config.error.field) === key &&
      submittedDraft?.[key] === config.draft[key]
        ? config.error.message
        : undefined)
    );
  }

  function beforeUnload(event: BeforeUnloadEvent) {
    if (!config.dirty && !config.pending) return;
    event.preventDefault();
    event.returnValue = "";
  }

  onDestroy(() => {
    answerConfirmation(false);
    config.destroy();
  });

  function controls(): Omit<SectionControls, "dialog" | "toolbarFeedback"> {
    return {
      dirty: config.dirty,
      canSave: config.canSave && !blocked,
      saveLast: true,
      prepareSave: confirmSave,
      validationMessage: blocked
        ? t("Save changes in Groups and Subscriptions before changing web access.")
        : config.pending
          ? t("Check the pending settings application before saving again.")
          : invalid && config.snapshot
            ? t("Check the highlighted settings.")
            : undefined,
      onSave: save,
    };
  }
</script>

<svelte:window onbeforeunload={beforeUnload} />

{#snippet confirmationDialog()}
  <GenericDialog
    open={confirmation}
    title={t("Apply general settings?")}
    maxWidth={480}
    on:close={() => answerConfirmation(false)}
    on:submit={() => answerConfirmation(true)}
    onOpenAutoFocus={() => document.getElementById("general-confirm-cancel")?.focus()}
  >
    <div slot="body" class="confirmation-body">
      {#if preparedSave?.dnsRestartRequired}
        <p>{t("DNS routing may be temporarily unavailable while settings are being applied.")}</p>
      {/if}
      {#if disablingWeb}
        <p>
          {t(
            "The web interface will be disabled. To enable it again, you will need to change the settings on the device.",
          )}
        </p>
      {:else if addressChanges}
        <p>
          {t("The web address will change. Use the new address to reconnect after applying.")}
        </p>
        {#if proposedUrl}<p class="web-url">{proposedUrl}</p>{/if}
      {/if}
      {#if authChanges && proposed?.httpWeb.auth.enabled}
        <p>{t("You may need to sign in again. Your open drafts will be kept.")}</p>
      {:else if authChanges}
        <p>{t("Sign-in will no longer be required for the web interface.")}</p>
      {/if}
    </div>
    <div slot="actions" class="confirmation-actions">
      <Button id="general-confirm-cancel" type="button" onclick={() => answerConfirmation(false)}
        >{t("Cancel")}</Button
      >
      <Button type="button" class="accent" onclick={() => answerConfirmation(true)}>
        {t("Apply")}
      </Button>
    </div>
  </GenericDialog>
{/snippet}

{#snippet field(
  key: TextField,
  label: string,
  type: "text" | "number" = "text",
  min?: number,
  max?: number,
)}
  <FormField
    id={`general-${key}`}
    label={t(label)}
    error={fieldError(key) ? t(fieldError(key) ?? "") : undefined}
  >
    <input
      class="form-control"
      id={`general-${key}`}
      {type}
      aria-label={key === "webAddress"
        ? t("Web listen address")
        : key === "webPort"
          ? t("Web port")
          : undefined}
      value={config.draft[key]}
      oninput={(event) => {
        config.draft[key] = event.currentTarget.value;
      }}
      {min}
      {max}
      step={type === "number" ? 1 : undefined}
      inputmode={type === "number" ? "numeric" : undefined}
      autocomplete="off"
      spellcheck="false"
      aria-invalid={Boolean(fieldError(key))}
      aria-describedby={fieldError(key) ? `general-${key}-error` : undefined}
    />
  </FormField>
{/snippet}

{#snippet toggle(key: SwitchKey, label: string, ariaLabel: string = label)}
  <SwitchField
    id={`general-${key}`}
    label={t(label)}
    ariaLabel={t(ariaLabel)}
    disabled={formDisabled || (key === "authEnabled" && !config.draft.webEnabled)}
    bind:checked={
      () => config.draft[key],
      (value) => {
        config.draft[key] = value;
      }
    }
  />
{/snippet}

{#snippet feedback()}
  {#if blocked}
    <p class="notice" role="status">
      {t("Save changes in Groups and Subscriptions before changing web access.")}
    </p>
  {/if}
  {#if config.snapshot && config.error && (!config.error.field || !fieldForPath(config.error.field))}
    <div class="application-error" role="alert">
      {#if config.error.code === "SETTINGS_CONFLICT"}
        <p>
          {t(
            "General settings changed elsewhere. Your draft is preserved. Reload the page before saving again.",
          )}
        </p>
      {:else if config.error.code === "SETTINGS_RESTART_REQUIRED"}
        <p>
          {t(
            "Applying these settings now requires a DNS restart. Nothing was saved; check the service before retrying.",
          )}
        </p>
      {:else if config.error.code === "SETTINGS_BUSY"}
        <p>{t("Another settings application is in progress. Your draft is preserved.")}</p>
      {/if}
      {#if config.outcome === "rollback_failed"}
        <p>
          {t(
            "The service could not restore the previous settings. Check the device before trying again.",
          )}
        </p>
      {/if}
      {#if !["SETTINGS_CONFLICT", "SETTINGS_RESTART_REQUIRED", "SETTINGS_BUSY"].includes(config.error.code ?? "")}
        <p>{t(config.error.message)}</p>
      {/if}
    </div>
  {/if}
  {#if config.nextWeb}
    <div class="connection-notice" role="status">
      {#if nextUrl}
        <p>{t("If the web address has changed, open the new address to check the result.")}</p>
        <a href={nextUrl} target="_blank" rel="noopener noreferrer"
          >{t("Open new web address")}: {nextUrl}</a
        >
      {:else}
        <p>
          {t(
            "If web access is disabled, this page cannot confirm the result. Your draft is preserved.",
          )}
        </p>
      {/if}
    </div>
  {/if}
  {#if config.pending || externalApplication}
    <Button small disabled={config.busy || pageSaving} onclick={() => void checkApplication()}
      >{t("Check application")}</Button
    >
  {/if}
{/snippet}

<SettingsSection
  id="general"
  title={t("General settings")}
  aria-busy={config.busy}
  data-application-state={config.outcome}
  {controls}
  showFeedback={Boolean(
    !config.busy &&
    !pageSaving &&
    (blocked ||
      (config.snapshot &&
        config.error &&
        (!config.error.field || !fieldForPath(config.error.field))) ||
      config.nextWeb ||
      config.pending ||
      externalApplication),
  )}
>
  {#snippet dialog()}{@render confirmationDialog()}{/snippet}
  {#snippet toolbarFeedback()}{@render feedback()}{/snippet}
  {#if !config.snapshot}
    <Placeholder variant={config.error ? "error" : "loading"} minHeight="auto">
      {config.error ? t("Failed to load general settings") : t("Loading settings…")}
      {#snippet actions()}
        {#if config.error}<Button disabled={config.loading} onclick={() => void config.load()}
            >{t("Retry")}</Button
          >{/if}
      {/snippet}
    </Placeholder>
  {:else}
    <fieldset class="general-form" disabled={formDisabled}>
      <legend class="sr-only">{t("General settings")}</legend>
      <FormSection id="general-dns-heading" title={t("DNS")}>
        <div class="field-grid">
          <FormField
            id="general-dnsMode"
            label={t("DNS processing mode")}
            error={fieldError("dnsMode") ? t(fieldError("dnsMode") ?? "") : undefined}
          >
            <Select
              triggerId="general-dnsMode"
              triggerClass="form-control"
              options={dnsModeOptions}
              bind:selected={config.draft.dnsMode}
              ariaLabel={t("DNS processing mode")}
              invalid={Boolean(fieldError("dnsMode"))}
              describedBy={fieldError("dnsMode") ? "general-dnsMode-error" : undefined}
              disabled={formDisabled}
            />
          </FormField>
          {#if config.draft.dnsMode === "nfqueue" || fieldError("dnsQueueNum")}
            {@render field("dnsQueueNum", "Queue number", "number", 0, 65535)}
          {/if}
        </div>
        {#if config.draft.dnsMode === "nfqueue"}
          <p class="notice">
            {t(
              "Observes UDP/53 replies without changing packets. Your existing DNS server stays in use. PTR blocking, AAAA filtering and TCP DNS observation are unavailable in this mode.",
            )}
          </p>
          <p class="notice">
            {t("Requires Linux 3.10 or newer and NFQUEUE kernel support.")}
          </p>
        {/if}
        {#if config.draft.dnsMode !== "nfqueue" || proxyFieldsInvalid}
          <div class="field-grid endpoint-grid">
            {@render field("upstreamAddress", "Upstream DNS server")}
            {@render field("upstreamPort", "Upstream server port", "number", 1, 65535)}
            {@render field("dnsAddress", "Local DNS address")}
            {@render field("dnsPort", "Local DNS port", "number", 1, 65535)}
          </div>
          <div class="switches">
            {@render toggle("interceptDns", "Intercept queries on port 53")}
            {@render toggle("blockPtr", "Block reverse lookups (PTR)")}
            {@render toggle("filterAaaa", "Filter IPv6 answers (AAAA)")}
          </div>
          <Collapsible.Root class="advanced" bind:open={advancedOpen}>
            <Collapsible.Trigger class="advanced-trigger" disabled={formDisabled}>
              {#if advancedOpen}<GroupCollapse size={18} />{:else}<GroupExpand size={18} />{/if}
              {t("Timeout and limits")}
            </Collapsible.Trigger>
            <Collapsible.Content>
              <div class="field-grid">
                {@render field("timeoutMs", "Response timeout (ms)", "number", 1, UINT32_MAX)}
                {@render field("maxConcurrent", "Concurrent query limit", "number", 1, UINT32_MAX)}
                {@render field("maxIdleConns", "Idle connection limit", "number", 0, UINT32_MAX)}
              </div>
            </Collapsible.Content>
          </Collapsible.Root>
        {/if}
      </FormSection>

      <FormSection id="general-routing-heading" title={t("Traffic routing")}>
        {#if config.draft.dnsMode !== "nfqueue" || fieldError("links")}
          <FormField
            id="general-links"
            label={t("DNS interception interfaces")}
            error={fieldError("links") ? t(fieldError("links") ?? "") : undefined}
          >
            <div class="interface-picker">
              <input
                id="general-links"
                class="form-control"
                type="text"
                bind:value={config.draft.links}
                autocomplete="off"
                spellcheck="false"
                placeholder={t("Example: br0, br-lan")}
                aria-invalid={Boolean(fieldError("links"))}
                aria-describedby={fieldError("links") ? "general-links-error" : undefined}
              />
              <Select
                options={interfaceOptions}
                bind:selected={interfaceCandidate}
                onValueChange={addInterface}
                ariaLabel={t("Add interface")}
                disabled={formDisabled || !interfaceOptions.length}
                bounded
              >
                {#snippet trigger()}<Add size={20} /><span class="add-interface-label"
                    >{t("Add interface")}</span
                  >{/snippet}
              </Select>
            </div>
          </FormField>
        {:else}
          <p class="notice">
            {t(
              "DNS replies are observed on every egress interface except loopback. Routing remains limited by the enabled IP families and configured routing rules.",
            )}
          </p>
        {/if}
        <div class="switches">
          {@render toggle("ipv4", "Process IPv4 traffic")}
          {@render toggle("ipv6", "Process IPv6 traffic")}
          {@render toggle("showAllInterfaces", "Show all interfaces in selectors")}
        </div>
        <div class="field-grid">
          {@render field(
            "additionalTTLSeconds",
            "Additional IP address TTL (seconds)",
            "number",
            0,
            UINT32_MAX,
          )}
        </div>
      </FormSection>

      <FormSection id="general-web-heading" title={t("Web interface")}>
        {@render toggle("webEnabled", "Enable", "Enable web interface")}
        <fieldset class="web-fields" disabled={formDisabled || !config.draft.webEnabled}>
          <legend class="sr-only">{t("Web access options")}</legend>
          {@render toggle("authEnabled", "Enable authentication")}
          <div class="field-grid endpoint-grid">
            {@render field("webAddress", "Address")}
            {@render field("webPort", "Port", "number", 1, 65535)}
          </div>
        </fieldset>
      </FormSection>

      <FormSection id="general-logging-heading" title={t("Logging")}>
        <div class="log-field">
          <FormField
            label={t("Log detail level")}
            error={fieldError("logLevel") ? t(fieldError("logLevel") ?? "") : undefined}
          >
            <Select
              options={logOptions}
              bind:selected={config.draft.logLevel}
              ariaLabel={t("Log detail level")}
              triggerClass={fieldError("logLevel") ? "form-control invalid" : "form-control"}
              disabled={formDisabled}
              compact
              bounded
            />
          </FormField>
        </div>
      </FormSection>
    </fieldset>
  {/if}
</SettingsSection>

<style>
  fieldset {
    margin: 0;
    padding: 0;
    min-width: 0;
    border: 0;
  }
  .general-form {
    display: grid;
    gap: var(--space-6);
  }
  .field-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--space-4) var(--space-6);
  }
  .endpoint-grid {
    grid-template-columns: minmax(0, 3fr) minmax(8rem, 1fr);
  }
  .field-grid + .endpoint-grid {
    margin-top: var(--space-4);
  }
  .interface-picker :global([data-select-trigger]:disabled),
  .log-field :global([data-select-trigger]:disabled) {
    opacity: 0.55;
  }
  :global(#general .advanced-trigger:focus-visible),
  .interface-picker :global([data-select-trigger]:focus-visible),
  .log-field :global([data-select-trigger]:focus-visible) {
    outline: 1px solid var(--accent);
    outline-offset: 1px;
  }
  .switches {
    margin-top: var(--space-3);
  }
  :global(#general .advanced) {
    margin-top: var(--space-4);
  }
  :global(#general .advanced-trigger) {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    max-width: 100%;
    padding: 0;
    border: 0;
    background: transparent;
    color: var(--text-2);
    cursor: pointer;
    font: 400 var(--text-small) / var(--line-height-body) var(--font);
    text-align: left;
  }
  :global(#general .advanced-trigger:disabled) {
    opacity: 0.55;
    cursor: default;
  }
  :global(#general .advanced) .field-grid {
    margin-top: var(--space-4);
  }
  .interface-picker {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-width: 0;
  }
  .interface-picker input {
    flex: 1;
  }
  .interface-picker :global([data-select-trigger]) {
    padding: var(--space-2);
    gap: var(--space-1);
    color: var(--text-2);
  }
  .add-interface-label {
    font-size: var(--text-small);
    white-space: nowrap;
  }
  .switches + .field-grid,
  .web-fields .field-grid {
    margin-top: var(--space-3);
  }
  .log-field {
    max-width: 22rem;
  }
  .log-field :global(.select-wrap),
  .log-field :global([data-select-trigger]) {
    width: 100%;
  }
  .application-error {
    color: var(--red);
  }
  .notice {
    margin: var(--space-2) 0;
    font-size: var(--text-small);
    line-height: var(--line-height-body);
  }
  .application-error,
  .connection-notice {
    margin: var(--space-2) 0;
    font-size: var(--text-small);
    line-height: var(--line-height-body);
    overflow-wrap: anywhere;
  }
  .application-error p,
  .connection-notice p {
    margin: var(--space-1) 0;
  }
  .connection-notice a {
    color: var(--blue-light-extra);
  }
  .confirmation-body {
    line-height: var(--line-height-body);
    overflow-wrap: anywhere;
  }
  .confirmation-body p {
    margin: 0 0 var(--space-3);
  }
  .confirmation-actions {
    display: flex;
    justify-content: flex-end;
    flex-wrap: wrap;
    gap: var(--space-2);
  }
  .web-url {
    color: var(--blue-light-extra);
  }
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
    border: 0;
  }
  @media (max-width: 700px) {
    .add-interface-label {
      display: none;
    }
    .field-grid,
    .endpoint-grid {
      grid-template-columns: minmax(0, 1fr);
      gap: var(--space-4);
    }
  }
</style>
