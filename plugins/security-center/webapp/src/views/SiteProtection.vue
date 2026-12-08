<script setup lang="ts">
import type { SecurityEvent, SiteSecurityPolicy, SiteSecurityState, SiteSyncResult } from '@/api/security_center'
import security from '@/api/security_center'
import { getErrorMessage, useSettingsStore } from '@/runtime'
import { canManageSecurity, parseExcludedRules } from './normalize'
import SecurityTemplates from './SecurityTemplates.vue'
import { canSyncSavedPolicy, exceptionCollection, exceptionFromEvent, exceptionTarget, inheritedSitePolicy, selectExceptionCollection, validAllowlistDraft, validExactPath, validException, validSitePolicy } from './sitePolicy'

const props = defineProps<{ name: string, draft?: { event: SecurityEvent, action: 'exception' | 'block' } }>()
const emit = defineEmits<{ busy: [value: boolean], dirty: [value: boolean] }>()
const { modal } = App.useApp()
const settings = useSettingsStore()
const state = ref<SiteSecurityState>()
const policy = ref<SiteSecurityPolicy>()
const paranoiaSelection = computed<number | string>({
  get: () => policy.value?.paranoia_level ?? 'inherit',
  set: value => {
    if (policy.value) {
      policy.value.paranoia_level = value === 'inherit'
        ? null
        : Number(value)
    }
  },
})
const exclusions = ref('')
const modsecurityAllowlist = ref('')
const crowdsecAllowlist = ref('')
function parseAllowlist(value: string) {
  return value.split(/[\s,]+/).filter(Boolean)
}
const blockedPaths = ref('')
let draftConsumed = false
const loading = ref(false)
const saving = ref(false)
const syncing = ref(false)
const syncResult = ref<SiteSyncResult>()
const error = ref('')
const resultText = ref('')
const resultType = ref<'info' | 'success' | 'warning'>('info')
const templateNotice = ref('')
let generation = 0
let mounted = true
onBeforeUnmount(() => {
  mounted = false
  generation++
  emit('dirty', false)
  emit('busy', false)
})
const ids = computed(() => parseExcludedRules(exclusions.value))
const payload = computed(() => policy.value && ids.value
  ? {
      ...policy.value,
      excluded_rule_ids: ids.value,
      modsecurity_allowlist: parseAllowlist(modsecurityAllowlist.value),
      crowdsec_allowlist: parseAllowlist(crowdsecAllowlist.value),
      blocked_paths: blockedPaths.value.split(/\r?\n/).map(path => path.trim()).filter(Boolean),
    }
  : undefined)
const dirty = computed(() => JSON.stringify(payload.value) !== JSON.stringify(state.value?.policy))
const valid = computed(() => validSitePolicy(payload.value))
const syncAllowed = computed(() => canSyncSavedPolicy(state.value, dirty.value))
watch(dirty, value => emit('dirty', value))
watch([loading, saving, syncing], ([isLoading, isSaving, isSyncing]) => emit('busy', isLoading || isSaving || isSyncing))

function restoreForm() {
  resultText.value = ''
  resultType.value = 'info'
  templateNotice.value = ''
  if (!state.value)
    return
  policy.value = {
    ...state.value.policy,
    exceptions: state.value.policy.exceptions.map(item => ({ ...item })),
    blocked_paths: [...state.value.policy.blocked_paths],
    excluded_rule_ids: [
      ...(state.value.policy.excluded_rule_ids ?? []),
    ],
  }
  exclusions.value = policy.value.excluded_rule_ids.join(', ')
  blockedPaths.value = policy.value.blocked_paths.join('\n')
  modsecurityAllowlist.value = (policy.value.modsecurity_allowlist ?? []).join('\n')
  crowdsecAllowlist.value = (policy.value.crowdsec_allowlist ?? []).join('\n')
}

async function load() {
  if (!canManageSecurity(settings.node.id))
    return
  const currentGeneration = ++generation
  const name = props.name
  loading.value = true
  error.value = ''
  try {
    const response = await security.site(name)
    if (!mounted || currentGeneration !== generation)
      return
    state.value = response
    state.value.policy.excluded_rule_ids ??= []
    state.value.policy.exceptions ??= []
    state.value.policy.blocked_paths ??= []
    state.value.policy.modsecurity_allowlist ??= []
    state.value.policy.crowdsec_allowlist ??= []
    state.value.policy.appsec ??= 'inherit'
    restoreForm()
    if (props.draft && !draftConsumed && policy.value && !state.value.replica) {
      draftConsumed = true
      if (props.draft.action === 'exception') {
        policy.value.exceptions.push(exceptionFromEvent(props.draft.event))
      }
      else {
        const path = props.draft.event.path?.split('?')[0] || ''
        blockedPaths.value = [...policy.value.blocked_paths, path].join('\n')
      }
      resultText.value = $gettext('Event-based draft prepared. Review the website, exact path, source and name below. Nothing has been applied yet.')
    }
  }
  catch (e) {
    if (currentGeneration === generation) {
      error.value = getErrorMessage(e)
      state.value = undefined
      policy.value = undefined
    }
  }
  finally {
    if (currentGeneration === generation)
      loading.value = false
  }
}

function templateDraft(next: SiteSecurityPolicy) {
  resultType.value = 'info'
  policy.value = { ...next, appsec: next.appsec ?? 'inherit' }
  exclusions.value = next.excluded_rule_ids.join(', ')
  blockedPaths.value = next.blocked_paths.join('\n')
  modsecurityAllowlist.value = (next.modsecurity_allowlist ?? []).join('\n')
  crowdsecAllowlist.value = (next.crowdsec_allowlist ?? []).join('\n')
  resultText.value = $gettext('Unsaved template draft. Review all changes, then validate and apply to this website.')
}

function inheritDefaults() {
  if (state.value?.replica || syncing.value)
    return
  templateNotice.value = ''
  resultType.value = 'info'
  policy.value = inheritedSitePolicy()
  exclusions.value = ''
  blockedPaths.value = ''
  modsecurityAllowlist.value = ''
  crowdsecAllowlist.value = ''
  resultText.value = $gettext('Inherited defaults selected. Validate and apply to save this change.')
}

function apply() {
  if (!payload.value || !valid.value || state.value?.replica || saving.value || loading.value || syncing.value || !canManageSecurity(settings.node.id))
    return
  const name = props.name
  const openedGeneration = generation
  const change = {
    ...payload.value,
    excluded_rule_ids: [...payload.value.excluded_rule_ids],
    modsecurity_allowlist: [...payload.value.modsecurity_allowlist],
    crowdsec_allowlist: [...payload.value.crowdsec_allowlist],
    exceptions: payload.value.exceptions.map(item => ({ ...item })),
    blocked_paths: [...payload.value.blocked_paths],
  }
  modal.confirm({
    title: $gettext('Apply protection to %{name}?', { name }),
    content: $gettext('This saves locally and automatically synchronizes this website’s configured peers. Each node validates and reloads independently; failed peers retain their prior configuration. This changes every server block in this website configuration. Nginx will validate and reload. AppSec observes without blocking in detection mode and can reject requests in block mode. Disabling inspection or CrowdSec enforcement reduces protection; exclusions are added to global exclusions. Exact path block rules deny matching requests with HTTP 403 when WAF blocking is active. IP allowlists bypass the respective protection and are added to global allowlists.'),
    okText: $gettext('Validate and apply'),
    okButtonProps: { danger: change.modsecurity !== 'On' || change.crowdsec === 'off' || change.excluded_rule_ids.length > 0 || change.exceptions.length > 0 || change.blocked_paths.length > 0 || change.modsecurity_allowlist.length > 0 || change.crowdsec_allowlist.length > 0 },
    async onOk() {
      if (!mounted || props.name !== name || generation !== openedGeneration || !canManageSecurity(settings.node.id) || state.value?.replica || saving.value || syncing.value)
        throw new Error($gettext('The website or controller changed. Reopen the policy before applying it.'))
      let operationGeneration = generation
      saving.value = true
      error.value = ''
      resultText.value = ''
      resultType.value = 'info'
      syncResult.value = undefined
      let locallyApplied = false
      try {
        const result = await security.saveSite(name, change)
        locallyApplied = result.applied === true
        if (!mounted || props.name !== name || generation !== operationGeneration || !canManageSecurity(settings.node.id))
          return
        operationGeneration++
        await load()
        if (!mounted || props.name !== name || generation !== operationGeneration || !canManageSecurity(settings.node.id))
          return
        if (!locallyApplied) {
          resultType.value = 'warning'
          resultText.value = $gettext('Policy saved; local runtime application has not been confirmed. Peers were not synchronized.')
          return
        }
        if (!syncAllowed.value || loading.value || error.value)
          throw new Error($gettext('The saved policy could not be reloaded for synchronization. Reload this website and retry synchronization.'))
        await syncSaved(name)
      }
      catch (e) {
        if (mounted && props.name === name && generation === operationGeneration && canManageSecurity(settings.node.id)) {
          error.value = locallyApplied
            ? $gettext('Saved locally, but synchronization is not confirmed. Use Retry synchronization without saving again. Details: %{error}', {
                error: getErrorMessage(e),
              })
            : getErrorMessage(e)
        }
        // A locally applied change must not leave a confirmation dialog whose
        // retry would save a new revision. Keep the independent sync retry visible.
        if (!locallyApplied)
          throw e
      }
      finally {
        saving.value = false
      }
    },
  })
}
async function syncSaved(name: string) {
  syncing.value = true
  error.value = ''
  syncResult.value = undefined
  resultText.value = $gettext('Saved locally. Synchronizing configured peers…')
  resultType.value = 'info'
  const revision = state.value?.revision
  const syncGeneration = generation
  try {
    const result = await security.syncSite(name)
    if (!mounted || props.name !== name || generation !== syncGeneration || !canManageSecurity(settings.node.id))
      return
    syncResult.value = result
    const confirmed = result.revision === revision && result.results.every(item =>
      (item.status === 'applied' || item.status === 'unchanged') && item.revision === revision,
    )
    if (!confirmed) {
      resultType.value = 'warning'
      resultText.value = $gettext('Saved locally, but not all configured peers confirmed this revision. Review the node results and retry synchronization.')
    }
    else if (!result.results.length) {
      resultType.value = 'info'
      resultText.value = $gettext('Saved locally. No peer confirmations were returned; cluster-wide application has not been confirmed.')
    }
    else {
      resultType.value = 'success'
      resultText.value = $gettext('Saved and synchronized: all configured peers confirmed this revision. Verify protection with actual traffic.')
    }
  }
  catch (e) {
    if (mounted && props.name === name && generation === syncGeneration && canManageSecurity(settings.node.id)) {
      resultType.value = 'warning'
      resultText.value = ''
    }
    throw e
  }
  finally {
    syncing.value = false
  }
}

function synchronize() {
  if (!syncAllowed.value || syncing.value || saving.value || loading.value || !canManageSecurity(settings.node.id))
    return
  const name = props.name
  modal.confirm({
    title: $gettext('Synchronize saved website protection?'),
    content: $gettext('The saved policy is sent only to this website’s configured node targets. This is not an atomic cluster update: some nodes may succeed while others fail. Review every result.'),
    okText: $gettext('Synchronize saved policy'),
    async onOk() {
      if (!mounted || props.name !== name || !canManageSecurity(settings.node.id))
        throw new Error($gettext('The website or controller changed. Reopen the policy before synchronizing.'))
      try {
        await syncSaved(name)
      }
      catch (e) {
        if (mounted && props.name === name && canManageSecurity(settings.node.id))
          error.value = getErrorMessage(e)
        throw e
      }
    },
  })
}

watch(() => props.name, () => {
  resultText.value = ''
  resultType.value = 'info'
  syncResult.value = undefined
  void load()
}, { immediate: true })
</script>

<template>
  <ASpin :spinning="loading">
    <AAlert v-if="error" type="error" show-icon :message="error" class="section-gap" />
    <AAlert v-if="resultText" :type="resultType" show-icon :message="resultText" class="section-gap" />
    <template v-if="state && policy">
      <AAlert v-if="state.replica" type="info" show-icon :message="$gettext('Read-only replica. Edit and synchronize this policy from its owner: %{owner}', { owner: state.owner })" class="section-gap" />
      <AAlert type="info" show-icon :message="$gettext('One policy applies to every server block and server name in this website file. Inherited settings follow future global changes; explicit values override them.')" class="section-gap" />
      <div class="effective section-gap">
        <strong>{{ $gettext('Effective saved policy') }}</strong>
        <div class="effective-tags">
          <ATag>{{ $gettext('WAF') }}: {{ state.effective.modsecurity.mode }}</ATag>
          <ATag>{{ $gettext('Paranoia') }}: {{ state.effective.modsecurity.paranoia_level }}</ATag>
          <ATag>{{ $gettext('Thresholds') }}: {{ state.effective.modsecurity.inbound_threshold }} / {{ state.effective.modsecurity.outbound_threshold }}</ATag>
          <ATag :color="state.effective.crowdsec ? 'green' : 'orange'">
            CrowdSec: {{ state.effective.crowdsec ? $gettext('Enforced') : $gettext('Not enforced') }}
          </ATag>
          <ATag>AppSec: {{ state.effective.appsec === 'block' ? $gettext('Blockieren konfiguriert') : state.effective.appsec === 'detection' ? $gettext('Beobachten konfiguriert') : state.effective.appsec === 'off' ? $gettext('Aus') : $gettext('Nicht bestätigt') }}</ATag>
        </div>
        <p class="muted">
          {{ $gettext('Combined excluded rule IDs') }}: {{ state.effective.modsecurity.excluded_rule_ids?.join(', ') || $gettext('None') }}
        </p>
      </div>
      <p class="muted">
        {{ $gettext('Wirksame gespeicherte ModSecurity-IP-Ausnahmen') }}: {{ state.effective.modsecurity.modsecurity_allowlist?.join(', ') || $gettext('Keine') }}
      </p>
      <p class="muted">
        {{ $gettext('Wirksame gespeicherte CrowdSec-IP-Ausnahmen') }}: {{ state.effective.modsecurity.crowdsec_allowlist?.join(', ') || $gettext('Keine') }}
      </p>
      <SecurityTemplates v-model:notice="templateNotice" :name="name" :policy="payload" :disabled="state.replica || syncing || saving || loading" @draft="templateDraft" />
      <details class="field-guide section-gap">
        <summary>{{ $gettext('Welche Einstellungen passen zu meiner Website?') }}</summary>
        <p>{{ $gettext('Zum Einstieg: zunächst nur beobachten (Detection only), mit Paranoia-Level 1. Normale Abläufe wie Anmeldung, Suche und Upload testen und die Ereignisse prüfen. Erst danach gezielt auf Blockieren umstellen.') }}</p>
        <p>{{ $gettext('Vererben übernimmt die globalen Einstellungen einschließlich späterer Änderungen. Ein eigener Wert gilt nur für diese Website. Die Anzeige „Effective saved policy“ zeigt den gespeicherten Stand, nicht den ungespeicherten Entwurf.') }}</p>
        <p>{{ $gettext('„Validate and apply“ speichert lokal und synchronisiert anschließend automatisch alle konfigurierten Zielknoten. Prüfe die Ergebnisse je Knoten; bei Fehlern kannst du die Synchronisierung ohne erneutes Speichern wiederholen.') }}</p>
      </details>
      <AForm layout="vertical" :disabled="state.replica || syncing || saving || loading" @submit="apply">
        <div class="policy-grid">
          <AFormItem :label="$gettext('WAF mode for this website')" :help="$gettext('Die Web-Firewall prüft Anfragen auf Angriffsmuster. Detection only protokolliert ohne WAF-Sperre; On prüft und blockiert; Off schaltet diese Prüfung aus. CrowdSec kann auch bei Detection only weiterhin sperren.')">
            <ASelect v-model:value="policy.modsecurity" :options="[{ value: 'inherit', label: $gettext('Inherit global setting') }, { value: 'DetectionOnly', label: $gettext('Detection only') }, { value: 'On', label: $gettext('On — inspect and block') }, { value: 'Off', label: $gettext('Off — no inspection') }]" />
          </AFormItem>
          <AFormItem :label="$gettext('CrowdSec enforcement for this website')" :help="$gettext('Wendet vorhandene CrowdSec-Entscheidungen auf Besucher dieser Website an. Aus deaktiviert hier die Durchsetzung, löscht aber keine zentralen Entscheidungen und ändert keine Community-Meldungen.')">
            <ASelect v-model:value="policy.crowdsec" :options="[{ value: 'inherit', label: $gettext('Inherit global setting') }, { value: 'on', label: $gettext('Enforce CrowdSec decisions') }, { value: 'off', label: $gettext('Do not enforce CrowdSec decisions') }]" />
          </AFormItem>
          <AFormItem :label="$gettext('CrowdSec AppSec für diese Website')" :help="$gettext('Prüft einzelne HTTP-Anfragen direkt mit AppSec-Regeln, unabhängig von bestehenden IP-Sperren und ModSecurity. Beobachten meldet Treffer ohne AppSec-Blockierung; Blockieren kann Anfragen ablehnen. Vererben folgt dem globalen AppSec-Modus. Beim Anwenden wird automatisch synchronisiert. Danach echte Anfragen prüfen: die gespeicherte Auswahl allein bestätigt keine laufende Prüfung.')">
            <ASelect v-model:value="policy.appsec" :options="[{ value: 'inherit', label: $gettext('Globalen Wert übernehmen') }, { value: 'off', label: $gettext('Aus – keine AppSec-Prüfung') }, { value: 'detection', label: $gettext('Beobachten – ohne AppSec-Sperren') }, { value: 'block', label: $gettext('Blockieren – Treffer durchsetzen') }]" />
          </AFormItem>
          <AFormItem :label="$gettext('Prüfstrenge (Paranoia-Level)')" :help="$gettext('1 ist der empfohlene Einstieg. 2 bis 4 ergänzen strengere Regeln und können mehr legitime Anfragen fälschlich erkennen. „Globalen Wert übernehmen“ folgt den zentralen Einstellungen.')">
            <ASelect
              v-model:value="paranoiaSelection" :options="[
                { value: 'inherit', label: $gettext('Globalen Wert übernehmen') },
                { value: 1, label: $gettext('1 – Basis: empfohlener Einstieg') },
                { value: 2, label: $gettext('2 – Erweitert: mehr Fehlalarme möglich') },
                { value: 3, label: $gettext('3 – Streng: gezielte Ausnahmen nötig') },
                { value: 4, label: $gettext('4 – Sehr streng: hoher Abstimmungsaufwand') },
              ]"
            />
          </AFormItem>
          <AFormItem :label="$gettext('Sperrschwelle für Anfragen (Inbound)')" :help="$gettext('CRS-Regeltreffer sammeln Punkte pro Anfrage. Ab dieser Summe kann On blockieren. Üblicher Startwert: 5; höher lässt mehr durch, niedriger blockiert früher. Leer = globalen Wert übernehmen.')">
            <AInputNumber v-model:value="policy.inbound_threshold" :min="1" :max="1000" :precision="0" :placeholder="$gettext('Inherit')" />
          </AFormItem>
          <AFormItem :label="$gettext('Sperrschwelle für Antworten (Outbound)')" :help="$gettext('Punkteschwelle für geprüfte Serverantworten, zum Beispiel bei erkannten Datenlecks. Üblicher Startwert: 4. Das ist keine Risikostufe. Leer = globalen Wert übernehmen.')">
            <AInputNumber v-model:value="policy.outbound_threshold" :min="1" :max="1000" :precision="0" :placeholder="$gettext('Inherit')" />
          </AFormItem>
        </div>
        <details class="field-guide section-gap">
          <summary>{{ $gettext('Wie hängen Prüfstrenge und Punkteschwelle zusammen?') }}</summary>
          <p>{{ $gettext('Das Paranoia-Level bestimmt, welche zusätzlichen Regeln prüfen. Die Schwelle bestimmt, ab welcher gesammelten Punktzahl die WAF blockiert. Eine höhere Schwelle macht die Prüfung nicht strenger. In Detection only wird weiterhin nur protokolliert.') }}</p>
          <p>{{ $gettext('Bei Fehlalarmen möglichst eine passende Ausnahme für den betroffenen Pfad oder Parameter anlegen, statt die Schwellen für die gesamte Website zu erhöhen.') }}</p>
          <a href="https://coreruleset.org/docs/2-how-crs-works/2-2-paranoia_levels/" target="_blank" rel="noopener noreferrer">{{ $gettext('OWASP CRS: Prüfstrenge und Punktesystem erklärt (Englisch)') }}</a>
        </details>
        <h3>{{ $gettext('Zusätzliche vertrauenswürdige IP-Adressen und Netze') }}</h3>
        <p class="muted">
          {{ $gettext('Diese Ausnahmen gelten nur für diese Website, zusätzlich zu den globalen Listen. Leer übernimmt nur die globalen Ausnahmen; globale Einträge lassen sich hier nicht aufheben. Pro Zeile eine IPv4-/IPv6-Adresse oder ein CIDR-Netz; höchstens 400 Einträge je Liste einschließlich der globalen Einträge. Beispiele: 192.0.2.10, 192.0.2.0/24, 2001:db8::/64. Die Gültigkeit wird vor dem Anwenden serverseitig geprüft.') }}
        </p>
        <AFormItem :label="$gettext('ModSecurity: IP-Ausnahmen (Whitelist)')" :help="!validAllowlistDraft(parseAllowlist(modsecurityAllowlist)) ? $gettext('Bitte höchstens 400 IPv4-/IPv6-Adressen oder CIDR-Netze eingeben, ohne Hostnamen oder Regeltext.') : $gettext('Anfragen dieser Quelladressen überspringen die ModSecurity-Prüfung vollständig, einschließlich eigener Pfadsperren. CrowdSec bleibt unabhängig davon wirksam.')" :validate-status="!validAllowlistDraft(parseAllowlist(modsecurityAllowlist)) ? 'error' : undefined">
          <ATextarea v-model:value="modsecurityAllowlist" :rows="3" placeholder="192.0.2.10&#10;2001:db8::/64" />
        </AFormItem>
        <AFormItem :label="$gettext('CrowdSec: IP-Ausnahmen (Whitelist)')" :help="!validAllowlistDraft(parseAllowlist(crowdsecAllowlist)) ? $gettext('Bitte höchstens 400 IPv4-/IPv6-Adressen oder CIDR-Netze eingeben, ohne Hostnamen oder Regeltext.') : $gettext('Für diese Quelladressen überspringt Nginx CrowdSec-IP-Sperren und die AppSec-Anfrageprüfung. Zentrale Entscheidungen, Erkennung und Community-Meldungen werden dadurch nicht gelöscht oder abgeschaltet. ModSecurity bleibt unabhängig aktiv.')" :validate-status="!validAllowlistDraft(parseAllowlist(crowdsecAllowlist)) ? 'error' : undefined">
          <ATextarea v-model:value="crowdsecAllowlist" :rows="3" placeholder="192.0.2.10&#10;2001:db8::/64" />
        </AFormItem>
        <p class="muted">
          {{ $gettext('Entscheidend ist die von Nginx ermittelte Client-IP. Hinter einem Proxy muss die vertrauenswürdige Weitergabe der echten Client-IP korrekt eingerichtet sein. Wird nur die NAT-Gateway-Adresse angezeigt, diese nicht freigeben: Sonst umgehen alle Besucher hinter diesem Gateway den jeweiligen Schutz. 0.0.0.0/0 nimmt alle IPv4-Adressen aus, ::/0 alle IPv6-Adressen.') }}
        </p>
        <AFormItem :label="$gettext('Additional rule exclusions for this website')" :validate-status="ids === undefined ? 'error' : undefined" :help="ids === undefined ? $gettext('Use up to 200 OWASP CRS rule IDs (900000–999999), separated by commas or spaces.') : $gettext('Diese CRS-Regeln werden auf der gesamten Website übersprungen, zusätzlich zu globalen Ausnahmen. IDs aus einem geprüften Ereignis übernehmen. Leer entfernt nur lokale Ausnahmen; gezielte Ausnahmen unten sind enger begrenzt.')">
          <ATextarea v-model:value="exclusions" :rows="3" placeholder="942100" />
        </AFormItem>
        <h3>{{ $gettext('Scoped rule exceptions') }}</h3>
        <p class="muted">
          {{ $gettext('Eine Ausnahme überspringt nur die gewählte Regel im angegebenen Bereich. Pfad und ein einzelner Parameter oder Cookie zusammen begrenzen sie am stärksten. Alle anderen Regeln bleiben aktiv. Nur nach Prüfung eines legitimen, fälschlich erkannten Aufrufs verwenden.') }}
        </p>
        <div v-for="(exception, index) in policy.exceptions" :key="index" class="exception-row">
          <div class="policy-grid">
            <AFormItem :label="$gettext('Rule ID')" :help="$gettext('Nummer der auslösenden CRS-Regel aus den Ereignissen, z. B. 942100. Keine Ereignis-ID.')">
              <AInputNumber v-model:value="exception.rule_id" :min="900000" :max="999999" :precision="0" />
            </AFormItem>
            <AFormItem :label="$gettext('Exact path (optional)')" :help="$gettext('Nur dieser exakte Pfad, ohne Domain oder ?Suchparameter. Keine Platzhalter. Leer: der angegebene Parameter ist auf allen Pfaden ausgenommen.')">
              <AInput v-model:value="exception.path" placeholder="/api/search" :maxlength="512" />
            </AFormItem>
            <AFormItem :label="$gettext('Quelle der Ausnahme')" :help="$gettext('ARGS prüft URL- und Formularparameter; REQUEST_COOKIES prüft einen einzelnen Cookie. Nur exakter Pfad nimmt dagegen die ganze Regel an diesem Pfad aus. HTTP-Header und andere Quellen werden hier nicht unterstützt.')">
              <ASelect
                :value="exceptionCollection(exception)"
                :options="[
                  ...(exceptionCollection(exception) === 'UNKNOWN' ? [{ value: 'UNKNOWN', label: $gettext('Unbekannte Quelle – bitte ausdrücklich auswählen'), disabled: true }] : []),
                  { value: 'ARGS', label: $gettext('URL-/Formularparameter (ARGS)') },
                  { value: 'REQUEST_COOKIES', label: $gettext('Einzelner Cookie (REQUEST_COOKIES)') },
                  { value: '', label: $gettext('Nur exakter Pfad (alle Regelziele)') },
                ]"
                @change="value => selectExceptionCollection(exception, String(value))"
              />
            </AFormItem>
            <AFormItem v-if="exceptionCollection(exception)" :label="exceptionCollection(exception) === 'REQUEST_COOKIES' ? $gettext('Cookie-Name') : $gettext('Parametername')" :help="$gettext('Nur den Namen eingeben, z. B. AspNetCore.Cookies oder q. Kein Wert, kein ARGS:- oder REQUEST_COOKIES:-Präfix, keine Platzhalter. Für einen Cookie oben REQUEST_COOKIES auswählen. Name und Groß-/Kleinschreibung genau aus dem Ereignis übernehmen.')">
              <AInput v-model:value="exception.parameter" :placeholder="exceptionCollection(exception) === 'REQUEST_COOKIES' ? 'AspNetCore.Cookies' : 'q'" :maxlength="100" />
            </AFormItem>
          </div>
          <p v-if="!validException(exception)" class="invalid">
            {{ $gettext('CRS-Regel-ID und eine unterstützte Quelle angeben. ARGS und REQUEST_COOKIES benötigen einen einzelnen Namen ohne Präfix. Eine Ausnahme ohne Namen benötigt einen exakten Pfad. Unbekannte Quellen, Anführungszeichen und Regeltext sind nicht erlaubt.') }}
          </p>
          <p v-else class="muted">
            {{ $gettext('Draft scope') }}: {{ name }} · {{ $gettext('Rule') }} {{ exception.rule_id }} · {{ exception.path || $gettext('All paths') }} · {{ exceptionTarget(exception) || $gettext('All rule targets') }}
          </p>
          <AButton size="small" :disabled="saving || state.replica || syncing" @click="policy.exceptions.splice(index, 1)">
            {{ $gettext('Remove from draft') }}
          </AButton>
        </div>
        <AButton :disabled="saving || state.replica || syncing || policy.exceptions.length >= 100" @click="policy.exceptions.push({ rule_id: 0, path: '', collection: 'ARGS', parameter: '' })">
          {{ $gettext('Add scoped exception') }}
        </AButton>
        <h3>{{ $gettext('Custom exact-path block rules') }}</h3>
        <AFormItem :label="$gettext('Paths to deny with HTTP 403')" :help="$gettext('Ein exakter Pfad pro Zeile, z. B. /private/export, ohne Domain, Suchparameter oder Platzhalter. Sperrt nur hier und nur bei WAF On mit HTTP 403. Detection only protokolliert; Off prüft nicht. Ein Verzeichnis sperrt nicht automatisch seine Unterpfade.')" :validate-status="payload?.blocked_paths.some(path => !validExactPath(path)) ? 'error' : undefined">
          <ATextarea v-model:value="blockedPaths" :rows="3" placeholder="/private/export" />
        </AFormItem>
        <AAlert v-if="payload && !valid" type="warning" show-icon :message="$gettext('The draft contains invalid values. Check rule IDs, path and parameter formats, duplicate paths and the maximum of 100 exceptions or path rules.')" class="section-gap" />
        <ASpace wrap>
          <AButton type="primary" html-type="submit" :loading="saving" :disabled="loading || !valid || state.replica || syncing">
            {{ $gettext('Validate and apply') }}
          </AButton>
          <AButton :disabled="loading || saving || state.replica || syncing" @click="inheritDefaults">
            {{ $gettext('Use inherited defaults') }}
          </AButton>
          <AButton :disabled="loading || saving || !dirty || state.replica || syncing" @click="restoreForm">
            {{ $gettext('Discard changes') }}
          </AButton>
          <span v-if="dirty" class="muted">{{ $gettext('Unsaved changes') }}</span>
        </ASpace>
      </AForm>
      <section class="sync-section">
        <h3>{{ $gettext('Synchronize saved policy') }}</h3>
        <p class="muted">
          {{ $gettext('Validate and apply synchronizes automatically. Retry here to send the saved revision again without saving a new change. Results can differ per node.') }}
        </p>
        <p v-if="state.revision" class="muted">
          {{ $gettext('Saved revision') }}: <code>{{ state.revision }}</code>
        </p>
        <AButton :loading="syncing" :disabled="loading || saving || !syncAllowed" @click="synchronize">
          {{ $gettext('Retry synchronization') }}
        </AButton>
        <AAlert v-if="syncResult" :type="syncResult.results.some(item => item.status === 'failed' || item.status === 'unsupported') ? 'warning' : 'info'" show-icon :message="syncResult.message" class="section-gap" />
        <p v-if="syncResult && !syncResult.results.length" class="muted">
          {{ $gettext('No peer results returned. No cluster-wide application has been confirmed.') }}
        </p>
        <div v-for="item in syncResult?.results ?? []" :key="item.node_id" class="peer-result">
          <strong>{{ item.node }}</strong>
          <ATag :color="item.status === 'applied' || item.status === 'unchanged' ? 'green' : item.status === 'failed' ? 'red' : 'orange'">
            {{ item.status }}
          </ATag>
          <span>{{ item.message }}</span>
          <code v-if="item.revision">{{ item.revision.slice(0, 12) }}</code>
        </div>
      </section>
    </template>
  </ASpin>
</template>

<style scoped>
.field-guide { padding: 0; color: var(--ant-color-text); line-height: 1.6; }
.field-guide summary { cursor: pointer; font-weight: 500; padding: 6px 0; }
.field-guide summary:focus-visible { outline: 2px solid var(--ant-color-primary); outline-offset: 3px; }
.field-guide p { max-width: 90ch; margin: 8px 0; }
.peer-result { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 12px 0; border-bottom: 1px solid var(--ant-color-border-secondary); }
.sync-section code { overflow-wrap: anywhere; }
.exception-row { padding: 16px; border: 1px solid var(--ant-color-border-secondary); border-radius: 8px; margin-bottom: 12px; }
.invalid { color: var(--ant-color-error); }
h3 { margin-top: 24px; }
.section-gap { margin-bottom: 16px; }
.muted { color: var(--ant-color-text-secondary); }
.policy-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr)); gap: 0 16px; }
.effective { padding: 16px; border: 1px solid var(--ant-color-border-secondary); border-radius: 8px; }
.effective-tags { margin-top: 12px; display: flex; flex-wrap: wrap; gap: 6px; }
</style>
