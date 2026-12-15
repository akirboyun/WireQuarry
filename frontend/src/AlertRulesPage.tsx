import {useEffect, useRef, useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {ArrowLeft, Pencil, Play, Plus, Pause, X} from 'lucide-react'
import {api, json, path, type AlertCatalog, type AlertCondition, type AlertExplanation, type BuiltinAlertRule, type ManualMatch,
  type MatchMode, type RuleKind, type RuleNotes, type SavedAlertRule, type Severity, type WindowConfig} from './api'
import CatalogTable, {type CatalogColumn} from './CatalogTable'
import {severityNames} from './format'
import {useLanguage, type Translate} from './i18n'
import LanguageSelector from './LanguageSelector'
import {Risk} from './TrafficTable'
import {Button, Dialog, Loading} from './ui'

const fields: Record<string, string> = {
  app_protocol: 'Protokol', protocol: 'Taşıma protokolü', direction: 'Trafik yönü',
  src_network: 'Kaynak ağ türü', dst_network: 'Hedef ağ türü', src_ip: 'Kaynak IP', dst_ip: 'Hedef IP',
  src_mac: 'Kaynak MAC', dst_mac: 'Hedef MAC', src_port: 'Kaynak port', dst_port: 'Hedef port',
  length: 'Paket boyutu', flags: 'TCP bayrakları', utc_hour: 'UTC saati',
}
const operators: Record<string, string> = {
  equals: 'Eşittir', not_equals: 'Eşit değildir', contains: 'İçerir', gte: 'En az', lte: 'En fazla',
  between: 'Arasında', one_of: 'Listeden biri', in_cidr: 'CIDR ağında', not_in_cidr: 'CIDR ağı dışında',
}
const numeric = new Set(['src_port', 'dst_port', 'length', 'utc_hour'])
const numericMax: Record<string, number> = {src_port: 65535, dst_port: 65535, length: 4294967295, utc_hour: 23}
const ipFields = new Set(['src_ip', 'dst_ip'])
const networks = {local: 'Yerel ağ', public: 'Genel internet', special: 'Özel amaçlı adres'}
const directions = {outbound: 'Yerelden internete', inbound: 'İnternetten yerele', internal: 'Yerel ağ içinde',
  external: 'Genel adresler arasında'}
const choices: Record<string, Record<string, string>> = {direction: directions, src_network: networks, dst_network: networks}
const matchLabels = {all: 'Tümü eşleşmeli', any: 'En az biri eşleşmeli'} as const
const ruleKinds: Record<RuleKind, string> = {packet: 'Paket koşulu', window: 'Zaman penceresinde eşik', event: 'Algılanan protokol olayı'}
const metrics: Record<WindowConfig['metric'], string> = {
  packets: 'Paket sayısı', bytes: 'Toplam bayt', unique_src_ips: 'Farklı kaynak IP sayısı',
  unique_dst_ips: 'Farklı hedef IP sayısı', unique_src_ports: 'Farklı kaynak port sayısı',
  unique_dst_ports: 'Farklı hedef port sayısı', unique_flows: 'Farklı akış sayısı', interval_cv: 'Paket aralığı değişim katsayısı (%)',
}
const groups: Record<WindowConfig['group_by'], string> = {
  capture: 'Tüm yakalamada', source_ip: 'Kaynak IP başına', destination_ip: 'Hedef IP başına', flow: 'Akış başına',
}
const eventNames: Record<string, string> = {
  smb_share_enum: 'SMB paylaşım listeleme isteği', tls_no_sni: 'SNI içermeyen TLS ClientHello',
  dns_zone_transfer: 'DNS bölge aktarımı isteği', dns_long_cname: 'Uzun DNS CNAME zinciri',
  ssh_nonstandard: 'Standart dışı portta SSH tanıtımı', http_basic_auth: 'HTTP Basic kimlik doğrulaması',
  ftp_cleartext_auth: 'Açık metin FTP kimlik doğrulaması',
  http_proxy_connect: 'Açık HTTP CONNECT isteği',
}
const guidance: Record<RuleKind, {help: string; example: string}> = {
  packet: {help: 'Koşulları tek tek paketlerin üzerinde değerlendirir.',
    example: 'Yerelden internete giden ve hedef portu 443 olan TCP paketleri.'},
  window: {help: 'Eşleşen paketleri yakalama zamanına göre sabit aralıklarda gruplar ve seçilen ölçüyü eşikle karşılaştırır.',
    example: 'Bir kaynak IP, 10 saniyede en az 20 farklı hedef IP’ye paket gönderirse alarm oluştur.'},
  event: {help: 'Yakalamada gözlenen protokol olayını arar. Fazladan koşul ekleyerek olayı daraltabilirsiniz.',
    example: 'SMB paylaşım listeleme isteği görülürse alarm oluştur.'},
}
const defaultWindow: WindowConfig = {seconds: 10, metric: 'packets', threshold: 100, group_by: 'source_ip'}
const newCondition = (): AlertCondition => ({field: 'app_protocol', operator: 'equals', value: ''})
const presets = {
  outbound: {label: 'Dış hedef portuna giden trafik', conditions: [
    {field: 'direction', operator: 'equals', value: 'outbound'},
    {field: 'dst_port', operator: 'equals', value: ''},
  ]},
  reply: {label: 'İnternete yanıt veren yerel TCP portu', conditions: [
    {field: 'direction', operator: 'equals', value: 'outbound'},
    {field: 'src_port', operator: 'equals', value: ''},
    {field: 'protocol', operator: 'equals', value: 'TCP'},
    {field: 'flags', operator: 'contains', value: 'SA'},
  ]},
} satisfies Record<string, {label: string; conditions: AlertCondition[]}>

function availableOperators(field: string) {
  if (choices[field]) return ['equals', 'not_equals']
  if (numeric.has(field)) return ['equals', 'not_equals', 'gte', 'lte', 'between', 'one_of']
  const text = ['equals', 'not_equals', 'contains', 'one_of']
  return ipFields.has(field) ? [...text, 'in_cidr', 'not_in_cidr'] : text
}

function valuePlaceholder(operator: string, field: string) {
  if (operator === 'between') return 'Örn. 8000-8100'
  if (operator === 'one_of') return numeric.has(field) ? 'Örn. 80, 443, 8443' : 'Virgülle ayrılmış değerler'
  return operator.endsWith('cidr') ? 'Örn. 10.0.0.0/8, fd00::/8' : undefined
}

function describeConditions(rule: ManualMatch, t: Translate) {
  return rule.conditions.filter(item => item.value.trim()).map(condition => {
    const label = choices[condition.field]?.[condition.value]
    return `${t(fields[condition.field])} ${t(operators[condition.operator])} ${label ? t(label) : condition.value}`
  }).join(` · ${t(rule.match_mode === 'any' ? 'veya' : 've')} · `)
}

function describeKind(rule: ManualMatch, t: Translate, number: (value: number) => string) {
  if (rule.rule_kind === 'event' && rule.event_key) {
    return t('{value} görülürse eşleşir.', {value: t(eventNames[rule.event_key])})
  }
  if (rule.rule_kind === 'window' && rule.window_config) {
    const {seconds, threshold, group_by, metric} = rule.window_config
    if (metric === 'interval_cv') return t('{group} her {seconds} saniyede en az beş pozitif aralık varsa ve değişim katsayısı %{threshold} altında kalırsa eşleşir.', {
      group: t(groups[group_by]), seconds: number(seconds), threshold: number(threshold),
    })
    return t('{group} her {seconds} saniyede {metric} en az {threshold} olursa eşleşir.', {
      group: t(groups[group_by]), seconds: number(seconds), metric: t(metrics[metric]), threshold: number(threshold),
    })
  }
  return t(guidance.packet.help)
}
const categories: Record<string, string> = {
  layer2: 'Katman 2', reconnaissance: 'Keşif ve tarama', dns: 'DNS', authentication: 'Kimlik doğrulama',
  exfiltration: 'Veri çıkışı', c2: 'Komuta ve kontrol', protocol_abuse: 'Protokol anomalileri', dos: 'DoS / DDoS',
  lateral_movement: 'Yatay hareket', tls: 'TLS', http: 'HTTP', dhcp: 'DHCP', icmp: 'ICMP',
  iot_scada: 'IoT / SCADA', encrypted: 'Şifreli trafik', volume: 'Trafik hacmi', ioc: 'IOC', misc: 'Diğer',
}

const manualNoteColumns = {
  summary_tr: 'description', impact_tr: 'impact', solution_tr: 'solution',
  summary_en: 'description_en', impact_en: 'impact_en', solution_en: 'solution_en',
} as const
const manualNoteKeys = Object.keys(manualNoteColumns) as (keyof AlertExplanation)[]

function manualRuleNotes(rule?: SavedAlertRule): AlertExplanation {
  return {
    summary_tr: rule?.description ?? '', impact_tr: rule?.impact ?? '', solution_tr: rule?.solution ?? '',
    summary_en: rule?.description_en ?? '', impact_en: rule?.impact_en ?? '', solution_en: rule?.solution_en ?? '',
  }
}

function LocalizedNoteFields({notes, changeNote, maxLength, descriptionLabel = 'Açıklama'}: {
  notes: AlertExplanation;
  changeNote: (key: keyof AlertExplanation, value: string) => void; maxLength: number; descriptionLabel?: string;
}) {
  const {t, language} = useLanguage()
  return <>
    {([
      ['summary', descriptionLabel], ['impact', 'Etki'], ['solution', 'Çözüm'],
    ] as const).map(([field, label]) => {
      const key = `${field}_${language}` as const
      return <label key={field} className="field">{t(label)}
        <textarea rows={3} maxLength={maxLength} lang={language} value={notes[key]} placeholder={t('Eklenmemiş')}
          onChange={event => changeNote(key, event.target.value)}/>
      </label>
    })}
  </>
}

function RuleNotesEditor({session, rule, close, saved}: {
  session: number; rule: RuleNotes; close: () => void; saved: () => Promise<void>;
}) {
  const {t, language} = useLanguage()
  const [notes, setNotes] = useState(rule.explanation)
  const fields = Object.keys(notes) as (keyof AlertExplanation)[]
  const changes = Object.fromEntries(fields.filter(field => notes[field].trim() !== rule.explanation[field])
    .map(field => [field, notes[field].trim()]))
  const mutation = useMutation({
    mutationFn: () => api<AlertExplanation>(path(session, `alert-rules/builtin/${rule.key}`), json(changes, 'PATCH')),
    onSuccess: async () => {
      await saved()
      close()
    },
  })
  return <Dialog title={t('Alarm metinlerini düzenle')} guide="alert-text-editor" close={close} dismissible={!mutation.isPending}>
    <p><strong>{rule.key} · {t(language === 'en' && rule.name_en || rule.name)}</strong></p>
    <form className="alert-rule-form" onSubmit={event => {
      event.preventDefault()
      if (Object.keys(changes).length && !mutation.isPending) mutation.mutate()
    }}>
      <LanguageSelector/>
      <LocalizedNoteFields maxLength={800} notes={notes}
        changeNote={(key, value) => setNotes(previous => ({...previous, [key]: value}))}/>
      {mutation.error && <p role="alert" className="form-error">{t(mutation.error.message)}</p>}
      <div className="alert-rule-actions">
        <Button type="button" disabled={mutation.isPending} onClick={close}>{t('Vazgeç')}</Button>
        <Button type="submit" variant="primary" disabled={!Object.keys(changes).length || mutation.isPending}>
          {t('Değişiklikleri kaydet')}
        </Button>
      </div>
    </form>
  </Dialog>
}

export default function AlertRulesPage({session, close, changed, guideChanged}: {
  session: number; close: () => void; changed: () => Promise<void>;
  guideChanged: (page: 'alarm-rules' | 'alarm-rule-editor') => void;
}) {
  const {t, language, number} = useLanguage()
  const title = useRef<HTMLHeadingElement>(null)
  const qc = useQueryClient()
  const key = ['session', session, 'alert-rules']
  const [editor, setEditor] = useState<'new' | number | null>(null)
  useEffect(() => guideChanged(editor === null ? 'alarm-rules' : 'alarm-rule-editor'), [editor, guideChanged])
  const [notesEditor, setNotesEditor] = useState<RuleNotes>()
  const [name, setName] = useState('')
  const [notes, setNotes] = useState(() => manualRuleNotes())
  const initialNotes = useRef(notes)
  const [severity, setSeverity] = useState<Severity>('medium')
  const [conditions, setConditions] = useState<AlertCondition[]>([newCondition()])
  const [matchMode, setMatchMode] = useState<MatchMode>('all')
  const [preset, setPreset] = useState('')
  const [kind, setKind] = useState<RuleKind>('packet')
  const [windowConfig, setWindowConfig] = useState<WindowConfig>(defaultWindow)
  const [eventKey, setEventKey] = useState('smb_share_enum')
  const match: ManualMatch = {conditions, match_mode: matchMode, rule_kind: kind,
    window_config: kind === 'window' ? windowConfig : null, event_key: kind === 'event' ? eventKey : null}
  const validConditions = conditions.every(item => item.value.trim()) &&
    (kind !== 'packet' || conditions.length > 0) &&
    (kind !== 'window' || Number.isInteger(windowConfig.seconds) && windowConfig.seconds >= 1 &&
      windowConfig.seconds <= 86400 && Number.isSafeInteger(windowConfig.threshold) && windowConfig.threshold >= 1)
  const conditionText = describeConditions(match, t)
  const previewDescription = notes[`summary_${language}`].trim()
  useEffect(() => {title.current?.focus()}, [])
  const catalog = useQuery({
    queryKey: key,
    queryFn: ({signal}) => api<AlertCatalog>(path(session, 'alert-rules'), {signal}),
  })
  const mutation = useMutation({
    mutationFn: (rule?: SavedAlertRule) => rule
      ? api<SavedAlertRule>(path(session, `alert-rules/${rule.id}`), json({enabled: !rule.enabled}, 'PUT'))
      : api<SavedAlertRule>(
        path(session, typeof editor === 'number' ? `alert-rules/${editor}` : 'alert-rules'),
        json({
          name: name.trim(), severity, ...match,
          ...Object.fromEntries(manualNoteKeys.filter(key => notes[key] !== initialNotes.current[key])
            .map(key => [manualNoteColumns[key], notes[key].trim()])),
        }, editor === 'new' ? 'POST' : 'PATCH'),
      ),
    onSuccess: async (saved, rule) => {
      if (!rule) setEditor(null)
      qc.setQueryData<AlertCatalog>(key, current => current && {
        ...current,
        custom: current.custom.some(item => item.id === saved.id)
          ? current.custom.map(item => item.id === saved.id ? saved : item)
          : [saved, ...current.custom],
      })
      await Promise.all([qc.invalidateQueries({queryKey: key}), changed()])
    },
  })
  const preview = useMutation({
    mutationFn: (definition: ManualMatch) => api<{matching_packets: number; matching_flows: number; matching_windows?: number}>(
      path(session, 'alert-rules/preview'), json(definition),
    ),
  })
  const previewIsCurrent = JSON.stringify(preview.variables) === JSON.stringify(match)
  const builtinMutation = useMutation({
    mutationFn: (rule: BuiltinAlertRule) => api<{key: string; enabled: boolean}>(
      path(session, `alert-rules/builtin/${rule.key}`), json({enabled: !rule.enabled}, 'PUT'),
    ),
    onSuccess: saved => {
      qc.setQueryData<AlertCatalog>(key, current => current && {
        ...current, builtin: current.builtin.map(rule => rule.key === saved.key ? {...rule, enabled: saved.enabled} : rule),
      })
      void qc.invalidateQueries({queryKey: key})
    },
  })
  function edit(index: number, patch: Partial<AlertCondition>) {
    setConditions(current => current.map((condition, at) => at === index ? {...condition, ...patch} : condition))
  }
  function openEditor(rule?: SavedAlertRule) {
    mutation.reset()
    preview.reset()
    setPreset('')
    setEditor(rule?.id ?? 'new')
    setName(rule?.name ?? '')
    initialNotes.current = manualRuleNotes(rule)
    setNotes(initialNotes.current)
    setSeverity(rule?.severity ?? 'medium')
    setConditions(rule?.conditions ?? [newCondition()])
    setMatchMode(rule?.match_mode ?? 'all')
    setKind(rule?.rule_kind ?? 'packet')
    setWindowConfig(rule?.window_config ?? defaultWindow)
    setEventKey(rule?.event_key ?? 'smb_share_enum')
  }
  function changeKind(value: RuleKind) {
    setKind(value)
    setPreset('')
    setConditions(current => {
      const filled = current.filter(item => item.value.trim())
      return value === 'packet' && !filled.length ? [newCondition()] : filled
    })
  }
  const severityText = (rule: {severity: Severity}) => t(severityNames[rule.severity])
  const severityBadge = (rule: {severity: Severity}) => <Risk level={rule.severity}/>
  const builtinState = (rule: BuiltinAlertRule) => t(
    rule.supported === false ? 'Algılayıcı yok' : rule.enabled === false ? 'Duraklatıldı' : 'Etkin',
  )
  const noteDescription = (rule: RuleNotes) => rule.explanation[`summary_${language}`] || t('Eklenmemiş')
  const ruleName = (rule: RuleNotes) => t((language === 'en' && rule.name_en) || rule.name)
  const editNotes = (rule: RuleNotes) => <Button variant="ghost" onClick={() => setNotesEditor(rule)}>
    <Pencil size={15}/>{t('Düzenle')}
  </Button>
  const savedColumns: CatalogColumn<SavedAlertRule>[] = [
    {key: 'name', title: 'Kural adı', width: '1.4fr', text: rule => rule.name},
    {key: 'kind', title: 'Kural türü', width: '1.2fr', text: rule => t(ruleKinds[rule.rule_kind ?? 'packet'])},
    {key: 'severity', title: 'Önem', width: '.8fr', text: severityText, render: severityBadge},
    {key: 'conditions', title: 'Koşullar', width: '2fr', className: 'alert-rule-description',
      text: rule => describeConditions(rule, t) || '—'},
    {key: 'description', title: 'Açıklama', width: '2fr', className: 'alert-rule-description',
      text: rule => rule[manualNoteColumns[`summary_${language}`]] || t('Eklenmemiş')},
    {key: 'status', title: 'Durum', width: '1fr', text: rule => t(rule.enabled ? 'Etkin' : 'Duraklatıldı'),
      render: rule => <span className="alert-state">{t(rule.enabled ? 'Etkin' : 'Duraklatıldı')}</span>},
    {key: 'actions', title: 'İşlemler', width: '8.5rem', render: rule => <div className="alert-rule-row-actions">
      <Button variant="ghost" disabled={mutation.isPending} onClick={() => openEditor(rule)}>
        <Pencil size={15}/>{t('Düzenle')}
      </Button>
      <Button variant="ghost" className="icon-btn" disabled={mutation.isPending}
        aria-label={t(rule.enabled ? 'Kuralı duraklat' : 'Kuralı etkinleştir')}
        title={t(rule.enabled ? 'Kuralı duraklat' : 'Kuralı etkinleştir')} onClick={() => mutation.mutate(rule)}>
        {rule.enabled ? <Pause size={15}/> : <Play size={15}/>}
      </Button>
    </div>},
  ]
  const builtinColumns: CatalogColumn<BuiltinAlertRule>[] = [
    {key: 'key', title: 'Kural kodu', width: '7rem', text: rule => rule.key},
    {key: 'name', title: 'Kural adı', width: '1.3fr', text: ruleName},
    {key: 'severity', title: 'Önem', width: '.75fr', text: severityText, render: severityBadge},
    {key: 'category', title: 'Kategori', width: '1fr', text: rule => rule.category ? t(categories[rule.category] ?? rule.category) : '—'},
    {key: 'description', title: 'Açıklama', width: '2fr', className: 'alert-rule-description',
      text: noteDescription},
    {key: 'evidence', title: 'Algılayıcı bilgisi', width: '2fr', className: 'alert-rule-description',
      text: rule => (language === 'en' && (rule.evidence_en || rule.limitation_en || rule.description_en)) ||
        rule.evidence || rule.limitation || t(rule.description)},
    {key: 'engine', title: 'Kural türü', width: '1.2fr', text: rule => rule.engine_kind ? t(ruleKinds[rule.engine_kind]) : '—'},
    {key: 'window', title: 'Zaman penceresi', width: '7rem',
      text: rule => rule.window_sec != null ? t('{value} sn', {value: rule.window_sec}) : '—'},
    {key: 'mitre', title: 'MITRE ATT&CK', width: '7rem', text: rule => rule.mitre || '—'},
    {key: 'status', title: 'Durum', width: '8rem', text: builtinState,
      render: rule => <span className="alert-state">{builtinState(rule)}</span>},
    {key: 'actions', title: 'İşlemler', width: '8.5rem', render: rule => <div className="alert-rule-row-actions">
      {editNotes(rule)}{rule.supported && <Button variant="ghost"
      className="icon-btn" disabled={builtinMutation.isPending}
      aria-label={t(rule.enabled ? 'Kuralı duraklat' : 'Kuralı etkinleştir')}
      title={t(rule.enabled ? 'Kuralı duraklat' : 'Kuralı etkinleştir')}
      onClick={() => builtinMutation.mutate(rule)}>{rule.enabled ? <Pause size={15}/> : <Play size={15}/>}</Button>}
    </div>},
  ]
  const systemColumns: CatalogColumn<RuleNotes>[] = [
    {key: 'key', title: 'Kural kodu', width: '1fr', text: rule => rule.key},
    {key: 'name', title: 'Kural adı', width: '1.3fr', text: ruleName},
    {key: 'description', title: 'Açıklama', width: '2fr', className: 'alert-rule-description', text: noteDescription},
    {key: 'actions', title: 'İşlemler', width: '7rem', render: editNotes},
  ]
  return <article className="alert-rules-page" aria-labelledby="alert-rules-title">
    <Button variant="ghost" onClick={close}><ArrowLeft size={16}/>{t('Alarmlara dön')}</Button>
    <div className="dashboard-heading">
      <div>
        <h1 id="alert-rules-title" ref={title} tabIndex={-1}>{t('Alarm kuralları')}</h1>
        <p>{t('Yerleşik algılayıcıları inceleyin veya yakalamayı değerlendirecek bir kural oluşturun.')}</p>
      </div>
      {editor === null && <Button variant="primary" disabled={mutation.isPending} onClick={() => openEditor()}>
        <Plus size={15}/>{t('Manuel alarm oluştur')}
      </Button>}
    </div>
    {mutation.error && <p className="form-error" role="alert">{t(mutation.error.message)}</p>}
    {builtinMutation.error && <p className="form-error" role="alert">{t(builtinMutation.error.message)}</p>}
    {editor !== null ? <div className="alert-rule-workspace"><form className="panel alert-rule-form" aria-labelledby="alarm-rule-editor-title" onSubmit={event => {
      event.preventDefault()
      if (!mutation.isPending && validConditions && name.trim()) mutation.mutate(undefined)
    }}>
      <h2 id="alarm-rule-editor-title">{t(typeof editor === 'number' ? 'Alarm kuralını düzenle' : 'Manuel alarm oluştur')}</h2>
      <label className="field">{t('Alarm adı')}
        <input value={name} maxLength={80} required onChange={event => setName(event.target.value)}/>
      </label>
      <LocalizedNoteFields maxLength={400} notes={notes}
        descriptionLabel="Kural açıklaması"
        changeNote={(key, value) => setNotes(previous => ({...previous, [key]: value}))}/>
      <label className="field">{t('Önem')}
        <select aria-label={t('Önem')} value={severity} onChange={event => setSeverity(event.target.value as Severity)}>
          {Object.entries(severityNames).reverse().map(([value, label]) => <option value={value} key={value}>{t(label)}</option>)}
        </select>
      </label>
      <label className="field">{t('Kural türü')}
        <select value={kind} aria-label={t('Kural türü')} aria-describedby="alert-rule-kind-help" onChange={event => changeKind(event.target.value as RuleKind)}>
          {Object.entries(ruleKinds).map(([value, label]) => <option value={value} key={value}>{t(label)}</option>)}
        </select>
      </label>
      <p className="muted" id="alert-rule-kind-help">{t(guidance[kind].help)}</p>
      {kind === 'window' && <div className="alert-window-fields">
        <label className="field">{t('Pencere süresi (saniye)')}
          <input type="number" min={1} max={86400} step={1} required value={windowConfig.seconds || ''}
            onChange={event => setWindowConfig({...windowConfig, seconds: Number(event.target.value)})}/>
        </label>
        <label className="field">{t('Gruplama')}
          <select aria-label={t('Gruplama')} value={windowConfig.group_by}
            onChange={event => setWindowConfig({...windowConfig, group_by: event.target.value as WindowConfig['group_by']})}>
            {Object.entries(groups).map(([value, label]) => <option value={value} key={value}>{t(label)}</option>)}
          </select>
        </label>
        <label className="field">{t('Ölçüm')}
          <select aria-label={t('Ölçüm')} value={windowConfig.metric}
            onChange={event => setWindowConfig({...windowConfig, metric: event.target.value as WindowConfig['metric']})}>
            {Object.entries(metrics).map(([value, label]) => <option value={value} key={value}>{t(label)}</option>)}
          </select>
        </label>
        <label className="field">{t(windowConfig.metric === 'interval_cv' ? 'Yüzde üst sınırı' : 'En az değer')}
          <input type="number" min={1} max={windowConfig.metric === 'interval_cv' ? 100 : Number.MAX_SAFE_INTEGER} step={1} required value={windowConfig.threshold || ''}
            onChange={event => setWindowConfig({...windowConfig, threshold: Number(event.target.value)})}/>
        </label>
      </div>}
      {kind === 'event' && <label className="field">{t('Protokol olayı')}
        <select aria-label={t('Protokol olayı')} value={eventKey} onChange={event => setEventKey(event.target.value)}>
          {Object.entries(eventNames).map(([value, label]) => <option value={value} key={value}>{t(label)}</option>)}
        </select>
      </label>}
      {kind === 'packet' && editor === 'new' && <label className="field">{t('Kural şablonu')}
        <select value={preset} onChange={event => {
          const id = event.target.value as keyof typeof presets | ''
          setPreset(id)
          setConditions(id ? presets[id].conditions : [newCondition()])
          setMatchMode('all')
        }}>
          <option value="">{t('Boş kural')}</option>
          {Object.entries(presets).map(([key, item]) => <option key={key} value={key}>{t(item.label)}</option>)}
        </select>
      </label>}
      <fieldset className="alert-rule-conditions">
        <legend>{t(kind === 'packet' ? 'Koşullar' : 'Ek paket koşulları')}</legend>
        {conditions.length > 0 && <label className="field">{t('Eşleşme biçimi')}
          <select value={matchMode} onChange={event => setMatchMode(event.target.value as MatchMode)}>
            {Object.entries(matchLabels).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
          </select>
        </label>}
        {conditions.map((condition, index) => {
          const options = choices[condition.field]
          const isNumber = numeric.has(condition.field) && !['between', 'one_of'].includes(condition.operator)
          const placeholder = valuePlaceholder(condition.operator, condition.field)
          return <div className="alert-condition" key={index}>
            <select aria-label={t('Alan')} value={condition.field}
              onChange={event => {
                const field = event.target.value
                edit(index, {field, operator: 'equals', value: Object.keys(choices[field] ?? {})[0] ?? ''})
              }}>
              {Object.entries(fields).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
            </select>
            <select aria-label={t('Karşılaştırma işleci')} value={condition.operator}
              onChange={event => edit(index, {operator: event.target.value})}>
              {availableOperators(condition.field).map(key =>
                <option key={key} value={key}>{t(operators[key])}</option>)}
            </select>
            {options ? <select aria-label={t('Değer')} value={condition.value}
              onChange={event => edit(index, {value: event.target.value})}>
              {Object.entries(options).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
            </select> : <input aria-label={t('Değer')} value={condition.value} maxLength={250} required
              type={isNumber ? 'number' : 'text'} min={isNumber ? 0 : undefined}
              max={isNumber ? numericMax[condition.field] : undefined}
              placeholder={placeholder ? t(placeholder) : undefined}
              onChange={event => edit(index, {value: event.target.value})}/>}
            <Button type="button" variant="ghost" className="icon-btn" aria-label={t('Koşulu kaldır')} disabled={kind === 'packet' && conditions.length < 2}
              onClick={() => setConditions(current => current.filter((_, at) => index !== at))}><X size={15}/></Button>
          </div>
        })}
      </fieldset>
      <Button type="button" variant="ghost" disabled={conditions.length >= 12}
        onClick={() => setConditions(current => [...current, newCondition()])}><Plus size={14}/>{t('Koşul ekle')}</Button>
      {previewIsCurrent && preview.data && <p role="status" className="muted">{t('{packets} eşleşen paket · {flows} eşleşen akış', {
        packets: number(preview.data.matching_packets), flows: number(preview.data.matching_flows),
      })}{preview.data.matching_windows != null &&
        ' · ' + t('{count} eşleşen pencere', {count: number(preview.data.matching_windows)})}</p>}
      {previewIsCurrent && preview.error && <p role="alert" className="form-error">{t(preview.error.message)}</p>}
      <div className="alert-rule-actions">
        <Button type="button" disabled={mutation.isPending} onClick={() => {setEditor(null); mutation.reset()}}>{t('Vazgeç')}</Button>
        <Button type="button" disabled={!validConditions || preview.isPending || mutation.isPending}
          onClick={() => preview.mutate(match)}>{t(preview.isPending ? 'Eşleşmeler aranıyor' : 'Eşleşmeleri önizle')}</Button>
        <Button type="submit" variant="primary" disabled={mutation.isPending || !name.trim() || !validConditions}>
          {t(editor === 'new' ? 'Alarm kuralını kaydet' : 'Değişiklikleri kaydet')}
        </Button>
      </div>
    </form>
      <aside className="panel alert-rule-explanation" aria-labelledby="alert-rule-explanation-title">
        <h2 id="alert-rule-explanation-title">{t('Kuralın özeti')}</h2>
        {name.trim() && <strong>{name.trim()}</strong>}
        {previewDescription && <p lang={language}>{previewDescription}</p>}
        {kind !== 'packet' && <p>{describeKind(match, t, number)}</p>}
        {conditionText && <p>{conditionText}</p>}
        {!conditionText && kind === 'packet' && <p>{t('Kuralın özetini görmek için bir koşul girin.')}</p>}
        <h3>{t('Örnek')}</h3>
        <p>{t(guidance[kind].example)}</p>
        {kind === 'event' && <p className="muted">{t('Eski bir yakalamada protokol olaylarını toplamak için Alarmlar sayfasından yeniden analiz başlatın.')}</p>}
      </aside>
    </div> : null}
    <div hidden={editor !== null}>
      {catalog.isPending ? <Loading/> : catalog.error ? <p role="alert">{t(catalog.error.message)}</p> :
        <div className="alert-catalog">
          <CatalogTable title="Kayıtlı kurallar" titleId="saved-alarm-rules" emptyTitle="Kayıtlı manuel alarm yok."
            rows={catalog.data.custom} columns={savedColumns} rowKey={rule => rule.id}
            detailKey={typeof editor === 'number' ? editor : undefined}/>
          {catalog.data.builtin.some(rule => rule.supported !== undefined) && <p className="muted">
            {t('{total} kural · {supported} uygulanabilir · {enabled} etkin', {
              total: catalog.data.builtin.length,
              supported: catalog.data.builtin.filter(rule => rule.supported).length,
              enabled: catalog.data.builtin.filter(rule => rule.enabled).length,
            })} {t('Yerleşik kural ayarları içe aktarmada ve yeniden analizde uygulanır.')}
          </p>}
          <CatalogTable title="Yerleşik kurallar" titleId="builtin-alarm-rules" emptyTitle="Yerleşik kural bulunamadı."
            rows={catalog.data.builtin} columns={builtinColumns} rowKey={rule => rule.key} detailKey={notesEditor?.key}/>
          <CatalogTable title="Sistem kuralları" titleId="system-alarm-rules" emptyTitle="Sistem kuralı bulunamadı."
            rows={catalog.data.system} columns={systemColumns} rowKey={rule => rule.key} detailKey={notesEditor?.key}/>
        </div>}
    </div>
    {notesEditor && <RuleNotesEditor session={session} rule={notesEditor} close={() => setNotesEditor(undefined)}
      saved={async () => {await Promise.all([qc.invalidateQueries({queryKey: key}), changed()])}}/>}
  </article>
}
