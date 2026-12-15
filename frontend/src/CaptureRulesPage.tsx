import {useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {ArrowLeft, FlaskConical, Pencil, Plus} from 'lucide-react'
import {api, json, path, type CaptureRule, type CaptureRuleCatalog, type CaptureRuleDefinition} from './api'
import CatalogTable, {type CatalogColumn} from './CatalogTable'
import {sensitiveCategoryNames, sensitiveTypeName, severityNames} from './format'
import {useLanguage} from './i18n'
import {Risk} from './TrafficTable'
import {Button, Dialog, Loading, Placeholder} from './ui'

const catalogKey = ['capture-rules'] as const
const defaults: CaptureRuleDefinition = {
  name: '', pattern: '', category: 'system', severity: 'medium', enabled: true, ignore_case: false, multiline: false,
}
const example = 'reference=(?<value>[A-Z]{3}-[0-9]{4})'
type RegexPreview = {match_count: number; segments: {text: string; masked: boolean}[]}

export default function CaptureRulesPage({session, close}: {session: number; close: () => void}) {
  const {t} = useLanguage()
  const cache = useQueryClient()
  const [editor, setEditor] = useState<CaptureRule | 'new'>()
  const endpoint = path(session, 'capture-rules')
  const catalog = useQuery({queryKey: catalogKey, queryFn: ({signal}) => api<CaptureRuleCatalog>(endpoint, {signal})})
  const save = useMutation({
    mutationFn: (definition: CaptureRuleDefinition) => editor && editor !== 'new'
      ? api<CaptureRule>(endpoint + '/' + encodeURIComponent(editor.key), json(definition, 'PATCH'))
      : api<CaptureRule>(endpoint, json(definition)),
    onSuccess: async () => {
      await cache.invalidateQueries({queryKey: catalogKey})
      setEditor(undefined)
    },
  })
  const toggle = useMutation({
    mutationFn: (rule: CaptureRule) => api<CaptureRule>(endpoint + '/' + encodeURIComponent(rule.key) + '/enabled',
      json({enabled: !rule.enabled}, 'PUT')),
    onSuccess: () => cache.invalidateQueries({queryKey: catalogKey}),
  })
  function edit(entry: CaptureRule | 'new') {
    save.reset()
    setEditor(entry)
  }

  const columns: CatalogColumn<CaptureRule>[] = [
    {key: 'key', title: 'Kural kodu', width: 'minmax(98px, .65fr)', text: rule => rule.key,
      render: rule => <code title={rule.key}>{rule.key}</code>},
    {key: 'name', title: 'Kural adı', width: 'minmax(150px, 1.2fr)',
      text: rule => rule.builtin && rule.name === rule.type ? sensitiveTypeName(rule.type, t) : rule.name},
    {key: 'pattern', title: 'Regex deseni', width: 'minmax(180px, 2fr)', text: rule => rule.pattern,
      render: rule => <code title={rule.pattern}>{rule.pattern}</code>},
    {key: 'category', title: 'Kategori', width: 'minmax(112px, 1fr)', text: rule => t(sensitiveCategoryNames[rule.category])},
    {key: 'severity', title: 'Önem', width: 'minmax(85px, .65fr)', text: rule => t(severityNames[rule.severity]),
      render: rule => <Risk level={rule.severity}/>},
    {key: 'enabled', title: 'Durum', width: 'minmax(100px, .8fr)',
      render: rule => <button type="button" role="switch" className="rule-status-switch"
        aria-label={rule.key + ' · ' + t('Kural durumu')} aria-checked={rule.enabled}
        disabled={toggle.isPending} title={t(rule.enabled ? 'Pasifleştir' : 'Aktifleştir')}
        onClick={event => {event.stopPropagation(); toggle.mutate(rule)}}>
        <span aria-hidden="true"/>{t(rule.enabled ? 'Aktif' : 'Pasif')}
      </button>},
    {key: 'actions', title: 'İşlemler', width: '6rem',
      render: rule => <Button variant="ghost" disabled={toggle.isPending} onClick={() => edit(rule)}><Pencil size={15}/>{t('Düzenle')}</Button>},
  ]

  return <article className="alert-rules-page" aria-labelledby="capture-rules-title">
    <Button variant="ghost" onClick={close}><ArrowLeft size={16}/>{t('Bulgulara dön')}</Button>
    <div className="dashboard-heading">
      <div>
        <h1 id="capture-rules-title">{t('Yakalama kuralları')}</h1>
        <p>{t('Kurallar tüm yakalamalar için geçerlidir. Mevcut bulguları güncellemek için Yakalamayı Tara düğmesini kullanın.')}</p>
      </div>
      <Button variant="primary" onClick={() => edit('new')}><Plus size={16}/>{t('Yakalama kuralı ekle')}</Button>
    </div>
    {toggle.error && <p role="alert" className="form-error">{t(toggle.error.message)}</p>}
    {catalog.isPending ? <Loading/> : catalog.isError ? <Placeholder error title={t('Veri alınamadı')}
      message={t(catalog.error.message)}><Button onClick={() => void catalog.refetch()}>{t('Tekrar dene')}</Button></Placeholder> :
      <div className="alert-catalog">
        <CatalogTable title="Kayıtlı kurallar" titleId="saved-capture-rules" emptyTitle="Kayıtlı yakalama kuralı yok."
          rows={catalog.data.custom} columns={columns} isEnabled={rule => rule.enabled} rowKey={rule => rule.key} detailKey={editor === 'new' ? undefined : editor?.key}/>
        <CatalogTable title="Yerleşik kurallar" titleId="builtin-capture-rules" emptyTitle="Yerleşik yakalama kuralı yok."
          rows={catalog.data.builtin} columns={columns} isEnabled={rule => rule.enabled} rowKey={rule => rule.key} detailKey={editor === 'new' ? undefined : editor?.key}/>
      </div>}
    {editor && <CaptureRuleEditor entry={editor} previewUrl={endpoint + '/preview'} pending={save.isPending} error={save.error?.message}
      close={() => setEditor(undefined)} save={definition => save.mutate(definition)}/>}
  </article>
}

function CaptureRuleEditor({entry, previewUrl, pending, error, close, save}: {
  entry: CaptureRule | 'new'; previewUrl: string; pending: boolean; error?: string; close: () => void;
  save: (definition: CaptureRuleDefinition) => void;
}) {
  const {t, number} = useLanguage()
  const stockType = entry !== 'new' && entry.builtin ? entry.type : ''
  const [draft, setDraft] = useState<CaptureRuleDefinition>(() => entry === 'new' ? defaults : {
    name: entry.name === stockType ? '' : entry.name, pattern: entry.pattern, category: entry.category,
    severity: entry.severity, enabled: entry.enabled, ignore_case: entry.ignore_case, multiline: entry.multiline,
  })
  const [sample, setSample] = useState('')
  const preview = useMutation({
    mutationFn: () => api<RegexPreview>(previewUrl, json({
      sample, pattern: draft.pattern, ignore_case: draft.ignore_case, multiline: draft.multiline,
      key: entry !== 'new' && entry.builtin ? entry.key : undefined,
    })),
    gcTime: 0,
  })
  const name = draft.name.trim() || stockType
  const canSave = Boolean(name && draft.pattern)
  function change<K extends keyof CaptureRuleDefinition>(key: K, value: CaptureRuleDefinition[K]) {
    if (key === 'pattern' || key === 'ignore_case' || key === 'multiline') preview.reset()
    setDraft(current => ({...current, [key]: value}))
  }

  return <Dialog title={t(entry === 'new' ? 'Yakalama kuralı ekle' : 'Yakalama kuralını düzenle')}
    guide="capture-rule-editor" close={close} dismissible={!pending} className="capture-rule-dialog">
    <form className="alert-rule-form capture-rule-editor" onSubmit={event => {
      event.preventDefault()
      if (canSave && !pending) save({...draft, name})
    }}>
      <label className="field">{t('Kural adı')}
        <input required={!stockType} placeholder={stockType ? sensitiveTypeName(stockType, t) : undefined}
          maxLength={64} value={draft.name} onChange={event => change('name', event.target.value)}/>
      </label>
      <label className="field">{t('Regex deseni')}
        <textarea className="mono" rows={4} required maxLength={4096} spellCheck={false} autoCapitalize="off"
          autoComplete="off" value={draft.pattern} onChange={event => change('pattern', event.target.value)}/>
      </label>
      <p className="muted">{t('Örnekteki value grubu, eşleşmenin maskelenecek bölümünü seçer. Grup yazılmazsa eşleşmenin tamamı maskelenir.')}
        {' '}<code>{example}</code></p>
      <div className="alert-window-fields">
        <label className="field">{t('Kategori')}
          <select value={draft.category} onChange={event => change('category', event.target.value as CaptureRuleDefinition['category'])}>
            {Object.entries(sensitiveCategoryNames).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
          </select>
        </label>
        <label className="field">{t('Önem')}
          <select value={draft.severity} onChange={event => change('severity', event.target.value as CaptureRuleDefinition['severity'])}>
            {Object.entries(severityNames).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
          </select>
        </label>
      </div>
      <div className="chips">
        <label><input type="checkbox" checked={draft.enabled} onChange={event => change('enabled', event.target.checked)}/> {t('Etkin')}</label>
        <label><input type="checkbox" checked={draft.ignore_case} onChange={event => change('ignore_case', event.target.checked)}/> {t('Büyük küçük harfi yoksay')}</label>
        <label><input type="checkbox" checked={draft.multiline} onChange={event => change('multiline', event.target.checked)}/> {t('Çok satırlı eşleşme')}</label>
      </div>
      <section className="capture-rule-test" aria-label={t('Regex testi')}>
        <label className="field">{t('Örnek metin')}
          <textarea className="mono" rows={3} maxLength={8192} placeholder="reference=ABC-1234"
            spellCheck={false} autoComplete="off" autoCapitalize="off" value={sample}
            onChange={event => {preview.reset(); setSample(event.target.value)}}/>
        </label>
        <Button type="button" disabled={pending || preview.isPending || !draft.pattern || !sample} onClick={() => preview.mutate()}>
          <FlaskConical size={16}/>{t('Regex’i test et')}
        </Button>
        {preview.isPending && <p className="muted" role="status">{t('Regex test ediliyor…')}</p>}
        {preview.error && <p className="form-error" role="alert">{t(preview.error.message)}</p>}
        {preview.data && <div className="capture-rule-preview" role="status">
          <p>{preview.data.match_count ? t('{count} eşleşme bulundu.', {count: number(preview.data.match_count)})
            : t('Örnek metinde eşleşme bulunamadı.')}</p>
          {!!preview.data.match_count && <pre className="mono" aria-label={t('Maskeli önizleme')}>
            {preview.data.segments.map((segment, index) => segment.masked
              ? <mark key={index}>{segment.text}</mark>
              : <span key={index}>{segment.text}</span>)}
          </pre>}
        </div>}
      </section>
      {error && <p className="form-error" role="alert">{t(error)}</p>}
      <div className="dialog-actions">
        <Button type="button" disabled={pending} onClick={close}>{t('Vazgeç')}</Button>
        <Button type="submit" variant="primary" disabled={!canSave || pending}>{t('Değişiklikleri kaydet')}</Button>
      </div>
    </form>
  </Dialog>
}
