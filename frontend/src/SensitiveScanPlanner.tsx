import {useState} from 'react'
import {useMutation, useQuery} from '@tanstack/react-query'
import {api, json, path, type CaptureRule, type SensitiveCategory, type SensitiveScan, type SensitiveScanMode} from './api'
import {sensitiveCategoryNames, sensitiveTypeName} from './format'
import {useLanguage} from './i18n'
import {Button, Dialog, Loading} from './ui'

const categories = Object.keys(sensitiveCategoryNames) as SensitiveCategory[]
const scanModeLabels: Record<SensitiveScanMode, string> = {
  all: 'Tüm etkin kurallar', manual: 'Sadece manuel kurallar', single: 'Tek kural',
}
type RuleOption = Pick<CaptureRule, 'key' | 'type' | 'name' | 'category' | 'builtin'>
type PlanOptions = {confirmation_token: string | null; rules: RuleOption[]}

export default function SensitiveScanPlanner({session, close, started}: {
  session: number; close: () => void; started: (job: SensitiveScan) => Promise<void>;
}) {
  const {t, number} = useLanguage()
  const [mode, setMode] = useState<SensitiveScanMode>('all')
  const [selected, setSelected] = useState(categories)
  const [ruleKey, setRuleKey] = useState('')
  const [confirming, setConfirming] = useState(false)
  const [confirmedToken, setConfirmedToken] = useState<string>()
  const endpoint = path(session, 'sensitive-data/scan')
  const options = useQuery({queryKey: ['session', session, 'sensitive-scan-plan'],
    queryFn: ({signal}) => api<PlanOptions>(endpoint + '/plan', {signal}), refetchOnMount: 'always'})
  const allCategories = selected.length === categories.length
  const matching = (options.data?.rules ?? []).filter(rule => selected.includes(rule.category) && (mode !== 'manual' || !rule.builtin))
  const selectedKey = matching.some(rule => rule.key === ruleKey) ? ruleKey : ''
  const count = mode === 'single' ? Number(Boolean(selectedKey)) : matching.length
  const start = useMutation({
    mutationFn: (token?: string) => api<SensitiveScan>(endpoint, json({mode, categories: allCategories ? [] : selected,
      rule_key: mode === 'single' ? selectedKey : undefined, confirmation_token: token})),
    onSuccess: async job => {await started(job); close()},
    onError: async () => {setConfirming(false); setConfirmedToken(undefined); await options.refetch()},
  })
  const pending = start.isPending
  const canStart = !!count && !options.isFetching && !options.isError && !pending
  function submit() {
    if (!canStart) return
    const token = options.data?.confirmation_token
    if (confirming) {
      if (confirmedToken === token) start.mutate(confirmedToken)
      else {setConfirming(false); setConfirmedToken(undefined)}
    } else if (token) {
      setConfirmedToken(token)
      setConfirming(true)
    } else start.mutate(undefined)
  }

  return <Dialog title={t(confirming ? 'Yeniden taramayı onayla' : 'Tarama planı')}
    guide={confirming ? 'rescan-confirmation' : 'scan-plan'} close={close} dismissible={!pending}>
    <form className="scan-plan-form" onSubmit={event => {event.preventDefault(); submit()}}>
      {confirming ? <p className="notice">{t('Yeniden tarama tamamlandığında önceki bulgular ve İncelendi ile Yanlış Pozitif işaretleri silinecek. Bu işlem geri alınamaz.')}</p> : <>
        <label className="field">{t('Kural kapsamı')}
          <select value={mode} disabled={pending} onChange={event => setMode(event.target.value as SensitiveScanMode)}>
            {Object.entries(scanModeLabels).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
          </select>
        </label>
        <fieldset className="scan-plan-categories" disabled={pending}>
          <legend>{t('Tarama kategorileri')}</legend>
          <label><input type="checkbox" checked={allCategories} ref={input => {if (input) input.indeterminate = !allCategories && selected.length > 0}}
            onChange={event => setSelected(event.target.checked ? categories : [])}/> {t('Tüm kategoriler')}</label>
          {categories.map(category => <label key={category}><input type="checkbox" checked={selected.includes(category)}
            onChange={event => setSelected(event.target.checked ? [...selected, category] : selected.filter(value => value !== category))}/>
            {' '}{t(sensitiveCategoryNames[category])}</label>)}
        </fieldset>
        {mode === 'single' && <label className="field">{t('Yakalama kuralı')}
          <select value={selectedKey} disabled={pending || options.isPending} onChange={event => setRuleKey(event.target.value)}>
            <option value="">{t('Bir kural seçin')}</option>
            {matching.map(rule => <option key={rule.key} value={rule.key}>{rule.key} · {rule.builtin && rule.name === rule.type
              ? sensitiveTypeName(rule.type, t) : rule.name}</option>)}
          </select>
        </label>}
      </>}
      {options.isPending ? <Loading/> : options.error ? <p className="form-error" role="alert">{t(options.error.message)}</p> :
        <p className="muted" role="status">{count ? t('{count} etkin kural taranacak.', {count: number(count)}) :
          mode === 'single' && matching.length ? t('Bir kural seçin') : t('Seçilen kapsama uyan etkin yakalama kuralı yok.')}</p>}
      {start.error && !pending && <p role="alert" className="form-error">{t(start.error.message)}</p>}
      <div className="dialog-actions">
        <Button type="button" onClick={close} disabled={pending}>{t('Vazgeç')}</Button>
        {confirming && <Button type="button" onClick={() => setConfirming(false)} disabled={pending}>{t('Plana dön')}</Button>}
        {options.isError && <Button type="button" onClick={() => void options.refetch()}>{t('Tekrar dene')}</Button>}
        <Button type="submit" variant="primary" disabled={!canStart}>{t(confirming ? 'Onayla ve yeniden tara' : 'Taramayı başlat')}</Button>
      </div>
    </form>
  </Dialog>
}
