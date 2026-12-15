import {useState} from 'react'
import {Check, Copy, Pencil, Plus, X} from 'lucide-react'
import {useMutation, useQueryClient} from '@tanstack/react-query'
import {api, json, path} from './api'
import type {SavedFilter} from './App'
import {deviceScope} from './DeviceMultiFilter'
import {useLanguage} from './i18n'
import {Button} from './ui'

type Edit = {item: SavedFilter; copy: boolean}
type Change = {previous?: SavedFilter; value?: SavedFilter}

export default function SavedFilters({session, account, filters, current, apply}: {
  session: number; account: number; filters: SavedFilter[]; current?: SavedFilter; apply: (item: SavedFilter) => void
}) {
  const {t} = useLanguage()
  const [edit, setEdit] = useState<Edit>()
  const [name, setName] = useState('')
  const [local, setLocal] = useState(false)
  const [warning, setWarning] = useState('')
  const cache = useQueryClient()
  const queryKey = ['saved-filters', account]
  function reset() {
    setName('')
    setEdit(undefined)
    setLocal(false)
    setWarning('')
  }
  const change = useMutation({
    mutationFn: (body: Change) => api<SavedFilter[]>('/auth/filters', json(body, 'PATCH')),
    onSuccess: result => {cache.setQueryData(queryKey, result); reset()},
    onError: error => {setWarning(error.message); void cache.invalidateQueries({queryKey})},
  })
  const resolve = useMutation({
    mutationFn: async (item: SavedFilter) => {
      const devices = item.trafficDevices ?? (item.deviceId ? [{id: item.deviceId}] : [])
      const {deviceIds, excludedDeviceIds} = deviceScope(devices)
      const ids = deviceIds ?? excludedDeviceIds ?? []
      if (ids.length) {
        const found = await api<number[]>(path(session, 'devices/resolve', {include_hidden: item.hidden}), json(ids))
        if (found.length !== new Set(ids).size) throw Error(t('Seçilen cihazlardan bazıları bu yakalamada bulunamadı.'))
      }
      if (item.flowId) await api(path(session, 'flows/' + item.flowId, {include_hidden: item.hidden}))
      return item
    },
    onError: error => setWarning(error.message),
  })
  const busy = change.isPending || resolve.isPending
  return <>
    <div className="rail-heading"><span>{t('Kayıtlı filtreler')}</span><span>{filters.length}</span></div>
    {(current || edit) && <form className="save-filter" onSubmit={event => {
      event.preventDefault()
      const source = edit?.item ?? current
      if (!source || !name.trim() || busy) return
      const previous = edit && !edit.copy ? edit.item : undefined
      const value = {...source, name: name.trim(), captureId: local || source.flowId ? session : undefined}
      change.mutate({previous, value})
    }}>
      <input value={name} maxLength={40} onChange={e => setName(e.target.value)} placeholder={t('Filtre adı')} aria-label={t('Filtre adı')} required/>
      <Button className="icon-btn" aria-label={t('Geçerli filtreyi kaydet')} disabled={busy}>{edit ? <Check size={16}/> : <Plus size={16}/>}</Button>
      <label><input type="checkbox" checked={local || !!(edit?.item ?? current)?.flowId} disabled={!!(edit?.item ?? current)?.flowId}
        onChange={e => setLocal(e.target.checked)}/>{t('Yalnızca bu yakalama')}</label>
      {edit && !edit.copy && current && <Button type="button" disabled={busy}
        onClick={() => change.mutate({previous: edit.item, value: {...current, name: name.trim() || edit.item.name,
          captureId: local || current.flowId ? session : undefined}})}>{t('Geçerli seçimle güncelle')}</Button>}
      {edit && <Button type="button" onClick={reset} aria-label={t('Vazgeç')}><X size={14}/></Button>}
    </form>}
    {warning && <p role="alert" className="form-error">{warning}</p>}
    <div className="rail-list">{filters.map(item => {
      const unavailable = !!item.captureId && item.captureId !== session
      const begin = (copy: boolean) => {
        setEdit({item, copy})
        setName(copy ? '' : item.name)
        setLocal(!!item.captureId)
        setWarning('')
      }
      return <div className="saved-row" key={item.id ?? item.name}>
        <button disabled={busy || unavailable} title={unavailable ? t('Başka bir yakalamaya ait') : item.name}
          onClick={() => {setWarning(''); resolve.mutate(item, {onSuccess: apply})}}>{item.name}</button>
        <button disabled={busy || unavailable} aria-label={t('Yeniden adlandır') + ' · ' + item.name} onClick={() => begin(false)}><Pencil size={13}/></button>
        <button disabled={busy || unavailable} aria-label={t('Kopyala') + ' · ' + item.name} onClick={() => begin(true)}><Copy size={13}/></button>
        <button aria-label={t('{name} filtresini sil', {name: item.name})} disabled={busy} onClick={() => change.mutate({previous:item})}><X size={14}/></button>
      </div>
    })}</div>
  </>
}
