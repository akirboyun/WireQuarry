import {useEffect, useRef, useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {Archive, ArchiveRestore, ArrowLeft, Pencil, Plus} from 'lucide-react'
import {api, deviceTypesKey, json, listDeviceTypes, type DeviceTypeLabels, type DeviceTypeOption} from './api'
import CatalogTable, {type CatalogColumn} from './CatalogTable'
import {useLanguage, type Language} from './i18n'
import {Button, Loading, Placeholder} from './ui'

type Editor = DeviceTypeOption | 'new'
type Definition = DeviceTypeLabels & {language: Language}
type Change = {editing: Editor; labels: Definition} | {type: DeviceTypeOption; archived: boolean}

export default function DeviceTypesPage({close}: {close: () => void}) {
  const {t} = useLanguage()
  const queryClient = useQueryClient()
  const catalog = useQuery({queryKey: deviceTypesKey, queryFn: listDeviceTypes})
  const [editor, setEditor] = useState<Editor>()
  const [error, setError] = useState('')
  const title = useRef<HTMLHeadingElement>(null)
  useEffect(() => {title.current?.focus({preventScroll: true})}, [])
  const change = useMutation({
    mutationFn: (input: Change) => {
      if ('type' in input) return api<DeviceTypeOption>(`/device-types/${input.type.key}`, json({archived: input.archived}, 'PATCH'))
      return input.editing === 'new'
        ? api<DeviceTypeOption>('/device-types', json(input.labels, 'POST'))
        : api<DeviceTypeOption>(`/device-types/${input.editing.key}`, json(input.labels, 'PUT'))
    },
    onMutate: () => setError(''),
    onSuccess: async (_, input) => {
      if ('editing' in input) setEditor(undefined)
      await Promise.all([
        queryClient.invalidateQueries({queryKey: deviceTypesKey}),
        queryClient.invalidateQueries({predicate: ({queryKey}) => queryKey[0] === 'session' &&
          (['devices', 'summary', 'graph-device-options'].includes(String(queryKey[2])) ||
            (queryKey[2] === 'grid' && queryKey[3] === 'devices'))}),
      ])
    },
    onError: error => setError(error.message),
  })

  function openEditor(next: Editor) {
    setError('')
    setEditor(next)
  }

  const labels: CatalogColumn<DeviceTypeOption>[] = [
    {key: 'name', title: 'Türkçe ad', width: '1.3fr', text: item => item.name || '—'},
    {key: 'name_en', title: 'İngilizce ad', width: '1.3fr', text: item => item.name_en || '—'},
  ]
  const custom: CatalogColumn<DeviceTypeOption>[] = [...labels,
    {key: 'status', title: 'Durum', width: '.7fr',
      text: item => t(item.archived ? 'Arşivde' : 'Etkin'),
      render: item => <span className="alert-state">{t(item.archived ? 'Arşivde' : 'Etkin')}</span>},
    {key: 'actions', title: 'İşlemler', width: '8.5rem', render: item => <div className="alert-rule-row-actions">
      <Button variant="ghost" disabled={change.isPending || !!editor} onClick={() => openEditor(item)}><Pencil size={15}/>{t('Düzenle')}</Button>
      <Button variant="ghost" className="icon-btn" disabled={change.isPending || !!editor}
        aria-label={t(item.archived ? 'Türü arşivden çıkar' : 'Türü arşivle')}
        title={t(item.archived ? 'Türü arşivden çıkar' : 'Türü arşivle')}
        onClick={() => change.mutate({type: item, archived: !item.archived})}>
        {item.archived ? <ArchiveRestore size={16}/> : <Archive size={16}/>}
      </Button>
    </div>},
  ]

  return <article className="alert-rules-page" aria-labelledby="device-types-title">
    <Button variant="ghost" onClick={close}><ArrowLeft size={16}/>{t('Cihazlara dön')}</Button>
    <div className="dashboard-heading">
      <div>
        <h1 id="device-types-title" tabIndex={-1} ref={title}>{t('Cihaz türleri')}</h1>
        <p>{t('Arşivlenen türler mevcut cihazlarda kalır ve yeni atamalarda listelenmez.')}</p>
      </div>
      {!editor && <Button variant="primary" disabled={change.isPending} onClick={() => openEditor('new')}>
        <Plus size={16}/>{t('Cihaz türü ekle')}
      </Button>}
    </div>
    {editor && <DeviceTypeEditor key={editor === 'new' ? editor : editor.key} entry={editor} pending={change.isPending} error={error}
      close={() => {setEditor(undefined); setError('')}} save={values => change.mutate({editing: editor, labels: values})}/>}
    {!editor && error && <p className="form-error" role="alert">{t(error)}</p>}
    {catalog.isPending ? <Loading/> : catalog.isError ? <Placeholder error title={t('Cihaz türleri yüklenemedi.')}
      message={t(catalog.error.message)}><Button onClick={() => void catalog.refetch()}>{t('Tekrar dene')}</Button></Placeholder> : <>
      <CatalogTable title="Özel cihaz türleri" titleId="custom-device-types" emptyTitle="Özel cihaz türü yok."
        rows={catalog.data.filter(item => !item.builtin)} columns={custom} rowKey={item => item.key}
        detailKey={editor === 'new' ? undefined : editor?.key}/>
      <CatalogTable title="Yerleşik cihaz türleri" titleId="builtin-device-types" emptyTitle="Yerleşik cihaz türü yok."
        rows={catalog.data.filter(item => item.builtin)} columns={labels} rowKey={item => item.key}/>
    </>}
  </article>
}

function DeviceTypeEditor({entry, pending, error, close, save}: {
  entry: Editor; pending: boolean; error: string; close: () => void; save: (data: Definition) => void;
}) {
  const {t, language} = useLanguage()
  const [name, setName] = useState(entry === 'new' ? '' : entry.name)
  const [english, setEnglish] = useState(entry === 'new' ? '' : entry.name_en ?? '')
  const input = useRef<HTMLInputElement>(null)
  const isTurkish = language === 'tr'
  const hasRequiredName = Boolean((isTurkish ? name : english).trim())
  useEffect(() => {input.current?.focus()}, [language])
  return <form className="panel device-type-editor" aria-labelledby="device-type-editor-title" onSubmit={event => {
    event.preventDefault()
    if (hasRequiredName && !pending) save({name: name.trim(), name_en: english.trim() || null, language})
  }}>
    <h2 id="device-type-editor-title">{t(entry === 'new' ? 'Cihaz türü ekle' : 'Cihaz türünü düzenle')}</h2>
    <div className="device-type-editor-fields">
      {isTurkish ? <label className="field">{t('Türkçe ad')}
        <input ref={input} required maxLength={80} value={name} onChange={event => setName(event.target.value)}/>
      </label> : <label className="field">{t('İngilizce ad')}
        <input ref={input} required maxLength={80} value={english} onChange={event => setEnglish(event.target.value)}/>
      </label>}
    </div>
    <p className="muted">{t(isTurkish ? 'Türkçe ad zorunludur.' : 'İngilizce ad zorunludur.')}{' '}
      {t('Diğer dilde ad girilmezse kayıtlı ad her iki dilde gösterilir.')}</p>
    {error && <p className="form-error" role="alert">{t(error)}</p>}
    <div className="dialog-actions">
      <Button type="button" onClick={close} disabled={pending}>{t('Vazgeç')}</Button>
      <Button type="submit" variant="primary" disabled={pending || !hasRequiredName}>{t('Değişiklikleri kaydet')}</Button>
    </div>
  </form>
}
