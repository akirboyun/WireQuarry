import {useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {Eye, EyeOff, FileUp, GitCompareArrows} from 'lucide-react'
import {api, json, path, root, type Capture, type HiddenPacket, type Page} from './api'
import CatalogTable, {type CatalogColumn} from './CatalogTable'
import {useDetailRows} from './DetailRows'
import {useLanguage} from './i18n'
import TablePagination from './TablePagination'
import {Button, Loading, Placeholder} from './ui'

export default function CapturesPage({admin, open, upload, openInvestigations}: {
  admin: boolean;
  open: (id: number) => void; upload: () => void; openInvestigations: () => void;
}) {
  const {t, number, bytes, locale} = useLanguage()
  const client = useQueryClient()
  const {markDetail} = useDetailRows('capture-records')
  const list = useQuery({queryKey: ['captures'], queryFn: ({signal}) => api<Capture[]>('/captures', {signal}),
    refetchInterval: query => query.state.data?.some(item => item.status === 'importing') ? 1000 : false})
  const [expandedId, setExpandedId] = useState<number>()
  const expanded = list.data?.find(item => item.id === expandedId)
  const visibility = useMutation({mutationFn: (item: Capture) =>
    api(`/captures/${item.id}/visibility`, json({hidden: !item.hidden_at}, 'PATCH')),
    onSuccess: async () => {await Promise.all([client.invalidateQueries({queryKey: ['captures']}), client.invalidateQueries({queryKey: ['sessions']})])},
  })
  const date = (iso: string) => new Date(iso).toLocaleString(locale)
  const states = {ready: 'Analiz hazır', importing: 'İçe aktarılıyor', error: 'Yakalama işlenemedi', cancelled: 'İçe aktarma iptal edildi'}
  const columns: CatalogColumn<Capture>[] = [
    {key: 'name', title: 'Dosya adı', width: 'minmax(145px, 1.6fr)', text: item => item.filename},
    {key: 'ip', title: 'Yükleyen IP', width: 'minmax(100px, 1fr)', text: item => item.uploader_ip ?? t('Bilinmiyor')},
    {key: 'time', title: 'Yükleme zamanı', width: 'minmax(130px, 1.3fr)', text: item => item.imported_at ? date(item.imported_at) : '—'},
    {key: 'state', title: 'Durum', width: 'minmax(115px, 1fr)', text: item => t(states[item.status])},
    {key: 'visibility', title: 'Görünürlük', width: 'minmax(80px, .7fr)', text: item => t(item.hidden_at ? 'Gizli' : 'Görünür'),
      render: item => <span className="alert-state">{t(item.hidden_at ? 'Gizli' : 'Görünür')}</span>},
    {key: 'packet_count', title: 'Paket', width: 'minmax(75px, .7fr)', text: item => number(item.total_packets)},
    {key: 'file_size', title: 'Boyut', width: 'minmax(80px, .8fr)', text: item => bytes(item.file_size)},
    {key: 'hidden_packets', title: 'Gizli paketler', width: 'minmax(85px, .8fr)', text: item => number(item.hidden_packets),
      render: item => <Button variant="ghost" disabled={!item.hidden_packets} aria-expanded={expandedId === item.id}
        aria-label={t('{name} gizli paketleri', {name: item.filename})} onClick={() => setExpandedId(expandedId === item.id ? undefined : item.id)}>{number(item.hidden_packets)}</Button>},
    {key: 'actions', title: 'İşlemler', width: 'minmax(150px, 1.1fr)', render: item => <div className="chips">
      <Button variant="ghost" disabled={!!item.hidden_at || item.status !== 'ready'}
        onClick={() => {markDetail(item.id); open(item.id)}}>{t('Aç')}</Button>
      {item.status === 'ready' && !item.hidden_at && <a className="btn secondary" href={`${root}/v1/captures/${item.id}/protected-export`} download>
        {t('Maskeli kopyayı indir')}</a>}
      <Button className="icon-btn" variant="ghost" disabled={visibility.isPending || item.status === 'importing'}
        aria-label={t(item.hidden_at ? 'Yakalamayı göster' : 'Yakalamayı gizle')}
        title={t(item.hidden_at ? 'Yakalamayı göster' : 'Yakalamayı gizle')} onClick={() => visibility.mutate(item)}>
        {item.hidden_at ? <Eye size={15}/> : <EyeOff size={15}/>}</Button>
    </div>},
  ]
  if (admin) columns.splice(1, 0, {key: 'owner', title: 'Yükleyen kullanıcı', width: 'minmax(105px, 1fr)',
    text: item => item.owner ?? t('Bilinmiyor')})
  return <div className="capture-page">
    <div className="dashboard-heading"><h1>{t('Yakalamalar')}</h1>
      <div className="chips"><Button onClick={openInvestigations}><GitCompareArrows size={16}/>{t('Yakalama incelemeleri')}</Button>
        <Button variant="primary" onClick={upload}><FileUp size={16}/>{t('PCAP içe aktar')}</Button></div>
    </div>
    <p className="muted">{t('Maskeli kopya, IP ve MAC değerlerini değiştirerek yalnızca TCP ve UDP başlıklarını paylaşır. Uygulama yükü ve PCAPNG açıklamaları çıkarılır.')}</p>
    {visibility.isError && <p className="form-error" role="alert">{t(visibility.error.message)}</p>}
    {list.isPending ? <Loading/> : list.error ? <Placeholder error title={t('Veri alınamadı')} message={t(list.error.message)}/>
      : <CatalogTable title="Yakalama kayıtları" titleId="capture-records" rows={list.data} columns={columns} rowKey={row => row.id}
        emptyTitle="Yakalama bulunamadı." detailKey={expandedId}/>}
    {expanded && <HiddenPackets key={expanded.id} capture={expanded} close={() => setExpandedId(undefined)}/>}
  </div>
}

function HiddenPackets({capture, close}: {capture: Capture; close: () => void}) {
  const {t, time, locale} = useLanguage()
  const client = useQueryClient()
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const key = ['captures', capture.id, 'hidden-packets'] as const
  const query = useQuery({queryKey: [...key, page, size], queryFn: ({signal}) =>
    api<Page<HiddenPacket>>(`/captures/${capture.id}/hidden-packets?page=${page}&page_size=${size}`, {signal})})
  const restore = useMutation({mutationFn: (id: number) => api(path(capture.id, `packets/${id}/visibility`), json({hidden: false}, 'PATCH')),
    onSuccess: async () => {
      if (query.data?.items.length === 1 && page > 1) setPage(page - 1)
      await Promise.all([client.invalidateQueries({queryKey: ['captures']}), client.invalidateQueries({queryKey: ['session', capture.id]})])
    },
  })
  return <section className="panel alert-detail-section" aria-labelledby="hidden-capture-title">
    <div className="dashboard-heading"><h2 id="hidden-capture-title">{t('Gizli paketler')} · {capture.filename}</h2>
      <Button variant="ghost" onClick={close}>{t('Kapat')}</Button></div>
    {(query.error || restore.error) && <p className="form-error" role="alert">{t((query.error ?? restore.error)!.message)}</p>}
    {query.isPending && <Loading/>}
    {query.data && <>
      <div className="table-scroll capture-hidden-scroll"><table className="capture-hidden-table">
        <thead><tr>{['Paket', 'Zaman', 'Kaynak IP', 'Hedef IP', 'Protokol', 'Gizleme zamanı', 'İşlemler'].map(title => <th key={title}>{t(title)}</th>)}</tr></thead>
        <tbody>{query.data.items.map(item => <tr key={item.id} className="stateful-row"
          data-selected={restore.isPending && restore.variables === item.id || undefined}>
          <td>#{item.id}</td><td>{time(item.ts)}</td><td>{item.src_ip ?? '—'}</td><td>{item.dst_ip ?? '—'}</td>
          <td>{item.app_protocol}</td><td>{new Date(item.hidden_at).toLocaleString(locale)}</td>
          <td><Button disabled={restore.isPending} onClick={() => restore.mutate(item.id)}>{t('Paketi göster')}</Button></td>
        </tr>)}</tbody>
      </table></div>
      {!query.data.total && <p>{t('Gizli paket bulunamadı.')}</p>}
      <TablePagination total={query.data.total} page={page} size={size} hasMore={query.data.has_more}
        changePage={setPage} changeSize={value => {setSize(value); setPage(1)}}/>
    </>}
  </section>
}
