import {useState} from 'react'
import {useQuery, useMutation, useQueryClient} from '@tanstack/react-query'
import {FileUp} from 'lucide-react'
import {api, json, path, type ColumnFilters} from './api'
import {PacketEvidenceButton} from './PacketDetails'
import TrafficTable, {type Selection} from './TrafficTable'
import {useLanguage} from './i18n'
import {Button, Dialog, Loading} from './ui'

type Change = {kind: string; device_id: number | null; mac: string; name: string; ips: string[]}
type Review = {
  inventory_count: number; changes: Change[]; limited: boolean;
  top_peers: {device_id: number; name: string; peers: number}[];
  reference_id: number | null;
  new_devices?: {device_id: number; name: string; mac: string}[];
  changed_ips?: {device_id: number; name: string; previous: string[]; current: string[]}[];
  new_links?: {source: number; target: number; protocols: string[]}[];
  new_protocols?: string[];
}
const changes: Record<string, string> = {
  unlisted: 'Envanter dışı cihaz', not_observed: 'Bu yakalamada gözlenmedi',
  unexpected_ip: 'Beklenmeyen IP', outside_segment: 'Farklı segmentte gözlendi',
}
export function NetworkReview({session, hidden, captures, openDevice, openPair, selectTraffic}: {
  session: number; hidden: boolean; captures: {id: number; filename: string; status: string}[];
  openDevice: (id: number) => void; openPair: (pair: [number, number]) => void;
  selectTraffic: (record?: Selection) => void;
}) {
  const {t, number} = useLanguage()
  const qc = useQueryClient()
  const key = ['session', session, 'network-review'] as const
  const review = useQuery({queryKey: [...key, hidden], queryFn: ({signal}) =>
    api<Review>(path(session, 'network-review', {include_hidden: hidden}), {signal})})
  const reference = useMutation({mutationFn: (reference_id: number | null) =>
    api(path(session, 'network-review/reference'), json({reference_id}, 'PUT')),
  onSuccess: () => qc.invalidateQueries({queryKey: key})})
  const inventory = useMutation({mutationFn: async (file: File) => api<{count: number}>(path(session, 'network-review/inventory'),
    json({text: await file.text(), format: file.name.toLowerCase().endsWith('.csv') ? 'csv' : 'json'}, 'PUT')),
  onSuccess: () => qc.invalidateQueries({queryKey: key})})
  const [directionalDevice, setDirectionalDevice] = useState<number>()
  const data = review.data
  return <article aria-labelledby="network-review-title" className="network-review-page">
    <div className="dashboard-heading"><div><h1 id="network-review-title">{t('Ağ incelemesi')}</h1>
      <p>{t('Gözlenen cihazları envanterle karşılaştırın ve yakalamalar arasındaki değişiklikleri inceleyin.')}</p></div></div>
    <div className="panel network-review-controls">
    <label className="field">{t('Beklenen envanteri yükle')}
      <span className="network-inventory-file">
        <input type="file" accept=".csv,.json" aria-label={t('Beklenen envanteri yükle')} disabled={inventory.isPending}
          onChange={event => {
            const file = event.target.files?.[0]
            if (file) inventory.mutate(file)
            event.target.value = ''
          }}/>
        <span className="btn" aria-hidden="true"><FileUp size={15}/>{t('Dosya seç')}</span>
      </span>
      {(inventory.isPending || inventory.isSuccess) && <small role="status">
        {inventory.isPending ? t('Yükleniyor') : inventory.variables?.name}
      </small>}
      <small>CSV: mac,name,ip,segment</small>
    </label>
    <label className="field">{t('Referans yakalama')}
      <select disabled={reference.isPending} value={data?.reference_id ?? ''}
        onChange={event => reference.mutate(Number(event.target.value) || null)}>
        <option value="">{t('Yakalama seçilmedi')}</option>
        {captures.filter(capture => capture.id !== session && capture.status === 'ready').map(capture =>
          <option key={capture.id} value={capture.id}>{capture.filename}</option>)}
      </select>
    </label>
    </div>
    {review.isPending && <Loading/>}
    {(review.error || inventory.error || reference.error) &&
      <p role="alert" className="form-error">{t((review.error ?? inventory.error ?? reference.error)!.message)}{' '}
        {review.error && <Button onClick={() => void review.refetch()}>{t('Tekrar dene')}</Button>}</p>}
    {data && <>
      <div className="network-review-grid">
      <section className="panel network-review-section" aria-labelledby="network-inventory-title">
      <h2 id="network-inventory-title">{t('Envanter karşılaştırması')} · {number(data.inventory_count)}</h2>
      {!data.inventory_count && <p>{t('Karşılaştırmak için beklenen envanteri yükleyin.')}</p>}
      {!!data.inventory_count && !data.changes.length && <p>{t('Envanterde fark bulunamadı.')}</p>}
      <ul>{data.changes.map(change => <li key={`${change.kind}:${change.mac}`}>
        {change.device_id ? <Button variant="ghost" onClick={() => openDevice(change.device_id!)}>{change.name}</Button> : change.name || change.mac}
        {' · '}{t(changes[change.kind] ?? change.kind)}{change.ips.length ? ` · ${change.ips.join(', ')}` : ''}
      </li>)}</ul>
      </section>
      <section className="panel network-review-section" aria-labelledby="network-changes-title">
      <h2 id="network-changes-title">{t('Yakalama değişiklikleri')}</h2>
      {!data.reference_id ? <p>{t('Değişiklikleri görmek için bir referans yakalama seçin.')}</p> : <>
        <p>{t('Yeni protokoller')} · {data.new_protocols?.join(', ') || '—'}</p>
        <ul>{data.new_devices?.map(item => <li key={item.device_id}><Button variant="ghost" onClick={() => openDevice(item.device_id)}>
          {item.name}</Button> · {t('Yeni cihaz')}</li>)}
        {data.changed_ips?.map(item => <li key={item.device_id}>{item.name} · {item.previous.join(', ')} → {item.current.join(', ')}</li>)}
        {data.new_links?.map(item => <li key={`${item.source}:${item.target}`}>
          <Button variant="ghost" onClick={() => openPair([item.source, item.target])}>
            {t('Yeni bağlantı')} · #{item.source} ↔ #{item.target}
          </Button>{' · '}{item.protocols.join(', ')}
        </li>)}</ul>
      </>}
      </section>
      </div>
      <section className="panel network-review-section" aria-labelledby="network-peers-title">
      <h2 id="network-peers-title">{t('En çok komşuya sahip cihazlar')}</h2>
      {data.limited && <p className="muted">{t('Özet gösterilen ilişki ağı kapsamındadır.')}</p>}
      {!data.top_peers.length && <p className="muted">{t('Cihaz bağlantısı bulunamadı.')}</p>}
      <ul>{data.top_peers.map(item => <li key={item.device_id}><Button variant="ghost" aria-pressed={directionalDevice === item.device_id}
        onClick={() => {selectTraffic(); setDirectionalDevice(item.device_id)}}>
        {item.name} · {number(item.peers)}</Button></li>)}</ul>
      {directionalDevice && <DirectionalTraffic key={directionalDevice} session={session} device={directionalDevice}
        hidden={hidden} select={selectTraffic}/>}
      </section>
    </>}
  </article>
}

function DirectionalTraffic({session, device, hidden, select}: {
  session: number; device: number; hidden: boolean; select: (selection?: Selection) => void;
}) {
  const {t, bytes, number} = useLanguage()
  const [direction, setDirection] = useState<'source' | 'destination'>('source')
  const [columns, setColumns] = useState<ColumnFilters>({})
  const query = useQuery({queryKey: ['session', session, 'directional', device, hidden], queryFn: ({signal}) =>
    api<{sent: number; sent_bytes: number; received: number; received_bytes: number}>(
      path(session, `devices/${device}/directional-traffic`, {include_hidden: hidden}), {signal})})
  return <section aria-label={t('Yöne göre trafik')}>
    <h3>{t('Yöne göre trafik')} · #{device}</h3>
    {query.error && <p role="alert" className="form-error">{t(query.error.message)}</p>}
    {query.data && <div className="chips">
      <Button aria-pressed={direction === 'source'} onClick={() => setDirection('source')}>
        {t('Gönderilen')} · {number(query.data.sent)} · {bytes(query.data.sent_bytes)}</Button>
      <Button aria-pressed={direction === 'destination'} onClick={() => setDirection('destination')}>
        {t('Alınan')} · {number(query.data.received)} · {bytes(query.data.received_bytes)}</Button>
    </div>}
    <TrafficTable tab="packets" session={session} filter="" hidden={hidden} alertView="active" columnFilters={columns}
      changeColumnFilters={setColumns} scopeControls={null} select={select} direction={{device_id: device, endpoint_direction: direction}}/>
  </section>
}

export function DeviceDiscovery({session, device, hidden, addresses, close}: {
  session: number; device: number; hidden: boolean; addresses: string[]; close: () => void;
}) {
  const {t, number, time} = useLanguage()
  const [ip, setIp] = useState(addresses[0] ?? '')
  const discovery = useQuery({queryKey: ['session', session, 'discovery', device, hidden], queryFn: ({signal}) =>
    api<{sources: Record<string, {packet_id: number; ts: number}>; passive_only: boolean; link_sample_limited: boolean}>(
      path(session, `devices/${device}/discovery`, {include_hidden: hidden}), {signal})})
  const history = useQuery({queryKey: ['session', session, 'address-history', ip, hidden], enabled: !!ip, queryFn: ({signal}) =>
    api<{items: {capture_id: number; filename: string; mac: string; first_seen: number; last_seen: number; packet_id: number}[]; limited: boolean}>(
      path(session, 'address-history', {ip, include_hidden: hidden}), {signal})})
  const sources = Object.entries(discovery.data?.sources ?? {})
  const historyItems = history.data?.items ?? []
  return <Dialog title={t('Keşif kaynağı ve IP geçmişi')} guide="device-discovery" close={close}>
    {discovery.isPending && <Loading/>}
    {discovery.data && <div data-tour="discovery-sources">
      {discovery.data.passive_only && <p>{t('Cihaz pasif keşif kayıtlarında görüldü.')}</p>}
      {discovery.data.link_sample_limited && <p className="muted">{t('Bağlantı katmanı keşfi örneklemle sınırlıdır.')}</p>}
      {sources.length ? <ul>{sources.map(([kind, item]) => <li key={kind}>
        {kind === 'traffic' ? t('Aktif trafik') : kind} · {time(item.ts)} ·{' '}
        <PacketEvidenceButton session={session} packetId={item.packet_id} hidden={hidden}/>
      </li>)}</ul> : <p className="muted">{t('Keşif kaynağı bulunamadı.')}</p>}
    </div>}
    {!!addresses.length && <label className="field" data-tour="discovery-address">{t('IP geçmişi')}
      <select value={ip} onChange={event => setIp(event.target.value)}>{addresses.map(value => <option key={value}>{value}</option>)}</select>
    </label>}
    {!!ip && history.isPending && <Loading/>}
    {(discovery.error || history.error) && <p className="form-error" role="alert">{t((discovery.error ?? history.error)!.message)}</p>}
    {history.data && !historyItems.length && <p className="muted">{t('Bu IP adresi için geçmiş kaydı bulunamadı.')}</p>}
    {history.data?.limited && <p className="muted">{t('IP geçmişi en yeni {count} kayıtla sınırlı.', {count: number(historyItems.length)})}</p>}
    {!!historyItems.length && <ul>{historyItems.map(item => <li key={`${item.capture_id}:${item.packet_id}`}>
      {item.filename} · {item.mac} · {time(item.first_seen)}–{time(item.last_seen)} ·{' '}
      <PacketEvidenceButton session={item.capture_id} packetId={item.packet_id} hidden={hidden}/>
    </li>)}</ul>}
  </Dialog>
}

export function CaptureVisibility({session, hidden}: {session: number; hidden: boolean}) {
  const {t, number} = useLanguage()
  const [open, setOpen] = useState(false)
  const query = useQuery({queryKey: ['session', session, 'capture-visibility', hidden], enabled: open,
    queryFn: ({signal}) => api<{packets: number; broadcast: number; with_device_pair: number; limited: boolean; restricted_signal: boolean}>(
      path(session, 'capture-visibility', {include_hidden: hidden}), {signal})})
  return <><Button onClick={() => setOpen(true)}>{t('Yakalama kapsamı')}</Button>
    {open && <Dialog title={t('Yakalama kapsamı')} guide="capture-visibility" close={() => setOpen(false)}>
      {query.isPending && <Loading/>}
      {query.error && <p role="alert" className="form-error">{t(query.error.message)}</p>}
      {query.data && <dl>
        <dt>{t('İncelenen paketler')}</dt><dd>{number(query.data.packets)}{query.data.limited ? ` · ${t('Örneklem')}` : ''}</dd>
        <dt>Broadcast</dt><dd>{number(query.data.broadcast)}</dd>
        <dt>{t('İki cihazı da belirlenen paketler')}</dt><dd>{number(query.data.with_device_pair)}</dd>
        {query.data.restricted_signal && <dd>{t('Cihaz çifti görünürlüğü sınırlı olabilir.')}</dd>}
      </dl>}
    </Dialog>}
  </>
}
