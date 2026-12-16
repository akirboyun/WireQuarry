import {useState} from 'react'
import {useQuery} from '@tanstack/react-query'
import {api, path} from './api'
import {deviceNames} from './format'
import {useLanguage} from './i18n'
import {Button, Dialog, Loading} from './ui'
import {PacketDetails} from './PacketDetails'
import HttpFile from './HttpFile'
import TablePagination from './TablePagination'

const views = ['devices','packets','flows','timeline','findings'] as const
const modes = ['unicast','broadcast','multicast','unknown'] as const
type Counts = Record<typeof modes[number], number>
type Row = {
  packet: number; flow: number; ts: number; mac: string; name: string; vendor: string; type: string
  type_en?: string; type_tr?: string; manual: boolean; names: string[]; signals: string[]; counts: Counts
  sent: number; received: number; src: string; dst: string; source: string; target: string
  size: number; delivery: string; protocol: string; event: string; detail?: string; requested?: string
  interval?: number; previous?: number; response?: number; transaction?: number; status?: number; local?: boolean
}
type Report = {items: Row[]; total: number; counts: Counts; unicast_sources: number; common_macs: string[]; truncated: number; unreadable: number}

export default function IoTReview({sid, hidden, close}: {sid: number; hidden: boolean; close: () => void}) {
  const {t, language, locale, number, bytes} = useLanguage()
  const en = language === 'en'
  const tr = (a: string, b: string) => en ? b : a
  const labels: Record<string, string> = {
    devices: t('Cihazlar'), packets: t('Paketler'), flows: t('Akışlar'),
    timeline: tr('OTA zaman çizelgesi','OTA timeline'), findings: tr('Bulgu doğrulama','Finding validation'),
    unicast:'Unicast', broadcast:'Broadcast', multicast:'Multicast', unknown:t('Bilinmiyor'),
    discovery:tr('Yerel keşif','Local discovery'), format:tr('Biçim değişti','Format changed'),
    gap:tr('Duyuru aralığı','Announcement gap'), firmware:tr('Olası güncelleme isteği','Possible update request'),
    identifier:tr('Kimlik veya özet biçimi · doğrulayın','Identifier or digest format · verify'),
    opaque:tr('Şifreli olabilir · doğrulanamadı','Possibly encrypted · unverified'),
    field:tr('Açık metin alanı','Plaintext field'), review:tr('İnceleme gerekli','Review required'),
    unverified:tr('Baytlar doğrulanamadı','Bytes unavailable'),
  }
  const [view,setView] = useState<typeof views[number]>('devices')
  const [mac,setMac] = useState('')
  const [mode,setMode] = useState('')
  const [page,setPage] = useState(1)
  const [size,setSize] = useState(50)
  const [packet,setPacket] = useState<number>()
  const query = useQuery({
    queryKey: ['session',sid,'iot',hidden,view,mac,mode,page,size],
    queryFn: ({signal}) => api<Report>(path(sid,'iot',{view, include_hidden:hidden, mac:mac || undefined,
      delivery:mode || undefined, page, page_size:size}), {signal}),
    retry:false, staleTime:0, gcTime:0, refetchOnWindowFocus:false,
  })
  const data = query.data
  const evidence = (id: number) => <button className="iot-link" onClick={()=>setPacket(id)}>#{id}</button>
  const countCells = (row: Row) => modes.map(key=><td key={key}>{number(row.counts[key] || 0)}</td>)
  const timeline = view === 'timeline'
  const device = view === 'devices'
  const flow = view === 'flows'
  const finding = view === 'findings'
  const headings = device ? [t('Cihaz'),tr('Tür ve kanıt','Type and evidence'),tr('Gönderilen / alınan','Sent / received')] :
    flow ? [t('Akış'),tr('İlk eşleşen paket','First matching packet'),t('Protokol'),t('Boyut')] :
    [t('Zaman'),t('Kaynak'),t('Hedef'),t('Protokol'),tr('Trafik türü','Delivery'),timeline || finding ? t('Ayrıntı') : t('Boyut')]
  const clock = new Intl.DateTimeFormat(locale,{dateStyle:'short',timeStyle:'medium'})
  return <Dialog className="iot-dialog" title={tr('IoT incelemesi','IoT review')} close={close} guide="iot">
    <div className="chips iot-tabs" data-tour="iot-views">{views.map(name=>
      <Button key={name} aria-pressed={view===name} onClick={()=>{setView(name);setPage(1)}}>{labels[name]}</Button>)}</div>
    <div className="iot-filter" data-tour="iot-filter">
      {mac && <Button onClick={()=>{setMac('');setPage(1)}}>{mac} ×</Button>}
      <Button aria-pressed={!mode} onClick={()=>{setMode('');setPage(1)}}>{tr('Tüm trafik','All traffic')}</Button>
      {modes.map(key=><Button key={key} aria-pressed={mode===key} onClick={()=>{setMode(mode===key?'':key);setPage(1)}}>
        {labels[key]} <strong>{data ? number(data.counts[key]) : '…'}</strong></Button>)}
    </div>
    {query.isPending ? <Loading/> : !data ? <p role="alert">{query.error?.message} <Button onClick={()=>query.refetch()}>{t('Tekrar dene')}</Button></p> : <>
      <div className="iot-scope" data-tour="iot-scope">
        <strong>{tr('Unicast kaynak MAC sayısı','Unicast source MACs')} · {number(data.unicast_sources)}</strong>
        {!mac && data.common_macs.length > 0 && <p>{tr('Tüm unicast paketlerinde görülen MAC','MACs shared by all unicast packets')} · {data.common_macs.join(' / ')}</p>}
        {(data.unicast_sources <= 1 || (!mac && data.common_macs.length > 0)) && <p>{tr('Unicast görünürlüğü sınırlı. Diğer cihazların trafiği yakalama noktasına ulaşmamış olabilir.',
          'Limited unicast visibility. Traffic from other devices may not have reached this capture point.')}</p>}
        <p>{tr('Sayaçlar seçili kapsamda trafik türü filtresinden önce hesaplanır.','Counts reflect the selected scope before filtering by delivery.')}
          {' '}{tr('Kesik paket','Truncated packets')} · {number(data.truncated)}
          {data.unreadable > 0 && ' · '+tr('Ham veri yok','Raw data missing')+' '+number(data.unreadable)}</p>
      </div>
      {timeline && <p className="muted">{tr('İstek, duyuru aralığı veya yeniden DHCP alınması tek başına güncellemenin kurulduğunu kanıtlamaz. Süre iki gözlem arasındadır.',
        'Requests, announcement gaps and DHCP renewals alone do not prove installation. Intervals measure time between observations.')}</p>}
      {finding && <p className="muted">{tr('Değerlendirme alan adı, protokol ve bayt biçimine dayanır. Kayıtlar ve inceleme durumları değişmez.',
        'Assessment uses field names, protocol and byte format. Findings and review states remain unchanged.')}</p>}
      <div className="iot-grid" data-tour="iot-grid">
        <table><thead><tr>{[...headings,...(device || flow ? modes.map(k=>labels[k]):[]),t('Paket')].map((h,i)=><th key={i}>{h}</th>)}</tr></thead>
        <tbody>{data.items.map((r,i)=><tr key={i} className={packet===r.packet?'iot-selected':''}>
          {device ? <>
            <td><button className="iot-link" onClick={()=>{setMac(r.mac);setPage(1);setView('timeline')}}>{r.name || r.names[0] || r.mac}</button>
              <small>{r.name || r.names[0] ? r.mac + ' · ' : ''}{t(r.vendor || 'Bilinmiyor')}</small></td>
            <td>{(en?r.type_en:r.type_tr) || r.type_tr || r.type_en || t(deviceNames[r.type] ?? r.type)}{r.manual && ' · '+tr('Manuel','Manual')}
              <small>{[...r.signals,...r.names].join(' · ')}</small></td>
            <td>{number(r.sent)} / {number(r.received)}</td>{countCells(r)}
          </> : flow ? <>
            <td>#{r.flow}</td><td>{r.source || r.src} → {r.target || r.dst}</td><td>{r.protocol}</td><td>{bytes(r.size)}</td>{countCells(r)}
          </> : <>
            <td>{clock.format(r.ts*1000)}</td><td>{r.source || '—'}<small>{r.src}</small></td><td>{r.target || '—'}<small>{r.dst}</small></td>
            <td>{r.protocol}</td><td>{labels[r.delivery]}</td><td>{timeline || finding ? <>
              <strong>{labels[r.event] || r.event}</strong> {r.detail} {r.requested}
              {r.interval != null && <small>{r.interval.toLocaleString(locale,{maximumFractionDigits:3})} s · {evidence(r.previous!)}</small>}
              {r.response && <small>HTTP {r.status} · {evidence(r.response)}</small>}
              {r.transaction && <HttpFile session={sid} transaction={r.transaction} hidden={hidden}/>}
              {r.local != null && <small>{r.local?tr('Yerel hedef','Local destination'):tr('Dış hedef','External destination')}</small>}
            </>:bytes(r.size)}</td>
          </>}
          <td>{evidence(r.packet)}</td>
        </tr>)}</tbody></table>
        {!data.items.length && <p className="muted">{tr('Bu kapsamda kayıt yok.','No records in this scope.')}</p>}
      </div>
      <TablePagination total={data.total} page={page} size={size} hasMore={page*size<data.total} changePage={setPage} changeSize={s=>{setPage(1);setSize(s)}}/>
    </>}
    {packet!=null && <Dialog title={t('Paket ayrıntısı')+' · #'+packet} className="analysis-evidence-dialog" close={()=>setPacket(undefined)} guide="packet-detail">
      <PacketDetails key={packet} packetId={packet} session={sid} hidden={hidden}/>
    </Dialog>}
  </Dialog>
}
