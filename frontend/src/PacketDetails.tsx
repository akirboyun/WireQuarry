import {useState} from 'react'
import {useMutation, useQuery} from '@tanstack/react-query'
import {EyeOff} from 'lucide-react'
import {api, json, path, type Packet, type PacketDevice, type SensitiveRecord} from './api'
import {deviceTypeName, nameOf} from './format'
import {useLanguage} from './i18n'
import PacketHex from './PacketHex'
import SensitivePacketFindings from './SensitivePacketFindings'
import {ProtocolBadge} from './TrafficTable'
import {Button, DeviceIcon, Dialog, Fields, Loading} from './ui'

function PacketEndpoint({device, fallback}: {device?: PacketDevice | null; fallback?: string | null}) {
  const {t, language} = useLanguage()
  if (device === null) return t('Tanımlanamayan')
  const name = device ? nameOf(device) : fallback
  if (!name) return '—'
  return <span className="packet-endpoint-device">
    <strong className="packet-endpoint-name" title={name}>{name}</strong>
    {device && <small><DeviceIcon type={device.device_type} size={13}/>{deviceTypeName(device, t, language)}</small>}
  </span>
}

export type PacketMetadata = Omit<Packet, 'details'> & Partial<Pick<Packet, 'details'>>

export function PacketFields({packet: p}: {packet: PacketMetadata}) {
  const {bytes, number, time} = useLanguage()
  return <><h3 data-tour="packet-fields">#{number(p.id)}</h3><ProtocolBadge name={p.app_protocol}/>
    <Fields items={[[ 'Zaman', time(p.ts)], ['Kaynak IP', p.src_ip], ['Hedef IP', p.dst_ip],
      ['Kaynak cihaz', <PacketEndpoint device={p.src_device} fallback={p.src_device_name}/>],
      ['Hedef cihaz', <PacketEndpoint device={p.dst_device} fallback={p.dst_device_name}/>],
      ['Kaynak MAC', p.src_mac], ['Hedef MAC', p.dst_mac],
      ['Kaynak port', p.src_port], ['Hedef port', p.dst_port], ['Taşıma', p.protocol], ['Bayraklar', p.flags || '—'],
      ['Boyut', bytes(p.length)],
      ...(p.details ? [['Dosya konumu', number(Number(p.details.capture_offset ?? 0))] as [string, string]] : [])]}/>
    {p.details?.tls_sni != null && <Fields items={[[ 'TLS SNI', String(p.details.tls_sni) ]]}/>}
    {p.details?.message_type != null && <Fields items={[[ 'Mesaj türü', String(p.details.message_type) ]]}/>}
  </>
}

export function PacketDetails({packetId, session, hidden, preview, maskedHex, renderFlow, packetHidden, onHexShown}: {
  packetId: number; session: number; hidden: boolean; preview?: Packet;
  maskedHex?: {record: SensitiveRecord; autoOpen: boolean};
  renderFlow?: (id: number) => React.ReactNode; packetHidden?: () => Promise<void>; onHexShown?: (record: SensitiveRecord) => void;
}) {
  const {t} = useLanguage()
  const maskPayload = maskedHex !== undefined
  const packet = useQuery({
    queryKey: ['session', session, 'packet', packetId, hidden, maskPayload],
    initialData: maskPayload ? preview : undefined,
    queryFn: ({signal}) => api<Packet>(path(session, `packets/${packetId}`, {
      include_hidden: hidden, include_hex: !maskPayload,
    }), {signal}),
  })
  const hidePacket = useMutation({mutationFn: () => api(path(session, `packets/${packetId}/visibility`), json({hidden: true}, 'PATCH')),
    onSuccess: packetHidden,
  })
  const p = packet.data ?? preview
  const pending = packet.isPending ? <Loading/> : packet.error ? <p role="alert" className="form-error">
    {t(packet.error.message)}{' '}<Button disabled={packet.isFetching} onClick={() => void packet.refetch()}>{t('Tekrar dene')}</Button>
  </p> : null
  if (!p) return pending

  return <><PacketFields packet={p}/>
    <div className="chips" data-tour="packet-actions">
      {p.stream_id != null && renderFlow?.(p.stream_id)}
      {packetHidden && <Button disabled={hidePacket.isPending} onClick={() => hidePacket.mutate()}><EyeOff size={15}/>{t('Paketi gizle')}</Button>}
      <SensitivePacketFindings key={p.id} session={session} packet={p} hidden={hidden} onHexShown={onHexShown}/>
    </div>
    {hidePacket.isError && <p role="alert" className="form-error">{t(hidePacket.error.message)}</p>}
    {pending ?? <PacketHex key={p.id} packet={p} session={session} hidden={hidden} finding={maskedHex?.record}
      autoOpen={maskedHex?.autoOpen} onShown={onHexShown}/>}
  </>
}

export function PacketEvidenceButton({session, packetId, hidden}: {session: number; packetId: number; hidden: boolean}) {
  const {t, number} = useLanguage()
  const [open, setOpen] = useState(false)
  return <>
    <button type="button" className="packet-evidence-button" aria-haspopup="dialog"
      aria-label={t('Paket #{id} aç', {id: number(packetId)})} onClick={() => setOpen(true)}>#{number(packetId)}</button>
    {open && <Dialog title={t('Paket ayrıntısı')} className="analysis-evidence-dialog" guide="packet-detail" close={() => setOpen(false)}>
      <div className="detail-content"><PacketDetails packetId={packetId} session={session} hidden={hidden}/></div>
    </Dialog>}
  </>
}
