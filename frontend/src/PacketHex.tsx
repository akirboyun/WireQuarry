import {type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {Check, Copy, Eye, EyeOff} from 'lucide-react'
import {api, json, path, type Packet, type SensitiveRecord, type SensitiveReviewStatus} from './api'
import {sensitiveTypeName} from './format'
import {useLanguage} from './i18n'
import {sensitiveResultsKey, usePacketFindings} from './sensitiveData'
import {Button, Dialog, Loading} from './ui'

const PREVIEW_SIZE = 1024
const CHUNK_SIZE = 65536
type ByteRange = [number, number]
type HexChunk = {hex: string; offset: number; size: number; captured_length?: number; focus_offset?: number | null;
  finding_count?: number; revealed_range?: ByteRange; revealed_ranges?: ByteRange[]}
type HexPacket = Pick<Packet, 'id' | 'hex' | 'captured_length' | 'app_protocol'>
type HexEvidence = {caseId?: number; token?: string}

function asciiByte(byte: string) {
  if (byte === '**') return '*'
  const value = Number.parseInt(byte, 16)
  return value >= 32 && value < 127 ? String.fromCharCode(value) : '.'
}

function splitHexRows(hex: string, offset: number) {
  const values = hex ? hex.split(' ') : []
  const digits = Math.max(4, (offset + values.length).toString(16).length)
  return Array.from({length: Math.ceil(values.length / 16)}, (_, index) => {
    const start = index * 16
    return {
      values: values.slice(start, start + 16), offset: offset + start,
      address: (offset + start).toString(16).padStart(digits, '0'),
    }
  })
}

function formatHex(hex = '', offset = 0) {
  return splitHexRows(hex, offset).map(({values, address}) =>
    `${address}  ${values.join(' ').padEnd(47)}  ${values.map(asciiByte).join('')}`).join('\n')
}

function coloredBytes(values: string[], offset: number, revealed: ReadonlySet<number>, focus: ByteRange | undefined, ascii = false) {
  const gap = ascii ? '' : ' '
  const runs: {color?: string; value: string}[] = []
  for (const [index, byte] of values.entries()) {
    const position = offset + index
    const color = byte === '**' ? focus && position >= focus[0] && position < focus[1]
      ? 'hex-sensitive-byte hex-focused-byte' : 'hex-sensitive-byte' :
      revealed.has(position) ? 'hex-revealed-byte' : undefined
    const value = ascii ? asciiByte(byte) : byte
    const previous = runs.at(-1)
    if (previous && previous.color === color) previous.value += gap + value
    else runs.push({color, value})
  }
  return runs.map(({color, value}, index) => <span key={index}>
    {index ? gap : ''}{color ? <span className={color}>{value}</span> : value}
  </span>)
}

function revealedValue(chunk?: HexChunk) {
  if (!chunk?.revealed_range) return
  const range = [chunk.revealed_range, ...(chunk.revealed_ranges ?? [])]
    .find(([start, end]) => start >= chunk.offset && end <= chunk.offset + chunk.size)
  if (!range) return
  const [start, end] = range
  const value = chunk.hex.split(' ').slice(start - chunk.offset, end - chunk.offset)
  const text = new TextDecoder().decode(Uint8Array.from(value, byte => Number.parseInt(byte, 16)))
  return /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]/.test(text) ? value.join(' ') : text
}

function RevealedValue({value}: {value: string}) {
  const {t} = useLanguage()
  const id = useId()
  const field = useRef<HTMLTextAreaElement>(null)
  const [status, setStatus] = useState<'copied' | 'failed'>()

  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setStatus('copied')
    } catch {
      field.current?.focus()
      field.current?.select()
      setStatus('failed')
    }
  }

  return <div className="hex-revealed-value">
    <label htmlFor={id}>{t('Eşleşen değer')}</label>
    <div className="hex-value-row">
      <textarea id={id} ref={field} className="mono" rows={value.includes('\n') ? 3 : 1} readOnly spellCheck={false} value={value}/>
      <Button type="button" className="icon-btn" aria-label={t('Eşleşen değeri kopyala')} title={t('Eşleşen değeri kopyala')} onClick={copy}>
        {status === 'copied' ? <Check size={15}/> : <Copy size={15}/>}
      </Button>
    </div>
    {status && <small role="status">{t(status === 'copied' ? 'Değer kopyalandı.' : 'Değer kopyalanamadı. Seçili metni kendiniz kopyalayabilirsiniz.')}</small>}
  </div>
}

function MaskedHex({chunk, center, matchLength}: {chunk: HexChunk; center: boolean; matchLength: number}) {
  const {t} = useLanguage()
  const content = useRef<HTMLPreElement>(null)
  const focus = useRef<HTMLSpanElement>(null)
  const focusRange: ByteRange | undefined = chunk.focus_offset == null ? undefined : [chunk.focus_offset, chunk.focus_offset + matchLength]
  const revealed = new Set<number>()
  for (const [start, end] of chunk.revealed_ranges ?? (chunk.revealed_range ? [chunk.revealed_range] : [])) {
    for (let position = Math.max(start, chunk.offset); position < Math.min(end, chunk.offset + chunk.size); position++) {
      revealed.add(position)
    }
  }
  useLayoutEffect(() => {
    const pre = content.current
    const row = focus.current
    if (!center || !row || !pre) return
    const frame = requestAnimationFrame(() => {
      pre.scrollTop = row.offsetTop - (pre.clientHeight - row.clientHeight) / 2
    })
    return () => cancelAnimationFrame(frame)
  }, [center, chunk])
  return <pre ref={content} className="masked-hex" tabIndex={0} aria-label={t('Paket baytları')}>
    {splitHexRows(chunk.hex, chunk.offset).map(({values, address, offset}) => {
      const selected = chunk.focus_offset != null && chunk.focus_offset >= offset && chunk.focus_offset < offset + values.length
      return <span key={offset} ref={selected ? focus : undefined} className={selected ? 'hex-line hex-focus-line' : 'hex-line'}
        data-frame-offset={offset}>
        {address}{'  '}{coloredBytes(values, offset, revealed, focusRange)}
        {' '.repeat(2 + (16 - values.length) * 3)}{coloredBytes(values, offset, revealed, focusRange, true)}
      </span>
    })}
  </pre>
}

export function PacketHexDialog({packet, session, hidden, finding, storedFinding = true, picker, close, onShown, evidence}: {
  packet: HexPacket; session: number; hidden: boolean; finding?: SensitiveRecord; storedFinding?: boolean; picker?: ReactNode; close: () => void;
  onShown?: (record: SensitiveRecord) => void;
  evidence?: HexEvidence;
}) {
  const {t, number} = useLanguage()
  const cache = useQueryClient()
  const [offset, setOffset] = useState<number>()
  const [reveal, setReveal] = useState<'single' | 'all'>()
  const [multipleFindings, setMultipleFindings] = useState(false)
  const revealAll = storedFinding && reveal === 'all'
  const detectionId = storedFinding && reveal === 'single' ? finding?.detection_id : undefined
  const focusPayloadOffset = finding?.finding.match_offset
  const matchLength = finding?.finding.match_length
  const fitsInPreview = !evidence && !finding && packet.captured_length != null &&
    packet.captured_length <= PREVIEW_SIZE && packet.hex != null
  const chunk = useQuery({
    queryKey: evidence ? ['investigation-hex', session, packet.id, hidden, evidence.caseId, evidence.token, offset] :
      ['session', session, 'hex', packet.id, hidden, offset, CHUNK_SIZE, focusPayloadOffset, matchLength, detectionId, revealAll],
    enabled: !fitsInPreview,
    gcTime: 0,
    retry: evidence || detectionId || revealAll ? false : undefined,
    refetchOnWindowFocus: !detectionId && !revealAll,
    queryFn: ({signal}) => {
      if (evidence) {
        const query = new URLSearchParams({offset: String(offset ?? 0), size: String(CHUNK_SIZE), include_hidden: String(hidden)})
        if (evidence.caseId !== undefined) query.set('case_id', String(evidence.caseId))
        return api<HexChunk>(`/v1/evidence/${session}/packet/${packet.id}/hex?${query}`, {
          signal, headers: evidence.token ? {Authorization: `Bearer ${evidence.token}`} : undefined,
        })
      }
      const endpoint = revealAll ? `packets/${packet.id}/hex/reveal-all` : `packets/${packet.id}/hex`
      return api<HexChunk>(path(session, endpoint, {
        include_hidden: hidden, offset, size: CHUNK_SIZE, mask_payload: true,
        focus_payload_offset: focusPayloadOffset, focus_payload_length: matchLength,
        reveal_detection_id: detectionId,
      }), {signal, method: revealAll ? 'POST' : 'GET'})
    },
  })
  const {mutate: markViewed, isError: viewedError} = useMutation({
    mutationFn: (record: SensitiveRecord) => api<{review_status: SensitiveReviewStatus}>(
      path(session, `sensitive-data/${record.detection_id}/status`, {include_hidden: hidden}),
      json({packet_id: record.packet_id, status: 'viewed'}, 'PATCH'),
    ),
    onSuccess: () => cache.invalidateQueries({queryKey: sensitiveResultsKey(session)}),
  })
  const reported = useRef(false)
  useEffect(() => {
    if (finding && chunk.data?.focus_offset != null && !reported.current) {
      reported.current = true
      onShown?.(finding)
    }
  }, [finding, chunk.data, onShown])
  const recordedReveal = useRef(false)
  const findingCount = chunk.data?.finding_count
  useEffect(() => {
    if (findingCount !== undefined) setMultipleFindings(findingCount > 1)
    if (revealAll && findingCount !== undefined) void cache.invalidateQueries({queryKey: sensitiveResultsKey(session)})
  }, [cache, session, revealAll, findingCount])
  const hasUnmaskedBytes = Boolean(detectionId && chunk.data?.revealed_ranges?.length)
  useEffect(() => {
    if (finding && hasUnmaskedBytes && !recordedReveal.current) {
      recordedReveal.current = true
      markViewed(finding)
    }
  }, [finding, hasUnmaskedBytes, markViewed])
  const total = chunk.data?.captured_length ?? packet.captured_length ?? 0
  const currentOffset = chunk.data?.offset ?? offset ?? 0
  const displayed = fitsInPreview
    ? {hex: packet.hex!, offset: 0, size: total}
    : chunk.data
  const value = revealedValue(chunk.data)
  const title = `${t('Hex görünümü')} · #${number(packet.id)}`
  return <Dialog title={title} className="hex-dialog" guide={finding ? 'masked-hex' : 'hex'} close={close}>
    <p className="hex-summary">{t('{count} yakalanan bayt', {count: number(total)})}</p>
    {picker}
    {finding && <div className="hex-finding-toolbar">
      <div>
        <p>{finding.finding.rule_id} · {finding.finding.type_label ?? sensitiveTypeName(finding.finding.type, t)} · {packet.app_protocol}</p>
        <p className="hex-summary"><span className="hex-sensitive-byte">**</span> {t('Maskelenen hassas baytlar')}</p>
      </div>
      {storedFinding && <div className="chips">
        {!revealAll && <Button type="button" onClick={() => {
          recordedReveal.current = false
          setOffset(undefined)
          setReveal(reveal === 'single' ? undefined : 'single')
        }}>
          {reveal === 'single' ? <EyeOff size={16}/> : <Eye size={16}/>}
          {t(reveal === 'single' ? 'Değeri yeniden maskele' : 'Eşleşen değeri göster')}
        </Button>}
        {(multipleFindings || revealAll) && <Button type="button" onClick={() => {
          setOffset(undefined)
          setReveal(revealAll ? undefined : 'all')
        }}>
          {revealAll ? <EyeOff size={16}/> : <Eye size={16}/>}
          {t(revealAll ? 'Tüm değerleri gizle' : 'Eşleşen tüm değerleri göster')}
        </Button>}
      </div>}
    </div>}
    {finding && viewedError && <div className="chips">
      <p className="form-error" role="alert">{t('Görüldü durumu kaydedilemedi.')}</p>
      <Button type="button" onClick={() => markViewed(finding)}>{t('Tekrar dene')}</Button>
    </div>}
    {value !== undefined && <RevealedValue value={value}/>}
    <div className="code-block">
      {evidence && chunk.isFetching ? <Loading/> :
        chunk.isError && (evidence || !chunk.data) ? <><p role="alert">{t(chunk.error.message)}</p>
          <Button onClick={() => void chunk.refetch()}>{t('Tekrar dene')}</Button></> :
        displayed && (finding || displayed.hex.includes('**'))
          ? <MaskedHex key={currentOffset} chunk={displayed} center={offset === undefined} matchLength={matchLength ?? 0}/> :
        displayed ? <pre key={offset} tabIndex={0} aria-label={t('Paket baytları')}>
        {formatHex(displayed.hex, displayed.offset)}
      </pre> : <Loading/>}
    </div>
    {total > CHUNK_SIZE && <div className="hex-navigation">
      <Button disabled={!chunk.data || currentOffset === 0}
        onClick={() => setOffset(currentOffset - CHUNK_SIZE)}>{t('Önceki baytlar')}</Button>
      <span>{number(currentOffset + 1)}–{number(Math.min(total, currentOffset + CHUNK_SIZE))} / {number(total)}</span>
      <Button disabled={!chunk.data || currentOffset + CHUNK_SIZE >= total}
        onClick={() => setOffset(currentOffset + CHUNK_SIZE)}>{t('Sonraki baytlar')}</Button>
    </div>}
  </Dialog>
}

export default function PacketHex({packet, session, hidden, finding, autoOpen = false, onShown, evidence}: {
  packet: HexPacket; session: number; hidden: boolean; finding?: SensitiveRecord; autoOpen?: boolean;
  onShown?: (record: SensitiveRecord) => void;
  evidence?: HexEvidence;
}) {
  const {t} = useLanguage()
  const [open, setOpen] = useState(false)
  useEffect(() => {
    // Mount the HEX dialog after its parent opens, even when the packet is already cached.
    if (autoOpen) setOpen(true)
  }, [autoOpen])
  const [choice, setChoice] = useState<string>()
  const hasMore = !finding && packet.hex != null && (packet.captured_length ?? 0) > PREVIEW_SIZE
  // The preview may end before the first masked byte. Case evidence stays read-only.
  const lookup = open && !finding && !evidence && (hasMore || !packet.hex || packet.hex.includes('**'))
  const query = usePacketFindings(session, packet.id, hidden, lookup)
  const records = lookup && query.data?.pages[0]?.scan_status === 'stored'
    ? query.data.pages.flatMap(page => page.items) : []
  const selected = finding ?? records.find(row => row.detection_id === choice) ?? records[0]
  const picker = lookup && <>
    {records.length > 1 && <div className="chips">
      <select aria-label={t('Bulgu')} value={selected?.detection_id} onChange={event => setChoice(event.target.value)}>
        {records.map(({detection_id, finding: item}) => <option key={detection_id} value={detection_id}>
          {item.rule_id} · {item.type_label ?? sensitiveTypeName(item.type, t)} · {t('Yükte bayt {offset} · {length} bayt', {
            offset: item.match_offset, length: item.match_length,
          })}
        </option>)}
      </select>
      {query.hasNextPage && <Button disabled={query.isFetching} onClick={() => void query.fetchNextPage()}>
        {t('Daha fazla bulgu göster')}
      </Button>}
    </div>}
    {query.isError && <div role="alert">{t(query.error.message)} <Button onClick={() => void query.refetch()}>{t('Tekrar dene')}</Button></div>}
  </>
  return <section className="packet-hex" data-tour="packet-hex">
    <Button aria-haspopup="dialog" onClick={() => {setChoice(undefined); setOpen(true)}}>{t('Hex görünümü')}</Button>
    {hasMore && <div className="code-block">
      <h3>{t('Hex önizleme')} · {t('ilk {size}', {size: '1 KB'})}</h3>
      {packet.hex?.includes('**')
        ? <MaskedHex chunk={{hex: packet.hex, offset: 0, size: PREVIEW_SIZE}} center={false} matchLength={0}/>
        : <pre>{formatHex(packet.hex)}</pre>}
      <Button aria-haspopup="dialog" onClick={() => {setChoice(undefined); setOpen(true)}}>{t('Paketin tamamını göster')}</Button>
    </div>}
    {open && <PacketHexDialog key={selected?.detection_id} picker={picker} packet={packet} session={session} hidden={hidden} finding={selected} onShown={onShown}
      evidence={evidence} close={() => setOpen(false)}/>}
  </section>
}
