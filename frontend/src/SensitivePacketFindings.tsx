import {useState} from 'react'
import {sensitiveReviewLabels, usePacketFindings} from './sensitiveData'
import {ShieldAlert} from 'lucide-react'
import {type Packet, type SensitiveRecord} from './api'
import {maskedFindingValue, sensitiveCategoryNames, sensitiveTypeName} from './format'
import {useLanguage} from './i18n'
import {PacketHexDialog} from './PacketHex'
import {Risk} from './TrafficTable'
import {Button, Dialog, Loading} from './ui'

type PacketFindingsProps = {
  session: number; packet: Packet; hidden: boolean; onHexShown?: (record: SensitiveRecord) => void;
}

export default function SensitivePacketFindings(props: PacketFindingsProps) {
  const {t} = useLanguage()
  const [open, setOpen] = useState(false)
  return <>
    <Button type="button" aria-haspopup="dialog" onClick={() => setOpen(true)}>
      <ShieldAlert size={15}/>{t('Hassas veri bulguları')}
    </Button>
    <PacketFindingsDialog {...props} open={open} close={() => setOpen(false)}/>
  </>
}

export function PacketFindingsDialog({session, packet, hidden, onHexShown, open = true, close}: PacketFindingsProps & {
  open?: boolean; close: () => void;
}) {
  const {t, number} = useLanguage()
  const [selected, setSelected] = useState<SensitiveRecord>()
  const [viewed, setViewed] = useState<Set<string>>(() => new Set())
  const title = t('Hassas veri bulguları')
  const query = usePacketFindings(session, packet.id, hidden, open)
  const records = new Map(query.data?.pages.flatMap(page => page.items.map(item => [item.detection_id, item] as const)))
  return <>
    {open && <Dialog title={title} guide="packet-findings" close={close}>
      {query.isPending ? <Loading/> : records.size ?
        <ul className="sensitive-findings">{Array.from(records.values(), item => {
          const {detection_id, finding} = item
          const type = finding.type_label ?? sensitiveTypeName(finding.type, t)
          return <li key={detection_id} className="stateful-row" data-detail={item.review_status === 'viewed' || viewed.has(detection_id) || undefined}>
            <div className="chips">
              <Risk level={finding.severity}/><span>{t(sensitiveReviewLabels[item.review_status])}</span><strong>{finding.rule_id} · {t(sensitiveCategoryNames[finding.category])}</strong>
            </div>
            <div className="chips">
              <span>{type}</span><button type="button" className="masked-finding-action" aria-haspopup="dialog"
                aria-label={t('{type} bulgusunu HEX görünümünde aç', {type})} onClick={() => setSelected(item)}>
                <code>{maskedFindingValue(finding)}</code>
              </button>
            </div>
            <small className="muted">{t('Yükte bayt {offset} · {length} bayt', {
              offset: number(finding.match_offset), length: number(finding.match_length),
            })}{finding.duplicate ? ' · ' + t('Tekrarlanan bulgu') : ''}</small>
          </li>
        })}</ul> : !query.error && <p className="muted">{t('Hassas veri bulgusu bulunamadı.')}</p>}
      {query.error && <p role="alert">{t(query.error.message)}</p>}
      {query.hasNextPage ? <Button type="button" disabled={query.isFetching} onClick={() => void query.fetchNextPage()}>
        {t(query.isFetchNextPageError ? 'Tekrar dene' : 'Daha fazla bulgu göster')}</Button> :
        query.error && <Button type="button" disabled={query.isFetching} onClick={() => void query.refetch()}>{t('Tekrar dene')}</Button>}
    </Dialog>}
    {selected && <PacketHexDialog key={selected.detection_id} packet={packet} session={session} hidden={hidden}
      finding={selected} storedFinding={query.data?.pages[0]?.scan_status === 'stored'} close={() => setSelected(undefined)}
      onShown={record => {
        setViewed(current => new Set([...current, record.detection_id]))
        onHexShown?.(record)
      }}/>}
  </>
}
