import {useRef} from 'react'
import {useInfiniteQuery} from '@tanstack/react-query'
import {useVirtualizer} from '@tanstack/react-virtual'
import {deviceOptions, devicesKey} from './api'
import {trafficDetailScope, useDetailRows} from './DetailRows'
import {useLanguage} from './i18n'
import {Button, DeviceIcon} from './ui'

export default function DeviceRail({session, hidden, filter, ready, select}: {
  session: number; hidden: boolean; filter: string; ready: boolean; select: (id: number) => void;
}) {
  const {t, number} = useLanguage()
  const {viewed} = useDetailRows(trafficDetailScope(session, 'devices'))
  const container = useRef<HTMLDivElement>(null)
  const query = useInfiniteQuery({
    queryKey: [...devicesKey(session, hidden), 'rail', filter],
    enabled: ready, initialPageParam: 1,
    queryFn: ({signal, pageParam}) => deviceOptions(session, hidden, signal, {filter, page: pageParam}),
    getNextPageParam: last => last.has_more ? last.page + 1 : undefined,
  })
  const rows = query.data?.pages.flatMap(page => page.items) ?? []
  const virtual = useVirtualizer({
    count: rows.length, getScrollElement: () => container.current, estimateSize: () => 42, overscan: 3,
    getItemKey: index => rows[index].id,
  })
  return <>
    <div className="rail-heading"><span>{t('Cihazlar')}</span><span>{number(query.data?.pages[0].total ?? 0)}</span></div>
    {rows.length > 0 ? <div className="rail-device-scroll" ref={container}>
      <div style={{height: virtual.getTotalSize(), position: 'relative'}}>
        {virtual.getVirtualItems().map(entry => {
          const device = rows[entry.index]
          return <button className="rail-device rail-virtual-device stateful-row" key={entry.key}
            data-detail={viewed?.has(device.id) || undefined} onClick={() => select(device.id)}
            style={{height: entry.size, transform: `translateY(${entry.start}px)`}}>
            <DeviceIcon type={device.device_type} size={15}/>
            <span><strong>{device.label}</strong><small>{device.address}</small></span>
            <i className={`risk-dot ${device.risk_score >= 45 ? 'high' : device.risk_score ? 'medium' : 'low'}`}/>
          </button>
        })}
      </div>
    </div> : <p className="rail-empty">{t(!ready ? 'Yakalama bekleniyor.' : query.isPending ? 'Yükleniyor…'
      : query.isError ? 'Veri alınamadı' : 'Eşleşen cihaz yok.')}</p>}
    {query.hasNextPage && <Button className="rail-more" disabled={query.isFetchingNextPage} onClick={() => {
      const next = rows.length
      void query.fetchNextPage().then(result => {
        if (result.data && result.data.pages.flatMap(page => page.items)[next]) {
          requestAnimationFrame(() => virtual.scrollToIndex(next, {align: 'start'}))
        }
      })
    }}>{t('Daha fazla cihaz')}</Button>}
  </>
}
