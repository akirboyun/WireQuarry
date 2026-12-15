import {useState} from 'react'
import {useMutation, useQuery} from '@tanstack/react-query'
import {Globe2, Laptop} from 'lucide-react'
import {api, path, type DomainDevice, type Page} from './api'
import {deviceScope, type DeviceSelection} from './DeviceMultiFilter'
import {trafficDetailScope, useDetailRows} from './DetailRows'
import {useLanguage} from './i18n'
import TablePagination from './TablePagination'
import {Button, Loading, Placeholder} from './ui'

type DomainPage = Page<DomainDevice> & {indexed: boolean; index_status?: 'indexing' | 'failed' | 'ready'}

export default function DomainGraph({session, hidden, domain, devices, select, activeId}: {
  session: number; hidden: boolean; domain: string; devices: DeviceSelection; select: (id: number) => void; activeId?: number;
}) {
  const {t, number, time} = useLanguage()
  const {viewed} = useDetailRows(trafficDetailScope(session, 'devices'))
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const [clicked, setClicked] = useState<number>()
  const {deviceIds, allDevices, excludedDeviceIds} = deviceScope(devices)
  const params = {domain, include_hidden: hidden, page, page_size: size,
    device_ids: deviceIds, all_devices: allDevices, excluded_device_ids: excludedDeviceIds}
  const query = useQuery({queryKey: ['session', session, 'domain-devices', params],
    queryFn: ({signal}) => api<DomainPage>(path(session, 'domain-devices', params), {signal}),
    refetchInterval: state => state.state.data?.indexed === false && state.state.data.index_status !== 'failed' ? 1500 : false})
  const retry = useMutation({
    mutationFn: () => api<DomainPage>(path(session, 'domain-devices', {...params, retry_index: true})),
    onSettled: () => query.refetch(),
  })
  return <article className="panel domain-graph" aria-labelledby="domain-graph-title">
    <div className="dashboard-heading"><div><h1 id="domain-graph-title">{t('Alan adı ilişkileri')}</h1>
      <p>{t('Bu alan adını sorgulayan veya ona bağlanan cihazlar.')}</p></div></div>
    {query.isPending ? <Loading/> : query.error ? <Placeholder error title={t('Veri alınamadı')} message={t(query.error.message)}>
        <Button onClick={() => query.refetch()}>{t('Tekrar dene')}</Button></Placeholder>
      : query.data.index_status === 'failed' ? <Placeholder error title={t('Alan adı ilişkileri hazırlanamadı')}
          message={retry.error ? t(retry.error.message) : undefined}>
          <Button disabled={retry.isPending} onClick={() => retry.mutate()}>{t('Tekrar dene')}</Button></Placeholder>
      : !query.data.indexed ? <p role="status">{t('Alan adı ilişkileri hazırlanıyor…')}</p>
        : <>
          <div className="domain-graph-root"><Globe2 size={22}/><strong>{domain}</strong>
            <span>{t('{count} cihaz', {count: number(query.data.total ?? 0)})}</span></div>
          {query.data.items.length ? <ul className="domain-graph-branches" aria-label={t('Bağlı cihazlar')}>
            {query.data.items.map(device => <li key={device.device_id} className="stateful-row"
              data-selected={clicked === device.device_id || undefined}
              data-detail={activeId === device.device_id || viewed?.has(device.device_id) || undefined}>
              <Button onClick={() => {setClicked(device.device_id); select(device.device_id)}}>
              <Laptop size={16}/><span>{device.label}</span></Button>
              <span className="mono">{device.ip ?? device.mac}</span>
              <span>{(['HTTP', 'HTTPS', 'DNS'] as const).map(name => {
                const value = device[name === 'HTTP' ? 'http' : name === 'HTTPS' ? 'https' : 'dns']
                return value ? `${name} ${number(value)}` : null
              }).filter(Boolean).join(' · ')}</span>
              <time>{t('Son görüldü')} {time(device.last_seen)}</time>
            </li>)}
          </ul> : <Placeholder title={t('İlişkili cihaz bulunamadı.')}/>}
          <TablePagination total={query.data.total} page={page} size={size} hasMore={query.data.has_more}
            changePage={setPage} changeSize={value => {setSize(value); setPage(1)}}/>
        </>}
  </article>
}
