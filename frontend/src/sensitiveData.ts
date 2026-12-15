import {useEffect} from 'react'
import {useInfiniteQuery, useQuery, useQueryClient, type QueryClient} from '@tanstack/react-query'
import {api, path, type Page, type SensitiveRecord, type SensitiveCategory, type SensitiveReviewStatus, type SensitiveScan, type SensitiveStatistics, type Severity} from './api'

export type SensitiveFindingFilter = {dataType?: string; category?: SensitiveCategory; severity?: Severity}

export const sensitiveReviewLabels: Record<SensitiveReviewStatus, string> = {
  unreviewed: 'İncelenmedi', viewed: 'Görüldü', reviewed: 'İncelendi', false_positive: 'Yanlış pozitif',
}

export const sensitiveScanKey = (session: number) => ['session', session, 'sensitive-scan'] as const
export const sensitiveResultsKey = (session: number) => ['session', session, 'sensitive-data'] as const
export const isSensitiveScanning = (job?: SensitiveScan | null) =>
  !!job && ['queued', 'running', 'merging'].includes(job.status)

export function refreshSensitiveFindings(cache: QueryClient, session: number) {
  return Promise.all([
    cache.invalidateQueries({queryKey: sensitiveResultsKey(session)}),
    cache.invalidateQueries({queryKey: ['session', session, 'sensitive-groups']}),
    cache.invalidateQueries({queryKey: ['session', session, 'grid', 'flows']}),
    cache.invalidateQueries({queryKey: ['session', session, 'grid', 'http']}),
    cache.invalidateQueries({queryKey: ['export-preview', session]}),
    cache.invalidateQueries({queryKey: ['session', session, 'grid', 'packets']}),
    cache.invalidateQueries({queryKey: ['session', session, 'grid', 'protocol']}),
    cache.invalidateQueries({queryKey: ['session', session, 'packet-count']}),
    cache.invalidateQueries({queryKey: ['session', session, 'packet']}),
    cache.invalidateQueries({queryKey: ['session', session, 'hex']}),
  ])
}

export function useSensitiveScan(session: number, enabled = true) {
  const cache = useQueryClient()
  const query = useQuery({
    queryKey: sensitiveScanKey(session),
    enabled,
    queryFn: ({signal}) => api<SensitiveScan | null>(path(session, 'sensitive-data/scan'), {signal}),
    refetchInterval: state => isSensitiveScanning(state.state.data) ? 750 : false,
  })
  const {status, run_id: runId} = query.data ?? {}
  useEffect(() => {
    if (enabled && status === 'completed') void refreshSensitiveFindings(cache, session)
  }, [cache, session, enabled, status, runId])
  return query
}

export function useSensitiveStatistics(session: number, hidden: boolean, includeOverview = false) {
  return useQuery({
    queryKey: [...sensitiveResultsKey(session), 'statistics', hidden, includeOverview],
    queryFn: ({signal}) => api<SensitiveStatistics>(path(session, 'sensitive-data', {
      include_hidden: hidden, statistics_only: true, include_overview: includeOverview || undefined,
    }), {signal}),
  })
}

type PacketFindingsPage = Page<SensitiveRecord> & {scan_status: 'stored' | 'packet'}
export function usePacketFindings(session: number, packetId: number, hidden: boolean, enabled: boolean) {
  return useInfiniteQuery({
    queryKey: ['session', session, 'sensitive-data', packetId, hidden],
    initialPageParam: 1,
    queryFn: ({signal, pageParam}) => api<PacketFindingsPage>(path(session, 'sensitive-data', {
      packet_id: packetId, include_hidden: hidden, page: pageParam, page_size: 50,
    }), {signal}),
    getNextPageParam: last => last.has_more ? last.page + 1 : undefined,
    enabled,
  })
}
