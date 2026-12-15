import {createContext, useCallback, useContext, useMemo, useState, type ReactNode} from 'react'

type RowId = string | number
type History = ReadonlyMap<string, ReadonlySet<RowId>>
const DetailRows = createContext<{history: History; mark: (scope: string, id: RowId) => void} | null>(null)

export function DetailRowsProvider({children}: {children: ReactNode}) {
  const [history, setHistory] = useState<History>(() => new Map())
  const mark = useCallback((scope: string, id: RowId) => {
    setHistory(current => {
      const rows = current.get(scope)
      if (rows?.has(id)) return current
      return new Map(current).set(scope, new Set(rows).add(id))
    })
  }, [])
  const value = useMemo(() => ({history, mark}), [history, mark])
  return <DetailRows.Provider value={value}>{children}</DetailRows.Provider>
}

export const trafficDetailScope = (session: number, table: string) => `capture:${session}:${table}`

export function useDetailRows(scope: string) {
  const context = useContext(DetailRows)
  if (!context) throw new Error('DetailRowsProvider is required')
  const {history, mark} = context
  const markDetail = useCallback((id: RowId) => mark(scope, id), [mark, scope])
  return {viewed: history.get(scope), markDetail}
}
