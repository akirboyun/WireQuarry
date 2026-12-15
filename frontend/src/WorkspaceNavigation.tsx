import {Archive, Boxes, ChartNoAxesCombined, FileCode2, GitBranch, Laptop, LayoutDashboard, ListTree, Network, Radar, ShieldAlert, ShieldCheck, UserRoundCog} from 'lucide-react'
import {useLanguage} from './i18n'

export const workspacePaths = {'network-review': '#ag-incelemesi', analytics: '#analiz-calisma-alani'} as const
export type WorkspacePage = keyof typeof workspacePaths

export function workspacePageFromHash(hash: string): WorkspacePage | undefined {
  return (Object.keys(workspacePaths) as WorkspacePage[]).find(page => workspacePaths[page] === hash)
}

const groups = [
  {label: 'Genel', items: [
    {id: 'dashboard', label: 'Oturum özeti', icon: LayoutDashboard},
    {id: 'captures', label: 'Yakalamalar', icon: Archive},
  ]},
  {label: 'Trafik', items: [
    {id: 'devices', label: 'Cihazlar', icon: Laptop},
    {id: 'packets', label: 'Paket listesi', icon: Boxes},
    {id: 'flows', label: 'Akışlar', icon: GitBranch},
    {id: 'http', label: 'HTTP / HTTPS', icon: FileCode2},
    {id: 'protocol', label: 'Protokol detayı', icon: ListTree},
  ]},
  {label: 'İnceleme', items: [
    {id: 'alerts', label: 'Alarmlar', icon: ShieldAlert},
    {id: 'sensitive-data', label: 'Hassas veri bulguları', icon: ShieldCheck},
    {id: 'graph', label: 'İlişki ağı', icon: Network},
    {id: 'network-review', label: 'Ağ incelemesi', icon: Radar},
    {id: 'analytics', label: 'Analiz çalışma alanı', icon: ChartNoAxesCombined},
  ]},
  {label: 'Yönetim', items: [{id: 'administration', label: 'Yönetim paneli', icon: UserRoundCog}]},
] as const

type NavigationItem = (typeof groups)[number]['items'][number]
export type NavigationPage = NavigationItem['id']
const items = groups.flatMap<NavigationItem>(group => group.items)

export function navigationLabel(page: string) {
  return items.find(item => item.id === page)?.label ?? ''
}

export default function WorkspaceNavigation({active, admin, alarms, navigate}: {
  active: NavigationPage; admin: boolean; alarms: number; navigate: (page: NavigationPage) => void;
}) {
  const {t, number} = useLanguage()
  const visibleGroups = admin ? groups : groups.slice(0, -1)
  const visibleItems = visibleGroups.flatMap<NavigationItem>(group => group.items)
  return <nav role="tablist" aria-label={t('Analiz sekmeleri')} aria-orientation="vertical" className="workspace-nav">
    {visibleGroups.map(group => <div className="workspace-nav-group" key={group.label} role="group" aria-label={t(group.label)}>
      <div className="sidebar-caption" aria-hidden="true">{t(group.label)}</div>
      {group.items.map(({id, label, icon: Icon}) => <button id={`tab-${id}`} role="tab" aria-controls="analysis-panel"
        aria-label={t(label)}
        aria-selected={active === id} tabIndex={active === id ? 0 : -1} key={id} onClick={() => navigate(id)}
        onKeyDown={event => {
          const index = visibleItems.findIndex(item => item.id === id)
          const delta = event.key === 'ArrowDown' ? 1 : event.key === 'ArrowUp' ? -1 : 0
          if (!delta) return
          event.preventDefault()
          const next = visibleItems[(index + delta + visibleItems.length) % visibleItems.length].id
          navigate(next)
          document.getElementById(`tab-${next}`)?.focus()
        }}>
        <Icon size={17}/><span>{t(label)}</span>{id === 'alerts' && alarms > 0 && <small>{number(alarms)}</small>}
      </button>)}
    </div>)}
  </nav>
}
