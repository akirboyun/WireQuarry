import {useLayoutEffect, useRef, useState, type ReactNode} from 'react'
import {createPortal} from 'react-dom'
import {CircleHelp, X} from 'lucide-react'
import {useLanguage} from './i18n'
import IntroTour from './IntroTour'
import {Button, Dialog} from './ui'

// Keep the originating table mounted, including its scroll position and keyboard focus.
export default function PacketSide({children, close}: {children: ReactNode; close: () => void}) {
  const {t} = useLanguage()
  const [tour, setTour] = useState(false)
  const panel = useRef<HTMLElement>(null)
  const trigger = useRef<HTMLElement | null>(null)
  useLayoutEffect(() => {
    trigger.current = document.activeElement as HTMLElement | null
    panel.current?.focus({preventScroll: true})
    return () => trigger.current?.focus({preventScroll: true})
  }, [])
  useLayoutEffect(() => {
    function dismiss(event: KeyboardEvent) {
      if (event.key !== 'Escape' || event.defaultPrevented || document.querySelector('dialog[open]')) return
      if (tour) setTour(false)
      else close()
    }
    function outside(event: PointerEvent) {
      if (panel.current?.contains(event.target as Node) || document.querySelector('dialog[open]')) return
      trigger.current = null
      close()
    }
    document.addEventListener('keydown', dismiss)
    document.addEventListener('pointerdown', outside)
    return () => {
      document.removeEventListener('keydown', dismiss)
      document.removeEventListener('pointerdown', outside)
    }
  }, [close, tour])
  return createPortal(<aside className="detail-panel panel packet-side" aria-label={t('Paket ayrıntısı')} ref={panel} tabIndex={-1}>
    <header><h2>{t('Paket ayrıntısı')}</h2><div className="dialog-header-actions">
      <Button variant="ghost" className="icon-btn" aria-label={t('Pencere turu')} aria-pressed={tour}
        onClick={() => setTour(!tour)}><CircleHelp size={17}/></Button>
      <Button variant="ghost" className="icon-btn" aria-label={t('Kapat')} onClick={close}><X size={18}/></Button>
    </div></header>
    <div className="detail-content">
      {tour && <IntroTour inline admin page="packet-detail" start={() => setTour(true)}
        close={() => setTour(false)} never={() => setTour(false)}/>}
      {children}
    </div>
  </aside>, document.body)
}

export function EvidenceSurface({children, side, title, guide, close}: {
  children: ReactNode; side: boolean; title: string; guide: 'flow-detail' | 'packet-detail' | 'http-detail'; close: () => void
}) {
  return side ? <PacketSide close={close}>{children}</PacketSide> :
    <Dialog title={title} className="analysis-evidence-dialog" guide={guide} close={close}>{children}</Dialog>
}
