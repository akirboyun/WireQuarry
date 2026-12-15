import {useEffect, useLayoutEffect, useRef, useState} from 'react'
import {ChevronLeft, ChevronRight, Compass, X} from 'lucide-react'
import {useLanguage} from './i18n'
import {pageTours, type GuidePage} from './pageTours'
import {Button} from './ui'

type TourPlacement = {
  anchor?: {top: number; left: number; width: number; height: number};
  top: number; left: number;
}

const edge = 12

function visibleTarget(main: HTMLElement | null, selector?: string) {
  if (!selector) return null
  if (selector.startsWith('.rail-tabs') && window.matchMedia('(max-width: 860px)').matches) {
    return document.querySelector<HTMLElement>('.menu-button')
  }
  const global = selector.startsWith('.session-toolbar ') || selector.startsWith('.rail-tabs') ||
    selector === '.session-control' || selector === '#tab-captures'
  const root = global ? document : main
  const targets = root?.querySelectorAll<HTMLElement>(selector) ?? []
  return Array.from(targets).find(target => target.getClientRects().length > 0 &&
    getComputedStyle(target).visibility === 'visible') ?? null
}

function useTourPlacement(selector: string | undefined, stepIndex: number, welcome: boolean, inline: boolean) {
  const panel = useRef<HTMLElement>(null)
  const [placement, setPlacement] = useState<TourPlacement>()
  useLayoutEffect(() => {
    const tour = panel.current
    if (!tour || inline) return
    const main = document.querySelector<HTMLElement>('.content-shell') ?? document.getElementById('analysis-panel')
    const observer = new ResizeObserver(schedule)
    observer.observe(tour)
    if (main) observer.observe(main)
    let lastTarget: HTMLElement | null = null
    let frame = 0
    function update() {
      const target = welcome ? document.getElementById('workspace-tour-start') : visibleTarget(main, selector)
      if (target !== lastTarget) {
        if (lastTarget) observer.unobserve(lastTarget)
        if (target) {
          if (!welcome) target.scrollIntoView({block: 'center', inline: 'nearest'})
          observer.observe(target)
        }
        lastTarget = target
      }
      const width = window.innerWidth
      const height = window.innerHeight
      const box = tour!.getBoundingClientRect()
      const rect = target?.getBoundingClientRect()
      if (!rect || rect.bottom <= 0 || rect.top >= height || rect.right <= 0 || rect.left >= width) {
        setPlacement({left: Math.max(edge, (width - box.width) / 2), top: Math.max(edge, (height - box.height) / 2)})
        return
      }
      const anchorLeft = Math.max(0, rect.left - 4)
      const anchorTop = Math.max(0, rect.top - 4)
      const anchor = {left: anchorLeft, top: anchorTop,
        width: Math.min(width, rect.right + 4) - anchorLeft,
        height: Math.min(height, rect.bottom + 4) - anchorTop}
      const fitsRight = rect.right + box.width + 2 * edge <= width
      const fitsLeft = rect.left - box.width >= 2 * edge
      const fitsBelow = rect.bottom + box.height + 2 * edge <= height
      const fitsAbove = rect.top - box.height >= 2 * edge
      const side = !welcome && (fitsRight || fitsLeft)
      const left = side ? (fitsRight ? rect.right + edge : rect.left - box.width - edge) :
        Math.min(rect.left, width - box.width - edge)
      const top = side ? Math.min(rect.top, height - box.height - edge) :
        fitsBelow ? rect.bottom + edge : fitsAbove ? rect.top - box.height - edge : height - box.height - edge
      setPlacement({anchor, top: Math.max(edge, top), left: Math.max(edge, left)})
    }
    function schedule() {
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(update)
    }
    const content = new MutationObserver(schedule)
    if (main) content.observe(main, {childList: true, subtree: true, attributes: true, attributeFilter: ['hidden']})
    window.addEventListener('resize', schedule)
    window.addEventListener('scroll', schedule, true)
    update()
    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
      content.disconnect()
      window.removeEventListener('resize', schedule)
      window.removeEventListener('scroll', schedule, true)
    }
  }, [selector, stepIndex, welcome, inline])
  return {panel, placement}
}

type Props = {page?: GuidePage; admin: boolean; start: () => void; close: () => void; never: () => void; inline?: boolean}

export default function IntroTour({page, admin, start, close, never, inline = false}: Props) {
  const {t, number, language} = useLanguage()
  const [index, setIndex] = useState(0)
  const guide = page ? pageTours[page] : undefined
  const steps = guide?.steps.filter(step => admin || !step.adminOnly) ?? []
  const current = steps[index]
  const last = index === steps.length - 1
  const translation = language === 'en' ? 1 : 0
  const label = guide?.title[translation] ?? t('İlk kullanım turu')
  const {panel, placement} = useTourPlacement(current?.target, index, !guide, inline)
  useEffect(() => {
    if (!inline || !current) return
    const dialog = panel.current?.closest<HTMLElement>('dialog, .account-form, .packet-side') ?? null
    let target: HTMLElement | null = null
    const select = () => {
      const candidate = visibleTarget(dialog, current.target)
      if (candidate === target) return
      target?.classList.remove('tour-inline-highlight')
      target = candidate
      target?.classList.add('tour-inline-highlight')
      target?.scrollIntoView({block: 'nearest', inline: 'nearest'})
    }
    select()
    const observer = new MutationObserver(select)
    if (dialog) observer.observe(dialog, {childList: true, subtree: true})
    return () => {
      observer.disconnect()
      target?.classList.remove('tour-inline-highlight')
    }
  }, [current, inline, panel])
  const next = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    const frame = requestAnimationFrame(() => next.current?.focus({preventScroll: true}))
    return () => cancelAnimationFrame(frame)
  }, [])
  const forward = guide ? (last ? close : () => setIndex(index + 1)) : start
  return <>
    {placement?.anchor && <div className="tour-spotlight" style={placement.anchor} aria-hidden="true"/>}
    <section ref={panel} className={inline ? 'panel intro-tour intro-tour-inline' : 'panel intro-tour'} aria-label={label} style={inline ? undefined : {
      top: placement?.top, left: placement?.left, visibility: placement ? 'visible' : 'hidden',
    }} onKeyDown={event => {
      if (event.key === 'Escape') close()
      else if (event.key === 'ArrowRight') forward()
      else if (event.key === 'ArrowLeft' && index > 0) setIndex(index - 1)
      else return
      event.preventDefault()
      event.stopPropagation()
    }}>
      <header className="tour-heading">
        <span className="intro-tour-icon" aria-hidden="true"><Compass size={20}/></span>
        <span>{label}</span>
        <Button type="button" variant="ghost" className="icon-btn" aria-label={t('Turu kapat')} onClick={close}><X size={17}/></Button>
      </header>
      <div className="tour-copy" aria-live="polite">
        {current ? <>
          <h2>{current.title[translation]}</h2><p>{current.text[translation]}</p>
          {placement && !placement.anchor && <small className="muted">{t('Bu alan şu an ekranda görünmüyor.')}</small>}
        </> : <>
          <h2>{t('WireQuarry’yi keşfedin')}</h2>
          <p>{t('Her sayfanın kendi turu var. Şu an açık olan sayfanın turunu başlatabilir veya üst çubuktaki pusuladan daha sonra açabilirsiniz.')}</p>
        </>}
      </div>
      {guide && <progress aria-label={t('Tur ilerlemesi')} max={steps.length} value={index + 1}/>}
      <footer className="tour-actions">
        {guide ? <>
          <Button type="button" disabled={index === 0} onClick={() => setIndex(index - 1)}><ChevronLeft size={15}/>{t('Önceki adım')}</Button>
          <span className="tour-step-count">{number(index + 1)}/{number(steps.length)}</span>
        </> : <Button type="button" variant="ghost" onClick={never}>{t('Tekrar gösterme')}</Button>}
        <Button type="button" ref={next} variant="primary" onClick={forward}>
          {t(guide ? last ? 'Turu bitir' : 'Sonraki adım' : 'Turu başlat')}<ChevronRight size={15}/>
        </Button>
      </footer>
    </section>
  </>
}
