import {lazy, Suspense, useEffect, useId, useRef, useState, type ComponentPropsWithRef, type ReactNode} from 'react'
import {CircleAlert, CircleHelp, FileQuestion, HardDrive, Laptop, Router, Smartphone, Wifi, X} from 'lucide-react'
import {clsx, type ClassValue} from 'clsx'
import {cva, type VariantProps} from 'class-variance-authority'
import {useLanguage} from './i18n'
import type {GuidePage} from './pageTours'
import {twMerge} from 'tailwind-merge'

function cn(...classes: ClassValue[]) {
  return twMerge(clsx(classes))
}

const buttonVariants = cva('btn', {
  variants: {
    variant: {primary: 'primary', secondary: 'secondary', ghost: 'ghost'},
  },
  defaultVariants: {variant: 'secondary'},
})

export function Button({className, variant, ...props}: ComponentPropsWithRef<'button'> & VariantProps<typeof buttonVariants>) {
  return <button data-slot="button" className={cn(buttonVariants({variant}), className)} {...props}/>
}

export function Fields({items}: {items: [string, ReactNode][]}) {
  const {t} = useLanguage()
  return <dl>{items.map(([key, value]) => <div key={key}><dt>{t(key)}</dt><dd>{value ?? '—'}</dd></div>)}</dl>
}

const DialogTour = lazy(() => import('./IntroTour'))

export function Dialog({title, close, children, className, dismissible = true, guide}: {
  title: string; close: () => void; children: ReactNode; className?: string; dismissible?: boolean; guide?: GuidePage;
}) {
  const {t} = useLanguage()
  const titleId = useId()
  const ref = useRef<HTMLDialogElement>(null)
  const [tour, setTour] = useState(false)
  const tourButton = useRef<HTMLButtonElement>(null)
  const closeTour = () => {
    setTour(false)
    tourButton.current?.focus()
  }
  useEffect(() => {
    const dialog = ref.current
    dialog?.showModal()
    dialog?.querySelector<HTMLElement>('[data-dialog-focus]')?.focus()
    return () => dialog?.close()
  }, [])
  function dismiss() {
    if (!dismissible) return
    ref.current?.close()
    close()
  }
  return <dialog ref={ref} className={className} aria-labelledby={titleId}
    onCancel={event => {event.preventDefault(); event.stopPropagation(); if (tour) closeTour(); else dismiss()}}
    onClick={event => {if (event.target === event.currentTarget) dismiss()}}>
    <div className="dialog-content">
      <header><h2 id={titleId}>{title}</h2><div className="dialog-header-actions">
        {guide && <Button ref={tourButton} className="icon-btn" variant="ghost" aria-label={t('Pencere turu')} title={t('Pencere turu')}
          aria-pressed={tour} onClick={() => tour ? closeTour() : setTour(true)}><CircleHelp size={17} aria-hidden="true"/></Button>}
        <Button className="icon-btn" variant="ghost" disabled={!dismissible} onClick={dismiss} aria-label={t('Kapat')}><X size={18}/></Button>
      </div></header>
      {guide && tour && <Suspense fallback={null}><DialogTour key={guide} inline admin page={guide}
        start={() => setTour(true)} close={closeTour} never={closeTour}/></Suspense>}
      {children}
    </div>
  </dialog>
}

export function Placeholder({title, message, error, children}: {title: string; message?: string; error?: boolean; children?: ReactNode}) {
  return <div className="placeholder"><div className="placeholder-icon">{error ? <CircleAlert size={24}/> : <FileQuestion size={26}/>}</div>
    <h3>{title}</h3>{message && <p>{message}</p>}{children}
  </div>
}

export function Loading() {
  const {t} = useLanguage()
  return <div className="loading" role="status" aria-label={t('Yükleniyor')}><i/><i/><i/></div>
}

export function DeviceIcon({type, size = 17}: {type?: string; size?: number}) {
  const Icon = type === 'router' ? Router : type === 'phone' ? Smartphone : type === 'iot' ? Wifi : type === 'server' ? HardDrive : Laptop
  return <Icon size={size}/>
}
