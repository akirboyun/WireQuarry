import type {Alert, AlertAction} from './api'

export const alertActionNames: Record<AlertAction, string> = {
  review: 'İncelemeye al', false_positive: 'Yanlış pozitif olarak işaretle',
  close: 'Alarmı kapat', hide: 'Alarmı gizle', reveal: 'Alarmı tekrar göster',
}

export function allowedAlertActions(alert: Pick<Alert, 'status' | 'hidden'>): AlertAction[] {
  if (alert.status === 'new' || alert.status === 'viewed') return ['review']
  if (alert.status === 'in_review') return ['false_positive', 'close']
  if (alert.status === 'closed') return [alert.hidden ? 'reveal' : 'hide']
  return []
}
