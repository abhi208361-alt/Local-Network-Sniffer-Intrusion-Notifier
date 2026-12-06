import type { ReactNode } from 'react'

export function Panel({ title, action, children, className = '' }: {
  title: string
  action?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-heading">
        <h2>{title}</h2>
        {action}
      </div>
      {children}
    </section>
  )
}

export function LoadingState() {
  return <div className="state-message" role="status">Loading data from the local monitoring API…</div>
}

export function ErrorState({ message }: { message: string }) {
  return <div className="state-message error-message" role="alert">{message}</div>
}

export function EmptyState({ message }: { message: string }) {
  return <div className="state-message">{message}</div>
}
