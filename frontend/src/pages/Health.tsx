import { useEffect, useState } from 'react'
import { getCaptureStatus, getHealth } from '../api'
import { ErrorState, LoadingState, Panel } from '../components/Panel'
import type { CaptureStatus, Health as HealthInfo } from '../types'

export function Health() {
  const [health, setHealth] = useState<HealthInfo | null>(null)
  const [capture, setCapture] = useState<CaptureStatus | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    Promise.all([getHealth(), getCaptureStatus()])
      .then(([apiHealth, captureState]) => { setHealth(apiHealth); setCapture(captureState) })
      .catch(() => setError('Unable to retrieve system health from the local API.'))
  }, [])
  if (error) return <ErrorState message={error} />
  if (!health || !capture) return <LoadingState />
  return <>
    <div className="page-title-row"><div><p className="eyebrow">HOST STATUS</p><h1>System health</h1><p className="subheading">Status reported by the local backend and capture controller.</p></div></div>
    <div className="health-grid">
      <Panel title="API"><p className="health-value">{health.status}</p><p className="muted">Backend health check</p></Panel>
      <Panel title="Database"><p className="health-value">{health.database}</p><p className="muted">{health.database_size_bytes?.toLocaleString() ?? 'Unknown'} bytes</p></Panel>
      <Panel title="Capture engine"><p className="health-value">{capture.running ? 'Running' : 'Stopped'}</p><p className="muted">{capture.interface ?? 'No selected interface'}</p></Panel>
      <Panel title="Capture drops"><p className="health-value">{capture.dropped_packets}</p><p className="muted">Capture metadata queue overflow</p></Panel>
      <Panel title="Persistence queue"><p className="health-value">{health.persistence?.queue_depth ?? capture.persistence_queue_depth ?? 0}</p><p className="muted">{health.persistence?.dropped_packets ?? capture.persistence_dropped ?? 0} dropped · {health.persistence?.failed_writes ?? capture.persistence_failed_writes ?? 0} failed writes</p></Panel>
      <Panel title="Device discovery"><p className="health-value">{health.discovery?.running ? 'Running' : 'Stopped'}</p><p className="muted">{health.discovery?.dropped_observations ?? 0} dropped observations · {Object.values(health.discovery?.source_errors ?? {}).reduce((sum, count) => sum + count, 0)} source errors</p></Panel>
      {health.discovery?.last_error && <Panel title="Latest discovery error"><p className="muted">{health.discovery.last_error}</p></Panel>}
      {health.persistence?.last_error && <Panel title="Latest persistence error"><p className="muted">{health.persistence.last_error}</p></Panel>}
    </div>
  </>
}
