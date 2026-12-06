import { useEffect, useState } from 'react'
import { getAuditRecords, getSecurityPosture } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'

type AuditEntry = {
  id: number
  actor: string
  action: string
  resource_type: string
  resource_id: string | null
  result: string
  context: Record<string, unknown>
  created_at: string
}

export function SecurityPosture() {
  const [controls, setControls] = useState<Awaited<ReturnType<typeof getSecurityPosture>> | null>(null)
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    void Promise.all([getSecurityPosture(), getAuditRecords(200)])
      .then(([posture, entries]) => {
        if (active) {
          setControls(posture)
          setAudit(entries as AuditEntry[])
        }
      })
      .catch(() => { if (active) setError('Security posture or append-only audit history is unavailable.') })
    return () => { active = false }
  }, [])

  if (error && !controls) return <ErrorState message={error} />
  if (!controls) return <LoadingState />

  return <>
    <div className="page-title-row">
      <div><p className="eyebrow">ASSURANCE OVERVIEW</p><h1>Security posture and audit</h1><p className="subheading">Implementation evidence and recent local application operations.</p></div>
      <span className="severity severity-medium">Informational mapping · not a certification</span>
    </div>
    {error && <ErrorState message={error} />}
    <Panel title="Control status">
      <p className="report-copy">{controls.notice}</p>
      <div className="chart-grid">{controls.controls.map((control) => <Panel key={control.id} title={control.id.replaceAll('-', ' ')}>
        <div className={`severity severity-${control.status === 'implemented' ? 'low' : control.status === 'partial' ? 'medium' : 'high'}`}>{control.status}</div>
        <p className="report-copy">{control.description}</p>
        <small className="muted">Reference: {control.evidence} · {control.frameworks.join(', ')}</small>
      </Panel>)}</div>
    </Panel>
    <Panel title="Recent application audit records">
      {audit.length ? <div className="table-scroll"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Result</th><th>Context</th></tr></thead><tbody>
        {audit.map((entry) => <tr key={entry.id}>
          <td>{formatDate(entry.created_at)}</td><td>{entry.actor}</td><td>{entry.action.replaceAll('_', ' ')}</td>
          <td>{entry.resource_type}{entry.resource_id ? ` #${entry.resource_id}` : ''}</td><td>{entry.result}</td>
          <td><details className="event-evidence"><summary>View context</summary><pre>{JSON.stringify(entry.context, null, 2)}</pre></details></td>
        </tr>)}
      </tbody></table></div> : <EmptyState message="No security-relevant operations have been audited yet." />}
      <p className="small-note muted">The audit API provides no update or delete operation. The local database is not tamper-proof against a host administrator.</p>
    </Panel>
  </>
}
