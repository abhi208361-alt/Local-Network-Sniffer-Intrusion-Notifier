import { useEffect, useState } from 'react'
import { ClipboardPlus, RefreshCw, ShieldAlert } from 'lucide-react'
import { addIncidentNote, associateIncidentEvent, createIncident, getEvents, getIncident, getIncidents, updateIncident, updateIncidentStatus } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { EventRecord, Incident } from '../types'

const nextStatuses: Record<string, string[]> = {
  NEW: ['OPEN', 'INVESTIGATING', 'FALSE_POSITIVE'],
  OPEN: ['INVESTIGATING', 'CONTAINMENT_RECOMMENDED', 'RESOLVED', 'FALSE_POSITIVE'],
  INVESTIGATING: ['OPEN', 'CONTAINMENT_RECOMMENDED', 'RESOLVED', 'FALSE_POSITIVE'],
  CONTAINMENT_RECOMMENDED: ['INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'],
  RESOLVED: ['CLOSED', 'INVESTIGATING'],
  CLOSED: ['OPEN'],
  FALSE_POSITIVE: ['OPEN'],
}

export function Incidents() {
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [selected, setSelected] = useState<Incident | null>(null)
  const [events, setEvents] = useState<EventRecord[]>([])
  const [statusFilter, setStatusFilter] = useState('')
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [selectedEvent, setSelectedEvent] = useState('')
  const [analyst, setAnalyst] = useState('')
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const selectedId = selected?.id

  const refresh = async () => {
    try {
      const [nextIncidents, recentEvents] = await Promise.all([
        getIncidents({ status: statusFilter || undefined, limit: 200 }),
        getEvents({ limit: 100 }),
      ])
      setIncidents(nextIncidents)
      setEvents(recentEvents)
      if (selectedId) {
        const detail = await getIncident(selectedId)
        setSelected(detail)
        setAnalyst(detail.assigned_analyst ?? '')
      } else if (nextIncidents[0]) {
        const detail = await getIncident(nextIncidents[0].id)
        setSelected(detail)
        setAnalyst(detail.assigned_analyst ?? '')
      }
      setError('')
    } catch {
      setError('Incident workspace is unavailable from the local API.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    let active = true
    const load = async () => {
      try {
        const [rows, recentEvents] = await Promise.all([
          getIncidents({ status: statusFilter || undefined, limit: 200 }),
          getEvents({ limit: 100 }),
        ])
        if (!active) return
        setIncidents(rows)
        setEvents(recentEvents)
        const first = rows[0]
        if (first) {
          const detail = await getIncident(first.id)
          if (active) {
            setSelected(detail)
            setAnalyst(detail.assigned_analyst ?? '')
          }
        } else {
          setSelected(null)
        }
        setError('')
      } catch {
        if (active) setError('Incident workspace is unavailable from the local API.')
      } finally {
        if (active) setLoading(false)
      }
    }
    void load()
    return () => { active = false }
  }, [statusFilter])

  const selectIncident = async (id: number) => {
    try {
      const detail = await getIncident(id)
      setSelected(detail)
      setAnalyst(detail.assigned_analyst ?? '')
    } catch {
      setError('Could not load incident details.')
    }
  }

  const create = async () => {
    if (!title.trim()) return
    try {
      const row = await createIncident({
        title: title.trim(),
        description,
        severity: 'medium',
        priority: 'normal',
        event_ids: selectedEvent ? [Number(selectedEvent)] : [],
      })
      setTitle('')
      setDescription('')
      setSelectedEvent('')
      setIncidents((rows) => [row, ...rows])
      setSelected(row)
      setError('')
    } catch {
      setError('Could not create incident. Verify the title and selected detection.')
    }
  }

  const changeStatus = async (status: string) => {
    if (!selected) return
    try {
      await updateIncidentStatus(selected.id, status)
      setSelected(await getIncident(selected.id))
      await refresh()
    } catch {
      setError('The requested status transition was rejected.')
    }
  }

  const saveAnalyst = async () => {
    if (!selected) return
    try {
      await updateIncident(selected.id, { assigned_analyst: analyst.trim() || undefined })
      setSelected(await getIncident(selected.id))
      setError('')
    } catch {
      setError('Could not update incident assignment.')
    }
  }

  const saveNote = async () => {
    if (!selected || !note.trim()) return
    try {
      await addIncidentNote(selected.id, note.trim())
      setNote('')
      setSelected(await getIncident(selected.id))
      setError('')
    } catch {
      setError('Could not add investigation note.')
    }
  }

  const linkEvent = async () => {
    if (!selected || !selectedEvent) return
    try {
      await associateIncidentEvent(selected.id, Number(selectedEvent))
      setSelected(await getIncident(selected.id))
      setSelectedEvent('')
      setError('')
    } catch {
      setError('Could not associate detection; it may already be linked.')
    }
  }

  if (!incidents.length && loading) return <LoadingState />

  return <>
    <div className="page-title-row">
      <div><p className="eyebrow">ANALYST WORKSPACE</p><h1>Incidents</h1><p className="subheading">Analyst-managed investigations; detections remain observations, not confirmed incidents.</p></div>
      <div className="control-row">
        <label htmlFor="incident-status">Status</label>
        <select id="incident-status" value={statusFilter} onChange={(event) => { setLoading(true); setStatusFilter(event.target.value) }}>
          <option value="">All statuses</option>
          {Object.keys(nextStatuses).map((status) => <option key={status} value={status}>{status.replaceAll('_', ' ')}</option>)}
        </select>
        <button className="button button-secondary" disabled={loading} onClick={() => { setLoading(true); void refresh() }}><RefreshCw size={14} /> Refresh</button>
      </div>
    </div>
    {error && <ErrorState message={error} />}
    <div className="chart-grid">
      <Panel title="Create investigation">
        <label className="notes-field">Incident title<input value={title} maxLength={200} onChange={(event) => setTitle(event.target.value)} placeholder="Analyst-defined investigation" /></label>
        <label className="notes-field">Description<textarea value={description} maxLength={8000} onChange={(event) => setDescription(event.target.value)} /></label>
        <label className="notes-field">Link existing detection<select value={selectedEvent} onChange={(event) => setSelectedEvent(event.target.value)}>
          <option value="">No detection selected</option>
          {events.map((event) => <option key={event.id} value={event.id}>#{event.id} · {event.severity} · {event.description.slice(0, 70)}</option>)}
        </select></label>
        <button className="button button-primary" disabled={!title.trim()} onClick={() => void create()}><ClipboardPlus size={15} /> Create incident</button>
      </Panel>
      <Panel title="Incident queue">
        {incidents.length ? <div className="table-scroll"><table><thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Updated</th></tr></thead><tbody>
          {incidents.map((incident) => <tr key={incident.id} onClick={() => void selectIncident(incident.id)} className="clickable-row">
            <td><strong>#{incident.id} {incident.title}</strong></td>
            <td><span className={`severity severity-${incident.severity}`}>{incident.severity}</span></td>
            <td>{incident.status.replaceAll('_', ' ')}</td><td>{formatDate(incident.updated_at)}</td>
          </tr>)}
        </tbody></table></div> : <EmptyState message="No investigations yet. Create an incident from a persisted observation." />}
      </Panel>
    </div>
    {selected && <Panel title={`Investigation #${selected.id}: ${selected.title}`}>
      <div className="control-row">
        <span className={`severity severity-${selected.severity}`}>{selected.severity}</span><span className="severity">{selected.priority}</span>
        <strong>{selected.status.replaceAll('_', ' ')}</strong>
        {nextStatuses[selected.status]?.map((status) => <button key={status} className="button button-secondary" onClick={() => void changeStatus(status)}>{status.replaceAll('_', ' ')}</button>)}
      </div>
      <p className="report-copy">{selected.description || 'No description supplied.'}</p>
      <div className="filter-row">
        <label>Assigned analyst<input value={analyst} maxLength={128} onChange={(event) => setAnalyst(event.target.value)} placeholder="Local analyst label" /></label>
        <button className="button button-secondary" onClick={() => void saveAnalyst()}>Save assignment</button>
      </div>
      <div className="filter-row">
        <label>Associate detection<select value={selectedEvent} onChange={(event) => setSelectedEvent(event.target.value)}>
          <option value="">Choose persisted detection</option>
          {events.filter((event) => !selected.event_ids?.includes(event.id)).map((event) => <option key={event.id} value={event.id}>#{event.id} · {event.description.slice(0, 70)}</option>)}
        </select></label>
        <button className="button button-secondary" disabled={!selectedEvent} onClick={() => void linkEvent()}>Associate</button>
      </div>
      <label className="notes-field">Investigation note<textarea value={note} maxLength={4000} onChange={(event) => setNote(event.target.value)} placeholder="Record analyst observations and rationale." /></label>
      <button className="button button-primary" disabled={!note.trim()} onClick={() => void saveNote()}>Add note</button>
      <div className="chart-grid" style={{ marginTop: 16 }}>
        <Panel title="Related detection evidence">
          {selected.detections?.length ? <div className="table-scroll"><table><thead><tr><th>Detection</th><th>Severity</th><th>Source</th><th>Evidence</th></tr></thead><tbody>
            {selected.detections.map((event) => <tr key={event.id}>
              <td><strong>{event.description}</strong><small className="cell-sub">Event #{event.id} · {formatDate(event.created_at)}</small></td>
              <td><span className={`severity severity-${event.severity}`}>{event.severity}</span></td>
              <td className="mono">{event.source_ip ?? '—'}</td>
              <td><details className="event-evidence"><summary>View evidence</summary><pre>{JSON.stringify(event.evidence_fields, null, 2)}</pre></details></td>
            </tr>)}
          </tbody></table></div> : <EmptyState message="No detection records linked." />}
        </Panel>
        <Panel title="Immutable activity timeline">
          {selected.timeline?.length ? <div className="table-scroll"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Details</th></tr></thead><tbody>
            {selected.timeline.map((entry) => <tr key={entry.id}>
              <td>{formatDate(entry.created_at)}</td><td>{entry.actor}</td><td>{entry.action.replaceAll('_', ' ')}</td>
              <td><details className="event-evidence"><summary>Details</summary><pre>{JSON.stringify(entry.details, null, 2)}</pre></details></td>
            </tr>)}
          </tbody></table></div> : <EmptyState message="No timeline entries." />}
        </Panel>
      </div>
      <Panel title="Evidence references">
        {selected.evidence?.length ? <div className="table-scroll"><table><thead><tr><th>Source</th><th>Record</th><th>Observed</th><th>Details</th></tr></thead><tbody>
          {selected.evidence.map((item) => <tr key={item.id}><td>{item.source_type}</td><td>{item.source_id ?? '—'}</td><td>{formatDate(item.observed_at)}</td><td>{item.details || 'Referenced record'}</td></tr>)}
        </tbody></table></div> : <EmptyState message="No evidence references added." />}
      </Panel>
    </Panel>}
    {!selected && !incidents.length && <Panel title="Investigation guidance"><p className="report-copy"><ShieldAlert size={15} /> Threshold events are indicators. Establish scope and supporting evidence before assigning a conclusion. This tool does not perform containment actions.</p></Panel>}
  </>
}
