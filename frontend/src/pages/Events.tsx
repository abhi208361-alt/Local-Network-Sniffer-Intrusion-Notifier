import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, getEvents } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { EventRecord } from '../types'

const pageSize = 100

export function Events() {
  const [events, setEvents] = useState<EventRecord[] | null>(null)
  const [error, setError] = useState('')
  const [severity, setSeverity] = useState('all')
  const [search, setSearch] = useState('')
  const [live, setLive] = useState(false)
  const [page, setPage] = useState(0)
  const [notes, setNotes] = useState<Record<number, string>>({})
  const [working, setWorking] = useState<number | null>(null)

  const load = useCallback(async () => {
    try { setEvents(await getEvents({ limit: pageSize, offset: page * pageSize })); setError('') }
    catch { setError('Cannot load security events from the local API.') }
  }, [page])

  useEffect(() => {
    let active = true
    getEvents({ limit: pageSize, offset: page * pageSize }).then((rows) => {
      if (active) { setEvents(rows); setError('') }
    }).catch(() => {
      if (active) setError('Cannot load security events from the local API.')
    })
    const timer = window.setInterval(load, 15000)
    let retryDelay = 1000
    let retryTimer = 0
    let socket: WebSocket | null = null
    const connect = () => {
      const base = new URL(import.meta.env.VITE_API_BASE_URL ?? '/api', window.location.href)
      const url = new URL('ws/alerts', base.href.endsWith('/') ? base.href : `${base.href}/`)
      url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
      socket = new WebSocket(url)
      socket.onopen = () => { retryDelay = 1000; setLive(true); void load() }
      socket.onmessage = (message) => {
        try {
          const payload = JSON.parse(message.data) as { type?: string }
          if (payload.type === 'event' || payload.type === 'event_updated') void load()
        } catch {
          setError('Received an unreadable live alert message.')
        }
      }
      socket.onclose = () => {
        setLive(false)
        if (active) {
          retryTimer = window.setTimeout(connect, retryDelay)
          retryDelay = Math.min(retryDelay * 2, 30000)
        }
      }
      socket.onerror = () => socket?.close()
    }
    connect()
    return () => {
      active = false
      window.clearInterval(timer)
      window.clearTimeout(retryTimer)
      socket?.close()
    }
  }, [load, page])

  const filtered = useMemo(() => events?.filter((event) =>
    (severity === 'all' || event.severity === severity)
    && `${event.category} ${event.description} ${event.source_ip ?? ''} ${event.evidence}`.toLowerCase().includes(search.toLowerCase()),
  ), [events, search, severity])

  const acknowledge = async (id: number) => {
    setWorking(id)
    try { await api.patch(`/events/${id}/acknowledge`); await load() }
    catch { setError('Could not acknowledge this event. Try again.') }
    finally { setWorking(null) }
  }

  const markFalsePositive = async (event: EventRecord) => {
    setWorking(event.id)
    try {
      await api.patch(`/events/${event.id}/false-positive`, {
        false_positive: !event.false_positive,
        notes: notes[event.id] ?? event.analyst_notes ?? '',
      })
      await load()
    } catch { setError('Could not update false-positive classification.') }
    finally { setWorking(null) }
  }

  const saveNotes = async (event: EventRecord) => {
    setWorking(event.id)
    try {
      await api.patch(`/events/${event.id}/notes`, { notes: notes[event.id] ?? '' })
      await load()
    } catch { setError('Could not save analyst notes.') }
    finally { setWorking(null) }
  }

  const excludeSource = async (event: EventRecord) => {
    if (!event.source_ip) return
    setWorking(event.id)
    try {
      await api.post('/detection-exclusions', {
        source_ip: event.source_ip,
        rule_id: event.rule_id,
        duration_minutes: 60,
        reason: `Temporary exclusion requested from event ${event.id}`,
      })
      setError('')
    } catch { setError('Could not create the temporary source exclusion.') }
    finally { setWorking(null) }
  }

  if (!events) return error ? <ErrorState message={error} /> : <LoadingState />
  return <>
    <div className="page-title-row"><div><p className="eyebrow">DETECTION AND RESPONSE</p><h1>Security events</h1><p className="subheading">Threshold crossings are indicators, not proof of compromise. Evidence is retained for review.</p></div><span className={`severity ${live ? 'severity-low' : 'severity-informational'}`}>{live ? 'LIVE' : 'RECONNECTING'}</span></div>
    <Panel title={`${filtered?.length ?? 0} events on this page`}>
      {error && <ErrorState message={error} />}
      <div className="filter-row">
        <label>Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="informational">Informational</option></select></label>
        <label>Search<input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Rule, IP, evidence…" /></label>
      </div>
      {filtered?.length ? <div className="table-scroll"><table>
        <thead><tr><th>Detection</th><th>Severity / risk</th><th>Source / destination</th><th>Protocol</th><th>Observed</th><th>Workflow</th></tr></thead>
        <tbody>{filtered.map((event) => <tr key={event.id}>
          <td><strong>{event.description}</strong><small className="cell-sub">{event.rule_id ?? event.category.replaceAll('_', ' ')}</small>
            <details className="event-evidence"><summary>Evidence and score explanation</summary>
              <p>{event.evidence}</p><p className="muted">Risk {event.risk_score}/100 — {event.risk_explanation || 'No score factors recorded'}</p>
              <pre>{JSON.stringify(event.evidence_fields, null, 2)}</pre>
            </details>
          </td>
          <td><span className={`severity severity-${event.severity}`}>{event.severity}</span><small className="cell-sub">{event.risk_score}/100</small></td>
          <td className="mono">{event.source_ip ?? '—'}<small className="cell-sub">{event.destination_ip ?? ''}</small></td>
          <td>{event.protocol ?? '—'}</td>
          <td>{formatDate(event.created_at)}</td>
          <td><span>{event.false_positive ? 'False positive' : event.acknowledged ? 'Acknowledged' : 'Open'}</span>
            <div className="event-actions">
              {!event.acknowledged && <button className="button button-secondary" disabled={working === event.id} onClick={() => void acknowledge(event.id)}>Acknowledge</button>}
              <button className="button button-secondary" disabled={working === event.id} onClick={() => void markFalsePositive(event)}>{event.false_positive ? 'Undo false positive' : 'False positive'}</button>
              {event.source_ip && <button className="button button-secondary" disabled={working === event.id} onClick={() => void excludeSource(event)}>Exclude 1h</button>}
              <label className="event-notes"><span className="sr-only">Analyst notes</span><input value={notes[event.id] ?? event.analyst_notes ?? ''} maxLength={4000} onChange={(change) => setNotes((current) => ({ ...current, [event.id]: change.target.value }))} placeholder="Analyst note" /></label>
              <button className="button button-secondary" disabled={working === event.id} onClick={() => void saveNotes(event)}>Save note</button>
            </div>
          </td>
        </tr>)}</tbody>
      </table></div> : <EmptyState message="No events match these filters." />}
      <div className="button-row pagination">
        <button className="button button-secondary" disabled={page === 0} onClick={() => setPage((value) => Math.max(0, value - 1))}>Previous</button>
        <span className="muted">Page {page + 1}</span>
        <button className="button button-secondary" disabled={events.length < pageSize} onClick={() => setPage((value) => value + 1)}>Next</button>
      </div>
    </Panel>
  </>
}
