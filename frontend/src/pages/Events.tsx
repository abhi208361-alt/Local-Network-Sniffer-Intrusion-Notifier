import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, getEvents } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { EventRecord } from '../types'

export function Events() {
  const [events, setEvents] = useState<EventRecord[] | null>(null)
  const [error, setError] = useState('')
  const [severity, setSeverity] = useState('all')
  const [search, setSearch] = useState('')
  const [live, setLive] = useState(false)
  const load = useCallback(async () => {
    try { setEvents(await getEvents()); setError('') }
    catch { setError('Cannot load security events from the local API.') }
  }, [])
  useEffect(() => {
    getEvents().then((rows) => { setEvents(rows); setError('') })
      .catch(() => setError('Cannot load security events from the local API.'))
    const timer = window.setInterval(load, 8000)
    let active = true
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
  }, [load])
  const filtered = useMemo(() => events?.filter((event) =>
    (severity === 'all' || event.severity === severity)
    && `${event.category} ${event.description} ${event.source_ip ?? ''} ${event.evidence}`.toLowerCase().includes(search.toLowerCase()),
  ), [events, search, severity])
  const acknowledge = async (id: number) => {
    try { await api.patch(`/events/${id}/acknowledge`); await load() }
    catch { setError('Could not acknowledge this event. Try again.') }
  }
  if (!events) return error ? <ErrorState message={error} /> : <LoadingState />
  return <>
    <div className="page-title-row"><div><p className="eyebrow">DETECTION AND RESPONSE</p><h1>Security events</h1><p className="subheading">Rule-based observations are indicators, not proof of malicious intent.</p></div><span className={`severity ${live ? 'severity-low' : 'severity-informational'}`}>{live ? 'LIVE' : 'RECONNECTING'}</span></div>
    <Panel title={`${filtered?.length ?? 0} events`}>
      {error && <ErrorState message={error} />}
      <div className="filter-row"><label>Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="informational">Informational</option></select></label><label>Search<input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Category, IP, evidence…" /></label></div>
      {filtered?.length ? <div className="table-scroll"><table>
        <thead><tr><th>Event</th><th>Severity</th><th>Source</th><th>Evidence</th><th>Time</th><th>Status</th><th /></tr></thead>
        <tbody>{filtered.map((event) => <tr key={event.id}><td><strong>{event.description}</strong><small className="cell-sub">{event.category.replaceAll('_', ' ')}</small></td><td><span className={`severity severity-${event.severity}`}>{event.severity}</span></td><td className="mono">{event.source_ip ?? '—'}</td><td>{event.evidence || '—'}</td><td>{formatDate(event.created_at)}</td><td>{event.acknowledged ? 'Acknowledged' : 'Open'}</td><td>{!event.acknowledged && <button className="button button-secondary" onClick={() => void acknowledge(event.id)}>Acknowledge</button>}</td></tr>)}</tbody>
      </table></div> : <EmptyState message="No events match these filters." />}
    </Panel>
  </>
}
