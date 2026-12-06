import { useCallback, useEffect, useRef, useState } from 'react'
import { Activity, AlertTriangle, Boxes, CircleCheck, Database, Radio, Shield, ShieldAlert, Signal, Siren } from 'lucide-react'
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts'
import { getSocSummary, getTrafficAnalytics } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { EventRecord, SocSummary, TrafficAnalytics } from '../types'

const ranges = [
  { label: '15 minutes', minutes: 15 },
  { label: '1 hour', minutes: 60 },
  { label: '6 hours', minutes: 360 },
  { label: '24 hours', minutes: 1440 },
  { label: '7 days', minutes: 10080 },
]

type LiveMessage = { type: string; event?: EventRecord }

function websocketUrl() {
  const configured = import.meta.env.VITE_API_BASE_URL ?? '/api'
  const base = new URL(configured, window.location.href)
  base.protocol = base.protocol === 'https:' ? 'wss:' : 'ws:'
  base.pathname = `${base.pathname.replace(/\/$/, '')}/ws/alerts`
  return base.toString()
}

export function Dashboard() {
  const [minutes, setMinutes] = useState(1440)
  const [summary, setSummary] = useState<SocSummary | null>(null)
  const [traffic, setTraffic] = useState<TrafficAnalytics | null>(null)
  const [error, setError] = useState('')
  const [socketStatus, setSocketStatus] = useState<'connecting' | 'connected' | 'reconnecting' | 'offline'>('connecting')
  const [liveEvents, setLiveEvents] = useState<EventRecord[]>([])
  const seenIds = useRef(new Set<number>())

  const refresh = useCallback(async () => {
    try {
      const [nextSummary, nextTraffic] = await Promise.all([
        getSocSummary(minutes),
        getTrafficAnalytics(minutes, minutes >= 1440 ? 60 : minutes >= 360 ? 15 : 5),
      ])
      setSummary(nextSummary)
      setTraffic(nextTraffic)
      setError('')
    } catch {
      setError('Cannot reach the local SOC API. Start the backend and try again.')
    }
  }, [minutes])

  useEffect(() => {
    let active = true
    const load = async () => {
      try {
        const [nextSummary, nextTraffic] = await Promise.all([
          getSocSummary(minutes),
          getTrafficAnalytics(minutes, minutes >= 1440 ? 60 : minutes >= 360 ? 15 : 5),
        ])
        if (active) {
          setSummary(nextSummary)
          setTraffic(nextTraffic)
          setError('')
        }
      } catch {
        if (active) setError('Cannot reach the local SOC API. Start the backend and try again.')
      }
    }
    void load()
    const timer = window.setInterval(() => { void load() }, 15000)
    return () => {
      active = false
      window.clearInterval(timer)
    }
  }, [minutes])

  useEffect(() => {
    let active = true
    let socket: WebSocket | null = null
    let reconnectTimer = 0
    let retry = 0
    const connect = () => {
      if (!active) return
      socket = new WebSocket(websocketUrl())
      socket.onopen = () => {
        retry = 0
        setSocketStatus('connected')
      }
      socket.onmessage = (message) => {
        try {
          const item = JSON.parse(String(message.data)) as LiveMessage
          if (!item.event || !Number.isInteger(item.event.id)) return
          const current = item.event
          if (!seenIds.current.has(current.id)) {
            seenIds.current.add(current.id)
            if (seenIds.current.size > 200) {
              const oldest = seenIds.current.values().next().value
              if (oldest !== undefined) seenIds.current.delete(oldest)
            }
          }
          setLiveEvents((events) => [
            current,
            ...events.filter((event) => event.id !== current.id),
          ].slice(0, 50))
        } catch {
          setSocketStatus('offline')
        }
      }
      socket.onerror = () => setSocketStatus('offline')
      socket.onclose = () => {
        if (!active) return
        retry += 1
        setSocketStatus('reconnecting')
        reconnectTimer = window.setTimeout(connect, Math.min(30000, 1000 * (2 ** Math.min(retry, 5))))
      }
    }
    connect()
    return () => {
      active = false
      window.clearTimeout(reconnectTimer)
      socket?.close()
    }
  }, [])

  if (error && !summary) return <ErrorState message={error} />
  if (!summary || !traffic) return <LoadingState />

  const kpis = summary.kpis
  const cards = [
    { label: 'Observed events', value: kpis.observed_events, icon: Activity },
    { label: 'Active detections', value: kpis.active_detections, icon: AlertTriangle },
    { label: 'Critical detections', value: kpis.critical_detections, icon: Siren },
    { label: 'High detections', value: kpis.high_detections, icon: ShieldAlert },
    { label: 'Observed devices', value: kpis.observed_devices, icon: Boxes },
    { label: 'New devices', value: kpis.new_devices, icon: Signal },
    { label: 'Trusted devices', value: kpis.trusted_devices, icon: CircleCheck },
    { label: 'Unclassified devices', value: kpis.unclassified_devices, icon: Shield },
    { label: 'Enabled rules', value: kpis.enabled_rules, icon: ShieldAlert },
    { label: 'Traffic volume', value: `${kpis.traffic_packets.toLocaleString()} pkts`, icon: Radio, note: `${kpis.traffic_bytes.toLocaleString()} bytes` },
    { label: 'Persistence queue', value: `${summary.persistence.queue_depth}/${summary.persistence.queue_capacity}`, icon: Database, note: `${summary.persistence.failed_writes} failed writes` },
    { label: 'Capture engine', value: summary.capture.running ? 'Running' : 'Stopped', icon: Radio, note: summary.capture.interface ?? 'No interface selected' },
  ]
  const timeline = traffic.timeline.map((point) => ({
    ...point,
    time: new Date(point.timestamp.replace(' ', 'T') + (point.timestamp.endsWith('Z') ? '' : 'Z')).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
  }))

  return (
    <>
      <div className="page-title-row">
        <div><p className="eyebrow">SECURITY OPERATIONS</p><h1>SOC overview</h1><p className="subheading">Database-backed network observations and evidence-based detections.</p></div>
        <div className="control-row">
          <label htmlFor="soc-range">Time range</label>
          <select id="soc-range" value={minutes} onChange={(event) => setMinutes(Number(event.target.value))}>
            {ranges.map((range) => <option key={range.minutes} value={range.minutes}>{range.label}</option>)}
          </select>
          <button className="button button-secondary" onClick={() => void refresh()}>Refresh</button>
        </div>
      </div>
      {error && <ErrorState message={error} />}
      <div className="page-title-row">
        <div className="api-indicator"><span className={`status-dot ${summary.capture.running ? '' : 'offline'}`} /> Capture {summary.capture.running ? 'active' : 'stopped'}</div>
        <div className="api-indicator"><span className={`status-dot ${socketStatus === 'connected' ? '' : 'offline'}`} /> Alerts {socketStatus}</div>
      </div>
      <div className="metric-grid">
        {cards.map(({ label, value, icon: Icon, note }) => (
          <div className="metric-card" key={label}>
            <div className="metric-top"><span>{label}</span><Icon size={18} /></div>
            <strong>{typeof value === 'number' ? value.toLocaleString() : value}</strong>
            <small>{note ?? `Window: ${ranges.find((item) => item.minutes === minutes)?.label ?? 'selected range'}`}</small>
          </div>
        ))}
      </div>
      <div className="chart-grid">
        <Panel title="Observed traffic over time" className="chart-panel">
          {timeline.length ? <ResponsiveContainer width="100%" height={250}>
            <LineChart data={timeline}>
              <CartesianGrid stroke="#202b34" strokeDasharray="3 3" />
              <XAxis dataKey="time" tick={{ fill: '#82919d', fontSize: 11 }} minTickGap={30} />
              <YAxis allowDecimals={false} tick={{ fill: '#82919d', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: '#111a20', border: '1px solid #29363e', borderRadius: 8 }} />
              <Line type="monotone" dataKey="packets" stroke="#36d399" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer> : <EmptyState message="No packet metadata in this period. Start an authorized capture to populate analytics." />}
        </Panel>
        <Panel title="Protocol distribution" className="chart-panel">
          {traffic.protocols.length ? <ResponsiveContainer width="100%" height={250}>
            <BarChart data={traffic.protocols}>
              <CartesianGrid stroke="#202b34" strokeDasharray="3 3" />
              <XAxis dataKey="protocol" tick={{ fill: '#82919d', fontSize: 11 }} />
              <YAxis allowDecimals={false} tick={{ fill: '#82919d', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: '#111a20', border: '1px solid #29363e', borderRadius: 8 }} />
              <Bar dataKey="packets" fill="#36d399" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer> : <EmptyState message="No protocol observations are available." />}
        </Panel>
      </div>
      <div className="chart-grid">
        <Panel title="Top observed sources">
          {traffic.top_sources.length ? <div className="table-scroll"><table><thead><tr><th>Source IP</th><th>Packets</th><th>Bytes</th></tr></thead><tbody>
            {traffic.top_sources.map((source) => <tr key={source.ip}><td className="mono">{source.ip}</td><td>{source.packets}</td><td>{source.bytes.toLocaleString()}</td></tr>)}
          </tbody></table></div> : <EmptyState message="No sources observed in this period." />}
        </Panel>
        <Panel title="Severity distribution">
          {summary.severity_distribution.length ? <div className="table-scroll"><table><thead><tr><th>Severity</th><th>Detections</th></tr></thead><tbody>
            {summary.severity_distribution.map((item) => <tr key={item.severity}><td><span className={`severity severity-${item.severity}`}>{item.severity}</span></td><td>{item.count}</td></tr>)}
          </tbody></table></div> : <EmptyState message="No detections in this period." />}
        </Panel>
      </div>
      <Panel title="Live detection and device event stream">
        {socketStatus !== 'connected' && <p className="small-note muted">WebSocket is {socketStatus}; persisted events remain available through refresh.</p>}
        {liveEvents.length ? <div className="table-scroll"><table><thead><tr><th>Event</th><th>Severity</th><th>Source</th><th>Observed</th></tr></thead><tbody>
          {liveEvents.slice(0, 10).map((event) => <tr key={event.id}>
            <td><strong>{event.description}</strong><small className="cell-sub">{event.category.replaceAll('_', ' ')}</small></td>
            <td><span className={`severity severity-${event.severity}`}>{event.severity}</span></td>
            <td className="mono">{event.source_ip ?? '—'}</td><td>{formatDate(event.created_at)}</td>
          </tr>)}
        </tbody></table></div> : <EmptyState message="No real-time detection or device events have arrived in this session." />}
      </Panel>
      <Panel title="Latest persisted events">
        {summary.recent_events.length ? <div className="table-scroll"><table><thead><tr><th>Event</th><th>Severity</th><th>Source</th><th>Observed</th><th>Status</th></tr></thead><tbody>
          {summary.recent_events.slice(0, 8).map((event) => <tr key={event.id}>
            <td><strong>{event.description}</strong><small className="cell-sub">{event.category.replaceAll('_', ' ')}</small></td>
            <td><span className={`severity severity-${event.severity}`}>{event.severity}</span></td>
            <td className="mono">{event.source_ip ?? '—'}</td>
            <td>{formatDate(event.created_at)}</td>
            <td>{event.acknowledged ? 'Acknowledged' : 'Open'}</td>
          </tr>)}
        </tbody></table></div> : <EmptyState message="No security events have been recorded." />}
      </Panel>
    </>
  )
}
