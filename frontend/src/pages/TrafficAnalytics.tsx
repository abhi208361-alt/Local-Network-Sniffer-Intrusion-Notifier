import { useEffect, useState } from 'react'
import { Activity, RefreshCw } from 'lucide-react'
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts'
import { getBehaviorProfiles, getTrafficAnalytics } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { BehaviorProfile, TrafficAnalytics } from '../types'

const ranges = [
  { label: '15 minutes', minutes: 15, hours: 1 },
  { label: '1 hour', minutes: 60, hours: 1 },
  { label: '6 hours', minutes: 360, hours: 6 },
  { label: '24 hours', minutes: 1440, hours: 24 },
  { label: '7 days', minutes: 10080, hours: 168 },
]

export function TrafficAnalyticsPage() {
  const [minutes, setMinutes] = useState(60)
  const [traffic, setTraffic] = useState<TrafficAnalytics | null>(null)
  const [profiles, setProfiles] = useState<BehaviorProfile[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  const refresh = async () => {
    try {
      const range = ranges.find((item) => item.minutes === minutes) ?? ranges[1]
      const [nextTraffic, nextProfiles] = await Promise.all([
        getTrafficAnalytics(minutes, minutes >= 1440 ? 60 : minutes >= 360 ? 15 : 5),
        getBehaviorProfiles(range.hours),
      ])
      setTraffic(nextTraffic)
      setProfiles(nextProfiles)
      setError('')
    } catch {
      setError('Traffic analytics are unavailable. Confirm that the local API and database are healthy.')
    }
  }

  useEffect(() => {
    let active = true
    const range = ranges.find((item) => item.minutes === minutes) ?? ranges[1]
    void Promise.all([
      getTrafficAnalytics(minutes, minutes >= 1440 ? 60 : minutes >= 360 ? 15 : 5),
      getBehaviorProfiles(range.hours),
    ]).then(([nextTraffic, nextProfiles]) => {
      if (active) {
        setTraffic(nextTraffic)
        setProfiles(nextProfiles)
        setError('')
      }
    }).catch(() => {
      if (active) setError('Traffic analytics are unavailable. Confirm that the local API and database are healthy.')
    }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [minutes])
  if (!traffic && loading) return <LoadingState />

  const timeline = traffic?.timeline.map((item) => ({
    ...item,
    time: new Date(item.timestamp.replace(' ', 'T') + 'Z').toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
  })) ?? []
  const rangeLabel = ranges.find((item) => item.minutes === minutes)?.label

  return <>
    <div className="page-title-row">
      <div><p className="eyebrow">PASSIVE NETWORK INTELLIGENCE</p><h1>Traffic analytics</h1><p className="subheading">Aggregations and address-based profiles from persisted packet metadata.</p></div>
      <div className="control-row">
        <label htmlFor="traffic-range">Time range</label>
        <select id="traffic-range" value={minutes} onChange={(event) => { setLoading(true); setMinutes(Number(event.target.value)) }}>
          {ranges.map((range) => <option key={range.minutes} value={range.minutes}>{range.label}</option>)}
        </select>
        <button className="button button-secondary" disabled={loading} onClick={() => { setLoading(true); void refresh().finally(() => setLoading(false)) }}><RefreshCw size={14} /> Refresh</button>
      </div>
    </div>
    {error && <ErrorState message={error} />}
    {traffic && <>
      <div className="metric-grid">
        <Metric label="Observed packets" value={traffic.total_packets.toLocaleString()} />
        <Metric label="Observed bytes" value={traffic.total_bytes.toLocaleString()} />
        <Metric label="Protocols" value={traffic.protocols.length.toLocaleString()} />
        <Metric label="Source addresses" value={traffic.top_sources.length.toLocaleString()} />
      </div>
      <div className="chart-grid">
        <Panel title={`Traffic timeline — ${rangeLabel}`} className="chart-panel">
          {timeline.length ? <ResponsiveContainer width="100%" height={260}><LineChart data={timeline}>
            <CartesianGrid stroke="#202b34" strokeDasharray="3 3" />
            <XAxis dataKey="time" tick={{ fill: '#82919d', fontSize: 11 }} minTickGap={30} />
            <YAxis allowDecimals={false} tick={{ fill: '#82919d', fontSize: 11 }} />
            <Tooltip contentStyle={{ background: '#111a20', border: '1px solid #29363e' }} />
            <Line type="monotone" dataKey="packets" stroke="#36d399" strokeWidth={2} dot={false} />
          </LineChart></ResponsiveContainer> : <EmptyState message="No packet metadata was recorded in the selected window." />}
        </Panel>
        <Panel title="Protocol packet and byte distribution" className="chart-panel">
          {traffic.protocols.length ? <ResponsiveContainer width="100%" height={260}><BarChart data={traffic.protocols}>
            <CartesianGrid stroke="#202b34" strokeDasharray="3 3" />
            <XAxis dataKey="protocol" tick={{ fill: '#82919d', fontSize: 11 }} />
            <YAxis allowDecimals={false} tick={{ fill: '#82919d', fontSize: 11 }} />
            <Tooltip contentStyle={{ background: '#111a20', border: '1px solid #29363e' }} />
            <Bar dataKey="packets" fill="#36d399" radius={[4, 4, 0, 0]} />
          </BarChart></ResponsiveContainer> : <EmptyState message="No protocol data is available." />}
        </Panel>
      </div>
      <div className="chart-grid">
        <Panel title="Top destinations">
          {traffic.top_destinations.length ? <DataTable headers={['Destination IP', 'Packets', 'Bytes']} rows={traffic.top_destinations.map((row) => [row.ip, row.packets.toLocaleString(), row.bytes.toLocaleString()])} /> : <EmptyState message="No destination addresses observed." />}
        </Panel>
        <Panel title="Interface traffic">
          {traffic.interfaces.length ? <DataTable headers={['Interface', 'Packets', 'Bytes']} rows={traffic.interfaces.map((row) => [row.interface, row.packets.toLocaleString(), row.bytes.toLocaleString()])} /> : <EmptyState message="No interface metadata was recorded." />}
        </Panel>
      </div>
      <Panel title="Observed source behavior profiles">
        <p className="small-note muted">Profiles aggregate passive source-address metadata. They are not user identities, and the anomaly indicators below are not compromise verdicts.</p>
        {profiles.length ? <div className="table-scroll"><table><thead><tr><th>Source</th><th>Packets</th><th>Bytes</th><th>Avg packets/sec</th><th>Protocols</th><th>Common ports</th><th>Detections</th><th>Last observed</th></tr></thead><tbody>
          {profiles.map((profile) => <tr key={profile.source_ip}>
            <td className="mono">{profile.source_ip}</td><td>{profile.packets.toLocaleString()}</td><td>{profile.bytes.toLocaleString()}</td>
            <td>{profile.average_packets_per_second}</td>
            <td>{profile.common_protocols.map((item) => item.protocol).join(', ') || '—'}</td>
            <td>{profile.common_destination_ports.map((item) => item.port).join(', ') || '—'}</td>
            <td>{profile.detection_count}</td><td>{formatDate(profile.last_observed)}</td>
          </tr>)}
        </tbody></table></div> : <EmptyState message="No source-address profiles are available for this period." />}
      </Panel>
    </>}
  </>
}

function Metric({ label, value }: { label: string; value: string }) {
  return <div className="metric-card"><div className="metric-top"><span>{label}</span><Activity size={17} /></div><strong>{value}</strong><small>Based on persisted observations</small></div>
}

function DataTable({ headers, rows }: { headers: string[]; rows: string[][] }) {
  return <div className="table-scroll"><table><thead><tr>{headers.map((header) => <th key={header}>{header}</th>)}</tr></thead><tbody>
    {rows.map((row, index) => <tr key={`${row[0]}-${index}`}>{row.map((cell, cellIndex) => <td key={`${cellIndex}-${cell}`} className={cellIndex === 0 ? 'mono' : undefined}>{cell}</td>)}</tr>)}
  </tbody></table></div>
}
