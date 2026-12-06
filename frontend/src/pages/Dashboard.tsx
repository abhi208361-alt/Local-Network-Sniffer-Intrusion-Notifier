import { useEffect, useState } from 'react'
import { AlertTriangle, Boxes, Radio, ShieldAlert } from 'lucide-react'
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts'
import { getDeviceStats, getEvents, getPackets, getHealth } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { EventRecord, Health, Packet } from '../types'

export function Dashboard() {
  const [data, setData] = useState<{ deviceTotal: number; unclassified: number; events: EventRecord[]; packets: Packet[]; health: Health } | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    const load = async () => {
      try {
        const [inventory, events, packets, health] = await Promise.all([getDeviceStats(), getEvents(), getPackets(), getHealth()])
        if (active) {
          setData({ deviceTotal: inventory.total, unclassified: inventory.unclassified, events, packets, health })
          setError('')
        }
      } catch {
        if (active) setError('Cannot reach the local API. Start the backend and try again.')
      }
    }
    void load()
    const timer = window.setInterval(load, 10000)
    return () => { active = false; window.clearInterval(timer) }
  }, [])

  if (error) return <ErrorState message={error} />
  if (!data) return <LoadingState />

  const protocols = Object.entries(data.packets.reduce<Record<string, number>>((counts, packet) => {
    counts[packet.protocol] = (counts[packet.protocol] ?? 0) + 1
    return counts
  }, {})).map(([protocol, packets]) => ({ protocol, packets }))
  const packetTimeline = data.packets.slice().reverse().map((packet, index) => ({
    time: new Date(packet.observed_at).toLocaleTimeString(),
    observed: index + 1,
  }))
  const unacknowledged = data.events.filter((event) => !event.acknowledged).length
  const cards = [
    { label: 'Inventory devices', value: data.deviceTotal, icon: Boxes, note: 'Observed records' },
    { label: 'Unclassified devices', value: data.unclassified, icon: ShieldAlert, note: 'Not classified by an analyst' },
    { label: 'Recent packets', value: data.packets.length, icon: Radio, note: 'Latest 100 stored' },
    { label: 'Open events', value: unacknowledged, icon: AlertTriangle, note: 'Awaiting acknowledgement' },
  ]

  return (
    <>
      <div className="page-title-row">
        <div><p className="eyebrow">NETWORK OPERATIONS</p><h1>Security overview</h1><p className="subheading">Live inventory and observed metadata from your local monitor.</p></div>
        <div className="api-indicator"><span className={`status-dot ${data.health.status === 'ok' ? '' : 'offline'}`} /> API {data.health.status}</div>
      </div>
      <div className="metric-grid">
        {cards.map(({ label, value, icon: Icon, note }) => (
          <div className="metric-card" key={label}>
            <div className="metric-top"><span>{label}</span><Icon size={18} /></div>
            <strong>{value}</strong><small>{note}</small>
          </div>
        ))}
      </div>
      <div className="chart-grid">
        <Panel title="Observed packet timeline" className="chart-panel">
          {packetTimeline.length ? <ResponsiveContainer width="100%" height={250}>
            <LineChart data={packetTimeline}>
              <CartesianGrid stroke="#202b34" strokeDasharray="3 3" />
              <XAxis dataKey="time" tick={{ fill: '#82919d', fontSize: 11 }} minTickGap={30} />
              <YAxis tick={{ fill: '#82919d', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: '#111a20', border: '1px solid #29363e', borderRadius: 8 }} />
              <Line type="monotone" dataKey="observed" stroke="#36d399" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer> : <EmptyState message="No packet metadata stored yet. Start an authorized capture to populate this chart." />}
        </Panel>
        <Panel title="Recent protocol mix" className="chart-panel">
          {protocols.length ? <ResponsiveContainer width="100%" height={250}>
            <BarChart data={protocols}>
              <CartesianGrid stroke="#202b34" strokeDasharray="3 3" />
              <XAxis dataKey="protocol" tick={{ fill: '#82919d', fontSize: 11 }} />
              <YAxis allowDecimals={false} tick={{ fill: '#82919d', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: '#111a20', border: '1px solid #29363e', borderRadius: 8 }} />
              <Bar dataKey="packets" fill="#36d399" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer> : <EmptyState message="No protocol observations are available." />}
        </Panel>
      </div>
      <Panel title="Latest security events">
        {data.events.length ? <div className="table-scroll"><table>
          <thead><tr><th>Event</th><th>Severity</th><th>Source</th><th>Observed</th><th>Status</th></tr></thead>
          <tbody>{data.events.slice(0, 6).map((event) => <tr key={event.id}>
            <td><strong>{event.description}</strong><small className="cell-sub">{event.category.replaceAll('_', ' ')}</small></td>
            <td><span className={`severity severity-${event.severity}`}>{event.severity}</span></td>
            <td className="mono">{event.source_ip ?? '—'}</td>
            <td>{formatDate(event.created_at)}</td>
            <td>{event.acknowledged ? 'Acknowledged' : 'Open'}</td>
          </tr>)}</tbody>
        </table></div> : <EmptyState message="No security events have been recorded." />}
      </Panel>
    </>
  )
}
