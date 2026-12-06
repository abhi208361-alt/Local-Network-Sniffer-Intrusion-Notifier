import { useCallback, useEffect, useState } from 'react'
import { api, getDeviceHistory, getDevices, getDeviceStats } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { Device, DeviceHistoryRecord, DeviceStats } from '../types'

const pageSize = 100

export function Inventory() {
  const [devices, setDevices] = useState<Device[] | null>(null)
  const [stats, setStats] = useState<DeviceStats | null>(null)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [trustState, setTrustState] = useState('')
  const [page, setPage] = useState(0)
  const [working, setWorking] = useState<number | null>(null)
  const [expanded, setExpanded] = useState<number | null>(null)
  const [history, setHistory] = useState<DeviceHistoryRecord[]>([])
  const [notes, setNotes] = useState('')

  const load = useCallback(async () => {
    try {
      const [rows, summary] = await Promise.all([
        getDevices({ q: search || undefined, trust_state: trustState || undefined, limit: pageSize, offset: page * pageSize }),
        getDeviceStats(),
      ])
      setDevices(rows)
      setStats(summary)
      setError('')
    } catch {
      setError('Cannot load device inventory. Check the backend connection.')
    }
  }, [page, search, trustState])

  useEffect(() => {
    let active = true
    Promise.all([
      getDevices({ q: search || undefined, trust_state: trustState || undefined, limit: pageSize, offset: page * pageSize }),
      getDeviceStats(),
    ]).then(([rows, summary]) => {
      if (active) {
        setDevices(rows)
        setStats(summary)
        setError('')
      }
    }).catch(() => {
      if (active) setError('Cannot load device inventory. Check the backend connection.')
    })
    return () => { active = false }
  }, [page, search, trustState])

  const toggleTrust = async (device: Device) => {
    setWorking(device.id)
    try {
      await api.patch(`/devices/${device.id}/trust`, null, { params: { trusted: device.trust_state !== 'trusted' } })
      await load()
    } catch { setError('Could not update trust status. Try again.') }
    finally { setWorking(null) }
  }

  const toggleHistory = async (device: Device) => {
    if (expanded === device.id) {
      setExpanded(null)
      return
    }
    try {
      const entries = await getDeviceHistory(device.id)
      setHistory(entries)
      setNotes(device.analyst_notes ?? '')
      setExpanded(device.id)
    } catch { setError('Could not load this device history.') }
  }

  const saveNotes = async (deviceId: number) => {
    setWorking(deviceId)
    try {
      await api.patch(`/devices/${deviceId}/notes`, { notes })
      await load()
    } catch { setError('Could not save analyst notes.') }
    finally { setWorking(null) }
  }

  if (error && !devices) return <ErrorState message={error} />
  if (!devices) return <LoadingState />

  return <>
    <div className="page-title-row"><div><p className="eyebrow">ASSET MANAGEMENT</p><h1>Device inventory</h1><p className="subheading">Passive observations only. Unknown devices remain unclassified, not malicious.</p></div></div>
    {error && <ErrorState message={error} />}
    <div className="metric-grid">
      {[
        ['Observed devices', stats?.total ?? 0],
        ['Seen in 24 hours', stats?.recent_24h ?? 0],
        ['New in 24 hours', stats?.new_24h ?? 0],
        ['Unclassified', stats?.unclassified ?? 0],
      ].map(([label, value]) => <div className="metric-card" key={label}><div className="metric-top">{label}</div><strong>{value}</strong><small>Backend inventory</small></div>)}
    </div>
    <Panel title={`${stats?.total ?? devices.length} observed devices`}>
      <div className="filter-row">
        <label>Search<input value={search} onChange={(event) => { setSearch(event.target.value); setPage(0) }} placeholder="IP, MAC, hostname, or interface" /></label>
        <label>Trust state<select value={trustState} onChange={(event) => { setTrustState(event.target.value); setPage(0) }}>
          <option value="">All states</option><option value="trusted">Trusted</option><option value="untrusted">Untrusted</option><option value="unclassified">Unclassified</option>
        </select></label>
      </div>
      {devices.length ? <div className="table-scroll"><table>
        <thead><tr><th>Device</th><th>IP addresses</th><th>MAC address</th><th>Interface / source</th><th>Status</th><th>Trust</th><th>First / last seen</th><th>Action</th></tr></thead>
        <tbody>{devices.map((device) => <FragmentRows
          key={device.id}
          device={device}
          expanded={expanded === device.id}
          history={history}
          notes={notes}
          working={working === device.id}
          onNotesChange={setNotes}
          onToggleHistory={() => void toggleHistory(device)}
          onToggleTrust={() => void toggleTrust(device)}
          onSaveNotes={() => void saveNotes(device.id)}
        />)}</tbody>
      </table></div> : <EmptyState message={search ? 'No matching devices.' : 'No devices have been discovered yet.'} />}
      <div className="button-row pagination">
        <button className="button button-secondary" disabled={page === 0} onClick={() => setPage((value) => Math.max(0, value - 1))}>Previous</button>
        <span className="muted">Page {page + 1}</span>
        <button className="button button-secondary" disabled={devices.length < pageSize} onClick={() => setPage((value) => value + 1)}>Next</button>
      </div>
    </Panel>
  </>
}

function FragmentRows({
  device, expanded, history, notes, working, onNotesChange, onToggleHistory, onToggleTrust, onSaveNotes,
}: {
  device: Device
  expanded: boolean
  history: DeviceHistoryRecord[]
  notes: string
  working: boolean
  onNotesChange: (value: string) => void
  onToggleHistory: () => void
  onToggleTrust: () => void
  onSaveNotes: () => void
}) {
  return <>
    <tr>
      <td><strong>{device.hostname ?? 'Unknown hostname'}</strong><small className="cell-sub">Confidence {Math.round(device.confidence * 100)}%</small></td>
      <td className="mono">{device.ipv4_address ?? '—'}<small className="cell-sub">{device.ipv6_address ?? ''}</small></td>
      <td className="mono">{device.mac_address ?? 'Unavailable'}</td>
      <td>{device.network_interface ?? 'Unknown'}<small className="cell-sub">{device.discovery_source.replaceAll('_', ' ')}</small></td>
      <td><span className="severity">{device.observation_status}</span></td>
      <td><span className={`severity ${device.trust_state === 'trusted' ? 'severity-low' : 'severity-informational'}`}>{device.trust_state}</span></td>
      <td>{formatDate(device.first_seen)}<small className="cell-sub">Last: {formatDate(device.last_seen)}</small></td>
      <td><div className="button-row compact-actions">
        <button className="button button-secondary" onClick={onToggleHistory}>{expanded ? 'Hide' : 'History'}</button>
        <button className="button button-secondary" disabled={working} onClick={onToggleTrust}>{device.trust_state === 'trusted' ? 'Untrust' : 'Trust'}</button>
      </div></td>
    </tr>
    {expanded && <tr><td colSpan={8}>
      <strong>Observation history</strong>
      <div className="table-scroll"><table><thead><tr><th>Change</th><th>IP / MAC</th><th>Source</th><th>Status / trust</th><th>Observed</th></tr></thead>
        <tbody>{history.map((item, index) => <tr key={`${item.observed_at}-${index}`}>
          <td>{item.event_type}</td><td className="mono">{item.ipv4_address ?? item.ipv6_address ?? '—'} · {item.mac_address ?? '—'}</td>
          <td>{item.discovery_source}</td><td>{item.observation_status} / {item.trust_state}</td><td>{formatDate(item.observed_at)}</td>
        </tr>)}</tbody>
      </table></div>
      <label className="notes-field">Analyst notes<textarea maxLength={4000} value={notes} onChange={(event) => onNotesChange(event.target.value)} /></label>
      <button className="button button-primary" disabled={working} onClick={onSaveNotes}>Save notes</button>
    </td></tr>}
  </>
}
