import { useCallback, useEffect, useState } from 'react'
import { api, getDevices } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { Device } from '../types'

export function Inventory() {
  const [devices, setDevices] = useState<Device[] | null>(null)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [working, setWorking] = useState<number | null>(null)
  const load = useCallback(async () => {
    try { setDevices(await getDevices()); setError('') }
    catch { setError('Cannot load device inventory. Check the backend connection.') }
  }, [])
  useEffect(() => {
    let active = true
    getDevices().then((rows) => {
      if (active) { setDevices(rows); setError('') }
    }).catch(() => {
      if (active) setError('Cannot load device inventory. Check the backend connection.')
    })
    return () => { active = false }
  }, [])

  const toggleTrust = async (device: Device) => {
    setWorking(device.id)
    try {
      await api.patch(`/devices/${device.id}/trust`, null, { params: { trusted: !device.trusted } })
      await load()
    } catch { setError('Could not update trust status. Try again.') }
    finally { setWorking(null) }
  }
  const filtered = devices?.filter((device) => `${device.ip_address} ${device.mac_address ?? ''} ${device.hostname ?? ''}`.toLowerCase().includes(search.toLowerCase()))

  if (error && !devices) return <ErrorState message={error} />
  if (!devices) return <LoadingState />
  return <>
    <div className="page-title-row"><div><p className="eyebrow">ASSET MANAGEMENT</p><h1>Device inventory</h1><p className="subheading">Persisted devices observed on monitored interfaces. Untrusted does not mean malicious.</p></div></div>
    <Panel title={`${filtered?.length ?? 0} devices`}>
      {error && <ErrorState message={error} />}
      <label className="search-box"><span className="sr-only">Search devices</span><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search IP, MAC, or hostname" /></label>
      {filtered?.length ? <div className="table-scroll"><table>
        <thead><tr><th>Device</th><th>IP address</th><th>MAC address</th><th>Trust</th><th>First seen</th><th>Last seen</th><th>Action</th></tr></thead>
        <tbody>{filtered.map((device) => <tr key={device.id}>
          <td><strong>{device.hostname ?? 'Unknown hostname'}</strong></td><td className="mono">{device.ip_address}</td><td className="mono">{device.mac_address ?? '—'}</td>
          <td><span className={`severity ${device.trusted ? 'severity-low' : 'severity-informational'}`}>{device.trusted ? 'Trusted' : 'Untrusted'}</span></td>
          <td>{formatDate(device.first_seen)}</td><td>{formatDate(device.last_seen)}</td>
          <td><button className="button button-secondary" disabled={working === device.id} onClick={() => void toggleTrust(device)}>{device.trusted ? 'Untrust' : 'Trust'}</button></td>
        </tr>)}</tbody>
      </table></div> : <EmptyState message={search ? 'No matching devices.' : 'No devices have been discovered yet.'} />}
    </Panel>
  </>
}
