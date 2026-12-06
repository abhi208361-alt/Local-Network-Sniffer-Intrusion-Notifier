import { useCallback, useEffect, useState } from 'react'
import { api, getCaptureStatus, getInterfaces, getPackets } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { CaptureStatus, InterfaceInfo, Packet } from '../types'

export function PacketMonitor() {
  const [interfaces, setInterfaces] = useState<InterfaceInfo[]>([])
  const [packets, setPackets] = useState<Packet[] | null>(null)
  const [capture, setCapture] = useState<CaptureStatus | null>(null)
  const [selected, setSelected] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [error, setError] = useState('')
  const [working, setWorking] = useState(false)
  const load = useCallback(async () => {
    try {
      const [nextInterfaces, nextPackets, status] = await Promise.all([getInterfaces(), getPackets(), getCaptureStatus()])
      setInterfaces(nextInterfaces)
      setPackets(nextPackets)
      setCapture(status)
      setSelected((current) => current || nextInterfaces.find((item) => item.is_up)?.name || '')
      setError('')
    } catch { setError('Cannot load packet monitor data. Check the local API.') }
  }, [])
  useEffect(() => {
    Promise.all([getInterfaces(), getPackets(), getCaptureStatus()])
      .then(([nextInterfaces, nextPackets, status]) => {
        setInterfaces(nextInterfaces)
        setPackets(nextPackets)
        setCapture(status)
        setSelected((current) => current || nextInterfaces.find((item) => item.is_up)?.name || '')
        setError('')
      })
      .catch(() => setError('Cannot load packet monitor data. Check the local API.'))
    const timer = window.setInterval(load, 5000)
    return () => window.clearInterval(timer)
  }, [load])

  const toggleCapture = async () => {
    setWorking(true)
    try {
      if (capture?.running) await api.post('/capture/stop')
      else await api.post('/capture/start', { interface: selected, authorization_acknowledged: authorized })
      await load()
      setError('')
    } catch (reason) {
      const detail = (reason as { response?: { data?: { detail?: string } } }).response?.data?.detail
      setError(detail ?? 'Capture control failed. Check adapter availability and permissions.')
    } finally { setWorking(false) }
  }
  if (!packets) return error ? <ErrorState message={error} /> : <LoadingState />
  return <>
    <div className="page-title-row"><div><p className="eyebrow">PASSIVE OBSERVATION</p><h1>Packet monitor</h1><p className="subheading">Only visible packet metadata is stored; payload contents are discarded.</p></div><span className={`severity ${capture?.running ? 'severity-low' : 'severity-informational'}`}>{capture?.running ? 'CAPTURING' : 'STOPPED'}</span></div>
    <Panel title="Capture control">
      {error && <ErrorState message={error} />}
      <div className="control-row"><label htmlFor="interface-select">Interface</label><select id="interface-select" value={selected} disabled={capture?.running || capture?.worker_running} onChange={(event) => setSelected(event.target.value)}>{interfaces.map((item) => <option key={item.name} value={item.name}>{item.name}{item.ipv4_address ? ` · ${item.ipv4_address}` : ''}</option>)}</select><button className={`button ${capture?.running ? 'button-danger' : 'button-primary'}`} disabled={working || capture?.worker_running || (!capture?.running && (!selected || !authorized))} onClick={() => void toggleCapture()}>{working ? 'Working…' : capture?.running ? 'Stop capture' : capture?.worker_running ? 'Stopping…' : 'Start capture'}</button></div>
      {!capture?.running && <label className="consent-check"><input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} /> I am authorized to monitor this network and selected interface.</label>}
      {capture && <p className="muted small-note">Capture queue drops: {capture.dropped_packets} · Capture errors: {capture.error_count} · Persistence queue: {capture.persistence_queue_depth ?? 0} · Persistence drops: {capture.persistence_dropped ?? 0} · Failed writes: {capture.persistence_failed_writes ?? 0}. Packet payloads are not stored.{capture.last_error ? ` Latest error: ${capture.last_error}` : ''}</p>}
    </Panel>
    <Panel title={`Recent packet metadata (${packets.length})`}>
      {packets.length ? <div className="table-scroll"><table>
        <thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Flags</th><th>Interface</th></tr></thead>
        <tbody>{packets.map((packet, index) => <tr key={`${packet.observed_at}-${index}`}><td>{formatDate(packet.observed_at)}</td><td className="mono">{packet.source_ip ?? '—'}{packet.source_port ? `:${packet.source_port}` : ''}</td><td className="mono">{packet.destination_ip ?? '—'}{packet.destination_port ? `:${packet.destination_port}` : ''}</td><td>{packet.protocol}</td><td>{packet.packet_length} B</td><td className="mono">{packet.tcp_flags ?? '—'}</td><td>{packet.interface ?? '—'}</td></tr>)}</tbody>
      </table></div> : <EmptyState message="No packet metadata recorded. Start capture only on a network you are authorized to monitor." />}
    </Panel>
  </>
}
