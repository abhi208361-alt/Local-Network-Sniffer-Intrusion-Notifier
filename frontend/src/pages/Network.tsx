import { useCallback, useEffect, useState } from 'react'
import { getInterfaces } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import type { InterfaceInfo } from '../types'

export function Network() {
  const [interfaces, setInterfaces] = useState<InterfaceInfo[] | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    try { setInterfaces(await getInterfaces()); setError('') }
    catch { setError('Cannot load network interfaces from the local API.') }
  }, [])
  useEffect(() => {
    let active = true
    getInterfaces().then((rows) => {
      if (active) { setInterfaces(rows); setError('') }
    }).catch(() => {
      if (active) setError('Cannot load network interfaces from the local API.')
    })
    return () => { active = false }
  }, [])
  if (error && !interfaces) return <ErrorState message={error} />
  if (!interfaces) return <LoadingState />
  return <>
    <div className="page-title-row"><div><p className="eyebrow">NETWORK CONFIGURATION</p><h1>Network interfaces</h1><p className="subheading">Adapter state and addresses reported by the host operating system.</p></div><button className="button button-secondary" onClick={() => void load()}>Refresh</button></div>
    {error && <ErrorState message={error} />}
    <div className="interface-grid">{interfaces.map((item) => <Panel key={item.name} title={item.name} action={<span className={`severity ${item.is_up ? 'severity-low' : 'severity-informational'}`}>{item.is_up ? 'UP' : 'DOWN'}</span>}>
      <dl className="details-list"><div><dt>IPv4</dt><dd className="mono">{item.ipv4_address ?? 'Not assigned'}</dd></div><div><dt>IPv6</dt><dd className="mono">{item.ipv6_address ?? 'Not assigned'}</dd></div><div><dt>MAC address</dt><dd className="mono">{item.mac_address ?? 'Unavailable'}</dd></div><div><dt>Link speed</dt><dd>{item.speed_mbps ? `${item.speed_mbps} Mbps` : 'Not reported'}</dd></div></dl>
    </Panel>)}</div>
    {!interfaces.length && <EmptyState message="No interfaces were reported by this host." />}
  </>
}
