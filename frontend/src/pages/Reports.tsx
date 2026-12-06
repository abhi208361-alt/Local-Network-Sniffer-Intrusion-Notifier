import { useState } from 'react'
import { Download } from 'lucide-react'
import { getDevices, getEvents, getPackets } from '../api'
import { ErrorState, Panel } from '../components/Panel'

export function Reports() {
  const [error, setError] = useState('')
  const [working, setWorking] = useState(false)
  const download = async (format: 'json' | 'csv') => {
    setWorking(true)
    setError('')
    try {
      const [devices, events, packets] = await Promise.all([getDevices(), getEvents(), getPackets()])
      const content = format === 'json'
        ? JSON.stringify({ generated_at: new Date().toISOString(), devices, events, recent_packet_metadata: packets }, null, 2)
        : [
          'record_type,id,category,severity,source_ip,description,created_at',
          ...events.map((event) => ['event', event.id, event.category, event.severity, event.source_ip ?? '', event.description, event.created_at].map(escapeCsv).join(',')),
          ...devices.map((device) => ['device', device.id, '', '', device.ip_address, device.hostname ?? '', device.last_seen].map(escapeCsv).join(',')),
        ].join('\n')
      const blob = new Blob([content], { type: format === 'json' ? 'application/json' : 'text/csv' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `local-monitor-report-${new Date().toISOString().slice(0, 10)}.${format}`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch { setError('Could not load report data from the local API.') }
    finally { setWorking(false) }
  }
  return <>
    <div className="page-title-row"><div><p className="eyebrow">INCIDENT DOCUMENTATION</p><h1>Security reports</h1><p className="subheading">Download current persisted inventory and event data from the backend.</p></div></div>
    <Panel title="Export report">
      {error && <ErrorState message={error} />}
      <p className="report-copy">Exports include stored device inventory and security events; JSON also includes recent packet metadata. Packet export is limited to the latest records returned by the API.</p>
      <div className="button-row"><button className="button button-primary" disabled={working} onClick={() => void download('json')}><Download size={16} />{working ? 'Preparing…' : 'Download JSON'}</button><button className="button button-secondary" disabled={working} onClick={() => void download('csv')}><Download size={16} />Download CSV</button></div>
    </Panel>
  </>
}

function escapeCsv(value: string | number | null) {
  return `"${String(value).replaceAll('"', '""')}"`
}
