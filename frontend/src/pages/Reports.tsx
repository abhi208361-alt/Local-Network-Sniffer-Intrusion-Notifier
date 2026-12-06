import { useCallback, useEffect, useState } from 'react'
import { Download, FilePlus2, RefreshCw } from 'lucide-react'
import { createReport, downloadReport, getReports } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { ReportJob } from '../types'

const categories = [
  ['network_summary', 'Network monitoring summary'],
  ['device_inventory', 'Device inventory'],
  ['new_devices', 'New-device discovery'],
  ['detection_summary', 'Detection summary'],
  ['critical_high', 'Critical and high-severity detections'],
  ['incident_investigation', 'Incident investigations'],
  ['threat_matches', 'Threat intelligence matches'],
  ['traffic_analytics', 'Traffic analytics'],
  ['analyst_activity', 'Analyst activity'],
  ['system_health', 'System health snapshot'],
]

function localDateTime(date: Date) {
  const offset = date.getTimezoneOffset() * 60000
  return new Date(date.getTime() - offset).toISOString().slice(0, 16)
}

export function Reports() {
  const [reports, setReports] = useState<ReportJob[]>([])
  const [reportType, setReportType] = useState('network_summary')
  const [format, setFormat] = useState('json')
  const [since, setSince] = useState(() => localDateTime(new Date(Date.now() - 24 * 60 * 60 * 1000)))
  const [until, setUntil] = useState(() => localDateTime(new Date()))
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  const refresh = useCallback(async () => {
    try {
      setReports(await getReports())
      setError('')
    } catch {
      setError('Report history could not be loaded.')
    } finally {
      setLoading(false)
    }
  }, [])
  useEffect(() => {
    let active = true
    void getReports().then((rows) => { if (active) setReports(rows) })
      .catch(() => { if (active) setError('Report history could not be loaded.') })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [])
  const hasPending = reports.some((report) => report.status === 'queued' || report.status === 'running')
  useEffect(() => {
    if (!hasPending) return
    const timer = window.setInterval(() => { void refresh() }, 2000)
    return () => window.clearInterval(timer)
  }, [hasPending, refresh])

  const generate = async () => {
    try {
      await createReport({
        report_type: reportType,
        output_format: format,
        since: new Date(since).toISOString(),
        until: new Date(until).toISOString(),
      })
      await refresh()
    } catch {
      setError('Report request was rejected or the bounded worker queue is full.')
    }
  }

  const download = async (report: ReportJob) => {
    try {
      const blob = await downloadReport(report.id)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = report.filename ?? `network-monitor-report-${report.id}.${report.output_format}`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch {
      setError('The report is not ready or could not be downloaded.')
    }
  }

  if (loading) return <LoadingState />

  return <>
    <div className="page-title-row">
      <div><p className="eyebrow">DATA EXPORTS</p><h1>Reports</h1><p className="subheading">Generate bounded reports from persisted application data.</p></div>
      <button className="button button-secondary" disabled={loading} onClick={() => { setLoading(true); void refresh().finally(() => setLoading(false)) }}><RefreshCw size={14} /> Refresh history</button>
    </div>
    {error && <ErrorState message={error} />}
    <Panel title="Report builder">
      <div className="rule-fields">
        <label>Report category<select value={reportType} onChange={(event) => setReportType(event.target.value)}>
          {categories.map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select></label>
        <label>Format<select value={format} onChange={(event) => setFormat(event.target.value)}>
          <option value="json">JSON</option><option value="csv">CSV</option><option value="pdf">PDF</option>
        </select></label>
        <label>Since<input type="datetime-local" value={since} onChange={(event) => setSince(event.target.value)} /></label>
        <label>Until<input type="datetime-local" value={until} onChange={(event) => setUntil(event.target.value)} /></label>
      </div>
      <p className="small-note muted">Jobs run through a bounded local worker. Results are capped at 1 MB and 1,000 records. PDF output is a text report; it does not fabricate unavailable charts.</p>
      <button className="button button-primary" onClick={() => void generate()}><FilePlus2 size={15} /> Queue report</button>
    </Panel>
    <Panel title="Report history">
      {reports.length ? <div className="table-scroll"><table><thead><tr><th>Report</th><th>Period</th><th>Format</th><th>Status</th><th>Created</th><th>Result</th></tr></thead><tbody>
        {reports.map((report) => <tr key={report.id}>
          <td><strong>#{report.id} · {report.report_type.replaceAll('_', ' ')}</strong><small className="cell-sub">{report.error ?? ''}</small></td>
          <td>{formatDate(report.since)} – {formatDate(report.until)}</td><td>{report.output_format.toUpperCase()}</td>
          <td>{report.status}</td><td>{formatDate(report.created_at)}</td>
          <td>{report.status === 'completed' && <button className="button button-secondary" onClick={() => void download(report)}><Download size={14} /> Download</button>}</td>
        </tr>)}
      </tbody></table></div> : <EmptyState message="No report jobs have been created." />}
    </Panel>
  </>
}
