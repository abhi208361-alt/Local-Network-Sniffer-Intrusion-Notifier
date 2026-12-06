import { useCallback, useEffect, useState } from 'react'
import { Download, Plus, Upload } from 'lucide-react'
import { api, createThreatIndicator, disableThreatIndicator, getThreatIndicators, getThreatMatches, importThreatIndicators } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import { formatDate } from '../components/formatDate'
import type { ThreatIndicator, ThreatMatch } from '../types'

export function ThreatIntelligence() {
  const [indicators, setIndicators] = useState<ThreatIndicator[]>([])
  const [matches, setMatches] = useState<ThreatMatch[]>([])
  const [kind, setKind] = useState('ip')
  const [value, setValue] = useState('')
  const [source, setSource] = useState('analyst')
  const [confidence, setConfidence] = useState(50)
  const [severity, setSeverity] = useState('medium')
  const [query, setQuery] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(true)

  const refresh = useCallback(async () => {
    try {
      const [nextIndicators, nextMatches] = await Promise.all([
        getThreatIndicators({ q: query || undefined, limit: 300 }),
        getThreatMatches(),
      ])
      setIndicators(nextIndicators)
      setMatches(nextMatches)
      setError('')
    } catch {
      setError('Threat intelligence data could not be loaded from the local API.')
    } finally {
      setLoading(false)
    }
  }, [query])

  useEffect(() => {
    let active = true
    void Promise.all([
      getThreatIndicators({ q: query || undefined, limit: 300 }),
      getThreatMatches(),
    ]).then(([nextIndicators, nextMatches]) => {
      if (active) {
        setIndicators(nextIndicators)
        setMatches(nextMatches)
        setError('')
      }
    }).catch(() => {
      if (active) setError('Threat intelligence data could not be loaded from the local API.')
    }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [query])

  const addIndicator = async () => {
    try {
      await createThreatIndicator({
        indicator_type: kind,
        value,
        source,
        confidence,
        severity,
      })
      setValue('')
      setNotice('Indicator added. It will only match metadata actually observed by this monitor.')
      await refresh()
    } catch {
      setError('Indicator was rejected. Check its format and whether it already exists.')
    }
  }

  const disable = async (indicator: ThreatIndicator) => {
    try {
      await disableThreatIndicator(indicator.id)
      setNotice('Indicator disabled; past matches and linked evidence remain preserved.')
      await refresh()
    } catch {
      setError('Could not disable this indicator.')
    }
  }

  const importFile = async (file?: File) => {
    if (!file) return
    try {
      if (file.size > 1_000_000) throw new Error('File exceeds the one-megabyte import limit.')
      const parsed: unknown = JSON.parse(await file.text())
      const records = Array.isArray(parsed)
        ? parsed
        : typeof parsed === 'object' && parsed !== null && 'indicators' in parsed
          ? (parsed as { indicators: unknown }).indicators
          : null
      if (!Array.isArray(records) || records.length > 500) throw new Error('Expected a JSON array with at most 500 indicators.')
      const result = await importThreatIndicators(records as { indicator_type: string; value: string; source?: string; confidence?: number; severity?: string }[])
      setNotice(`Import completed: ${result.created_count} added, ${result.duplicate_count} duplicates skipped.`)
      await refresh()
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Indicator import failed validation.')
    }
  }

  const exportIndicators = async (format: 'json' | 'csv') => {
    try {
      const { data } = await api.get<Blob>('/threat-indicators/export', { params: { format }, responseType: 'blob' })
      const url = URL.createObjectURL(data)
      const link = document.createElement('a')
      link.href = url
      link.download = `threat-indicators.${format}`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch {
      setError('Indicator export failed.')
    }
  }

  if (loading) return <LoadingState />

  return <>
    <div className="page-title-row">
      <div><p className="eyebrow">LOCAL THREAT INTELLIGENCE</p><h1>Indicators and matches</h1><p className="subheading">Analyst-managed indicators; no external feeds are contacted.</p></div>
      <div className="control-row">
        <button className="button button-secondary" onClick={() => void exportIndicators('json')}><Download size={14} /> Export JSON</button>
        <button className="button button-secondary" onClick={() => void exportIndicators('csv')}><Download size={14} /> Export CSV</button>
        <label className="button button-secondary" htmlFor="ioc-import"><Upload size={14} /> Import JSON<input id="ioc-import" className="sr-only" type="file" accept="application/json,.json" onChange={(event) => void importFile(event.target.files?.[0])} /></label>
      </div>
    </div>
    {error && <ErrorState message={error} />}
    {notice && <div className="state-message">{notice}</div>}
    <div className="chart-grid">
      <Panel title="Add local indicator">
        <div className="rule-fields">
          <label>Type<select value={kind} onChange={(event) => setKind(event.target.value)}>
            <option value="ip">IPv4 / IPv6</option><option value="domain">Domain</option><option value="url">HTTP(S) URL</option><option value="hash">File hash (analyst supplied)</option>
          </select></label>
          <label>Value<input value={value} maxLength={512} onChange={(event) => setValue(event.target.value)} placeholder="192.0.2.10 or example.test" /></label>
          <label>Source<input value={source} maxLength={255} onChange={(event) => setSource(event.target.value)} /></label>
          <label>Confidence: {confidence}<input type="range" min={0} max={100} value={confidence} onChange={(event) => setConfidence(Number(event.target.value))} /></label>
          <label>Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            {['informational', 'low', 'medium', 'high', 'critical'].map((item) => <option key={item} value={item}>{item}</option>)}
          </select></label>
        </div>
        <p className="small-note muted">IOC confidence is separate from the detection engine’s risk score. Domain/URL indicators are retained for analyst reference; captured DNS names are deliberately not stored, so those types do not match packet metadata.</p>
        <button className="button button-primary" disabled={!value.trim()} onClick={() => void addIndicator()}><Plus size={14} /> Add indicator</button>
      </Panel>
      <Panel title="Match activity">
        {matches.length ? <div className="table-scroll"><table><thead><tr><th>Indicator</th><th>Matched field</th><th>Observed value</th><th>Source</th><th>Time</th></tr></thead><tbody>
          {matches.slice(0, 20).map((match) => <tr key={match.id}>
            <td><strong>{match.indicator.value}</strong><small className="cell-sub">{match.indicator.source} · confidence {match.indicator.confidence}%</small></td>
            <td>{match.matched_field}</td><td className="mono">{match.matched_value}</td><td>{match.indicator.source}</td><td>{formatDate(match.observed_at)}</td>
          </tr>)}
        </tbody></table></div> : <EmptyState message="No stored packet metadata has matched an enabled IP indicator." />}
      </Panel>
    </div>
    <Panel title="Indicator inventory">
      <label className="search-box">Search indicators<input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Value or description" /></label>
      {indicators.length ? <div className="table-scroll"><table><thead><tr><th>Type / value</th><th>Category</th><th>Source</th><th>Confidence</th><th>Severity</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead><tbody>
        {indicators.map((indicator) => <tr key={indicator.id}>
          <td><strong>{indicator.indicator_type}</strong><small className="cell-sub mono">{indicator.value}</small></td>
          <td>{indicator.category}</td><td>{indicator.source}</td><td>{indicator.confidence}%</td>
          <td><span className={`severity severity-${indicator.severity}`}>{indicator.severity}</span></td>
          <td>{formatDate(indicator.expires_at)}</td><td>{indicator.enabled && !indicator.expired ? 'Enabled' : 'Inactive'}</td>
          <td>{indicator.enabled && <button className="button button-secondary" onClick={() => void disable(indicator)}>Disable</button>}</td>
        </tr>)}
      </tbody></table></div> : <EmptyState message="No indicators have been added." />}
    </Panel>
  </>
}
