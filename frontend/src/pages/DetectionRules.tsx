import { useEffect, useState } from 'react'
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, getDetectionExclusions, getDetectionRules, getDetectionStats } from '../api'
import { EmptyState, ErrorState, LoadingState, Panel } from '../components/Panel'
import type { DetectionExclusion, DetectionRule, DetectionStat } from '../types'

export function DetectionRules() {
  const [rules, setRules] = useState<DetectionRule[] | null>(null)
  const [stats, setStats] = useState<DetectionStat[]>([])
  const [trend, setTrend] = useState<{ timestamp: string; count: number }[]>([])
  const [exclusions, setExclusions] = useState<DetectionExclusion[]>([])
  const [drafts, setDrafts] = useState<Record<string, DetectionRule>>({})
  const [error, setError] = useState('')
  const [working, setWorking] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    Promise.all([getDetectionRules(), getDetectionStats(), getDetectionExclusions()]).then(([nextRules, summary, activeExclusions]) => {
      if (active) {
        setRules(nextRules)
        setStats(summary.counts)
        setTrend(summary.trend)
        setExclusions(activeExclusions)
        setDrafts(Object.fromEntries(nextRules.map((rule) => [rule.rule_id, rule])))
        setError('')
      }
    }).catch(() => {
      if (active) setError('Cannot load detection configuration from the backend.')
    })
    return () => { active = false }
  }, [])

  const save = async (ruleId: string) => {
    const draft = drafts[ruleId]
    if (!draft) return
    setWorking(ruleId)
    try {
      const { data } = await api.patch<DetectionRule>(`/detection-rules/${ruleId}`, {
        enabled: draft.enabled,
        threshold: Number(draft.threshold),
        window_seconds: Number(draft.window_seconds),
        cooldown_seconds: Number(draft.cooldown_seconds),
        severity: draft.severity,
      })
      setRules((current) => current?.map((rule) => rule.rule_id === ruleId ? data : rule) ?? null)
      setDrafts((current) => ({ ...current, [ruleId]: data }))
      setError('')
    } catch (reason) {
      const detail = (reason as { response?: { data?: { detail?: string } } }).response?.data?.detail
      setError(detail ?? `Could not update ${ruleId}.`)
    } finally { setWorking(null) }
  }

  const removeExclusion = async (id: number) => {
    try {
      await api.delete(`/detection-exclusions/${id}`)
      setExclusions((current) => current.filter((item) => item.id !== id))
    } catch { setError('Could not remove the temporary exclusion.') }
  }

  if (!rules) return error ? <ErrorState message={error} /> : <LoadingState />
  const totalDetections = stats.reduce((sum, item) => sum + item.count, 0)
  return <>
    <div className="page-title-row"><div><p className="eyebrow">CONFIGURATION AND TUNING</p><h1>Detection rules</h1><p className="subheading">Thresholds control evidence indicators; they do not establish compromise or intent.</p></div></div>
    {error && <ErrorState message={error} />}
    <Panel title="Detection activity in the last 24 hours">
      <p className="health-value">{totalDetections} persisted indicators</p>
      {trend.length ? <ResponsiveContainer width="100%" height={220}>
        <LineChart data={trend}>
          <CartesianGrid stroke="#202b34" strokeDasharray="3 3" />
          <XAxis dataKey="timestamp" tickFormatter={(value: string) => new Date(value).toLocaleTimeString([], { hour: '2-digit' })} tick={{ fill: '#82919d', fontSize: 10 }} minTickGap={30} />
          <YAxis allowDecimals={false} tick={{ fill: '#82919d', fontSize: 10 }} />
          <Tooltip labelFormatter={(value) => new Date(String(value)).toLocaleString()} contentStyle={{ background: '#111a20', border: '1px solid #29363e', borderRadius: 8 }} />
          <Line type="monotone" dataKey="count" stroke="#36d399" strokeWidth={2} dot={false} />
        </LineChart>
      </ResponsiveContainer> : null}
      {stats.length ? <div className="table-scroll"><table><thead><tr><th>Rule</th><th>Severity</th><th>Detections</th></tr></thead><tbody>
        {stats.map((item, index) => <tr key={`${item.rule_id}-${item.severity}-${index}`}><td>{item.rule_id ?? 'Unclassified event'}</td><td>{item.severity}</td><td>{item.count}</td></tr>)}
      </tbody></table></div> : <EmptyState message="No detections have been recorded in this period." />}
    </Panel>
    <div className="rule-grid">{rules.map((rule) => {
      const draft = drafts[rule.rule_id] ?? rule
      const count = stats.filter((item) => item.rule_id === rule.rule_id).reduce((sum, item) => sum + item.count, 0)
      return <Panel key={rule.rule_id} title={rule.name} action={<span className={`severity ${draft.enabled ? 'severity-low' : 'severity-informational'}`}>{draft.enabled ? 'Enabled' : 'Disabled'}</span>}>
        <p className="rule-description">{rule.description}</p>
        <label className="rule-toggle"><input type="checkbox" checked={draft.enabled} onChange={(event) => setDrafts((current) => ({ ...current, [rule.rule_id]: { ...draft, enabled: event.target.checked } }))} /> Evaluate this rule</label>
        <div className="rule-fields">
          <label>Threshold<input type="number" min={1} max={10000000} value={draft.threshold} onChange={(event) => setDrafts((current) => ({ ...current, [rule.rule_id]: { ...draft, threshold: Number(event.target.value) } }))} /></label>
          <label>Window (seconds)<input type="number" min={0.1} max={86400} step={0.1} value={draft.window_seconds} onChange={(event) => setDrafts((current) => ({ ...current, [rule.rule_id]: { ...draft, window_seconds: Number(event.target.value) } }))} /></label>
          <label>Cooldown (seconds)<input type="number" min={0} max={604800} step={1} value={draft.cooldown_seconds} onChange={(event) => setDrafts((current) => ({ ...current, [rule.rule_id]: { ...draft, cooldown_seconds: Number(event.target.value) } }))} /></label>
          <label>Severity<select value={draft.severity} onChange={(event) => setDrafts((current) => ({ ...current, [rule.rule_id]: { ...draft, severity: event.target.value } }))}>
            <option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="informational">Informational</option>
          </select></label>
        </div>
        <p className="muted small-note">{count} recent events · Configuration is saved in the local database.</p>
        <button className="button button-primary" disabled={working === rule.rule_id} onClick={() => void save(rule.rule_id)}>{working === rule.rule_id ? 'Saving…' : 'Save rule'}</button>
      </Panel>
    })}</div>
    <Panel title="Active temporary source exclusions">
      {exclusions.length ? <div className="table-scroll"><table><thead><tr><th>Source</th><th>Scope</th><th>Reason</th><th>Expires</th><th /></tr></thead><tbody>
        {exclusions.map((item) => <tr key={item.id}>
          <td className="mono">{item.source_ip}</td><td>{item.rule_id ?? 'All rules'}</td><td>{item.reason}</td><td>{new Date(item.expires_at).toLocaleString()}</td>
          <td><button className="button button-secondary" onClick={() => void removeExclusion(item.id)}>Remove</button></td>
        </tr>)}
      </tbody></table></div> : <EmptyState message="There are no active exclusions." />}
    </Panel>
  </>
}
