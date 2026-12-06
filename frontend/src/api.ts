import axios from 'axios'
import type {
  Device, DeviceHistoryRecord, DeviceStats, DetectionExclusion, DetectionRule, DetectionStat, EventRecord,
  InterfaceInfo, Packet, Health, CaptureStatus, SocSummary, TrafficAnalytics, BehaviorProfile,
  Incident, ThreatIndicator, ThreatMatch, ReportJob,
} from './types'

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL ?? '/api',
  timeout: 8000,
})

export const getDevices = (params?: { q?: string; trust_state?: string; limit?: number; offset?: number }) =>
  api.get<Device[]>('/devices', { params }).then(({ data }) => data)
export const getDeviceStats = () => api.get<DeviceStats>('/devices/stats').then(({ data }) => data)
export const getDeviceHistory = (id: number) =>
  api.get<DeviceHistoryRecord[]>(`/devices/${id}/history`).then(({ data }) => data)
export const getEvents = (params?: { limit?: number; offset?: number }) =>
  api.get<EventRecord[]>('/events', { params }).then(({ data }) => data)
export const getDetectionRules = () => api.get<DetectionRule[]>('/detection-rules').then(({ data }) => data)
export const getDetectionStats = () =>
  api.get<{ hours: number; total: number; counts: DetectionStat[]; trend: { timestamp: string; count: number }[] }>('/detection-stats').then(({ data }) => data)
export const getDetectionExclusions = () =>
  api.get<DetectionExclusion[]>('/detection-exclusions').then(({ data }) => data)
export const getPackets = () => api.get<Packet[]>('/packets').then(({ data }) => data)
export const getInterfaces = () => api.get<InterfaceInfo[]>('/interfaces').then(({ data }) => data)
export const getHealth = () => api.get<Health>('/health').then(({ data }) => data)
export const getCaptureStatus = () => api.get<CaptureStatus>('/capture').then(({ data }) => data)
export const getSocSummary = (minutes = 1440) =>
  api.get<SocSummary>('/soc/summary', { params: { minutes } }).then(({ data }) => data)
export const getTrafficAnalytics = (minutes = 60, bucketMinutes = 5) =>
  api.get<TrafficAnalytics>('/analytics/traffic', { params: { minutes, bucket_minutes: bucketMinutes } }).then(({ data }) => data)
export const getBehaviorProfiles = (hours = 24, limit = 100) =>
  api.get<{ profiles: BehaviorProfile[] }>('/analytics/profiles', { params: { hours, limit } }).then(({ data }) => data.profiles)
export const getIncidents = (params?: { status?: string; severity?: string; limit?: number; offset?: number }) =>
  api.get<Incident[]>('/incidents', { params }).then(({ data }) => data)
export const getIncident = (id: number) => api.get<Incident>(`/incidents/${id}`).then(({ data }) => data)
export const createIncident = (payload: { title: string; description?: string; severity?: string; priority?: string; event_ids?: number[]; device_ids?: number[] }) =>
  api.post<Incident>('/incidents', payload).then(({ data }) => data)
export const updateIncidentStatus = (id: number, status: string) =>
  api.post<Incident>(`/incidents/${id}/status`, { status }).then(({ data }) => data)
export const addIncidentNote = (id: number, note: string) =>
  api.post(`/incidents/${id}/notes`, { note }).then(({ data }) => data)
export const associateIncidentEvent = (id: number, eventId: number) =>
  api.post(`/incidents/${id}/events`, { record_id: eventId }).then(({ data }) => data)
export const updateIncident = (id: number, payload: { assigned_analyst?: string; title?: string; description?: string; severity?: string; priority?: string; resolution_summary?: string }) =>
  api.patch<Incident>(`/incidents/${id}`, payload).then(({ data }) => data)
export const getThreatIndicators = (params?: { q?: string; indicator_type?: string; enabled?: boolean; limit?: number }) =>
  api.get<ThreatIndicator[]>('/threat-indicators', { params }).then(({ data }) => data)
export const createThreatIndicator = (payload: { indicator_type: string; value: string; category?: string; description?: string; source?: string; confidence?: number; severity?: string }) =>
  api.post<ThreatIndicator>('/threat-indicators', payload).then(({ data }) => data)
export const disableThreatIndicator = (id: number) => api.delete(`/threat-indicators/${id}`)
export const getThreatMatches = () => api.get<ThreatMatch[]>('/threat-matches').then(({ data }) => data)
export const importThreatIndicators = (indicators: { indicator_type: string; value: string; source?: string; confidence?: number; severity?: string }[]) =>
  api.post('/threat-indicators/import', { indicators }).then(({ data }) => data)
export const createReport = (payload: { report_type: string; output_format: string; since: string; until: string }) =>
  api.post<ReportJob>('/reports', payload).then(({ data }) => data)
export const getReports = () => api.get<ReportJob[]>('/reports').then(({ data }) => data)
export const downloadReport = (id: number) => api.get<Blob>(`/reports/${id}/download`, { responseType: 'blob' }).then(({ data }) => data)
export const getAuditRecords = (limit = 100) =>
  api.get('/audit', { params: { limit } }).then(({ data }) => data as {
    id: number; actor: string; action: string; resource_type: string; resource_id: string | null;
    result: string; context: Record<string, unknown>; created_at: string;
  }[])
export const getSecurityPosture = () => api.get<{
  generated_at: string
  certification: false
  controls: { id: string; frameworks: string[]; status: string; description: string; evidence: string }[]
  notice: string
}>('/security-posture').then(({ data }) => data)
