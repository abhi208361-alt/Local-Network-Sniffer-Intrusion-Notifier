import axios from 'axios'
import type {
  Device, DeviceHistoryRecord, DeviceStats, DetectionExclusion, DetectionRule, DetectionStat, EventRecord,
  InterfaceInfo, Packet, Health, CaptureStatus,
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
