import axios from 'axios'
import type { Device, EventRecord, InterfaceInfo, Packet, Health, CaptureStatus } from './types'

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL ?? '/api',
  timeout: 8000,
})

export const getDevices = () => api.get<Device[]>('/devices').then(({ data }) => data)
export const getEvents = () => api.get<EventRecord[]>('/events').then(({ data }) => data)
export const getPackets = () => api.get<Packet[]>('/packets').then(({ data }) => data)
export const getInterfaces = () => api.get<InterfaceInfo[]>('/interfaces').then(({ data }) => data)
export const getHealth = () => api.get<Health>('/health').then(({ data }) => data)
export const getCaptureStatus = () => api.get<CaptureStatus>('/capture').then(({ data }) => data)
