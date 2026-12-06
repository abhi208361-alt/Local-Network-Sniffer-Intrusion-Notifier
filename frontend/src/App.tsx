import { lazy, Suspense } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { Layout } from './components/Layout'
import { LoadingState } from './components/Panel'

const Dashboard = lazy(() => import('./pages/Dashboard').then((module) => ({ default: module.Dashboard })))
const DetectionRules = lazy(() => import('./pages/DetectionRules').then((module) => ({ default: module.DetectionRules })))
const Events = lazy(() => import('./pages/Events').then((module) => ({ default: module.Events })))
const Health = lazy(() => import('./pages/Health').then((module) => ({ default: module.Health })))
const Inventory = lazy(() => import('./pages/Inventory').then((module) => ({ default: module.Inventory })))
const Network = lazy(() => import('./pages/Network').then((module) => ({ default: module.Network })))
const PacketMonitor = lazy(() => import('./pages/PacketMonitor').then((module) => ({ default: module.PacketMonitor })))
const Reports = lazy(() => import('./pages/Reports').then((module) => ({ default: module.Reports })))
const TrafficAnalytics = lazy(() => import('./pages/TrafficAnalytics').then((module) => ({ default: module.TrafficAnalyticsPage })))
const Incidents = lazy(() => import('./pages/Incidents').then((module) => ({ default: module.Incidents })))
const ThreatIntelligence = lazy(() => import('./pages/ThreatIntelligence').then((module) => ({ default: module.ThreatIntelligence })))
const SecurityPosture = lazy(() => import('./pages/SecurityPosture').then((module) => ({ default: module.SecurityPosture })))

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Suspense fallback={<LoadingState />}><Dashboard /></Suspense>} />
          <Route path="interfaces" element={<Suspense fallback={<LoadingState />}><Network /></Suspense>} />
          <Route path="devices" element={<Suspense fallback={<LoadingState />}><Inventory /></Suspense>} />
          <Route path="packets" element={<Suspense fallback={<LoadingState />}><PacketMonitor /></Suspense>} />
          <Route path="alerts" element={<Suspense fallback={<LoadingState />}><Events /></Suspense>} />
          <Route path="rules" element={<Suspense fallback={<LoadingState />}><DetectionRules /></Suspense>} />
          <Route path="reports" element={<Suspense fallback={<LoadingState />}><Reports /></Suspense>} />
          <Route path="analytics" element={<Suspense fallback={<LoadingState />}><TrafficAnalytics /></Suspense>} />
          <Route path="incidents" element={<Suspense fallback={<LoadingState />}><Incidents /></Suspense>} />
          <Route path="intelligence" element={<Suspense fallback={<LoadingState />}><ThreatIntelligence /></Suspense>} />
          <Route path="security" element={<Suspense fallback={<LoadingState />}><SecurityPosture /></Suspense>} />
          <Route path="health" element={<Suspense fallback={<LoadingState />}><Health /></Suspense>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
