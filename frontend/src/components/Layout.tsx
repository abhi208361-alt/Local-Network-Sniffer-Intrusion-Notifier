import { Activity, AlertTriangle, Boxes, ChartNoAxesCombined, FileText, HeartPulse, Network, Radio, Shield, SlidersHorizontal, BriefcaseBusiness, ChartLine, Fingerprint, ClipboardCheck } from 'lucide-react'
import { NavLink, Outlet } from 'react-router-dom'

const navigation = [
  { to: '/', label: 'Overview', icon: ChartNoAxesCombined, end: true },
  { to: '/interfaces', label: 'Interfaces', icon: Network },
  { to: '/devices', label: 'Device inventory', icon: Boxes },
  { to: '/packets', label: 'Packet monitor', icon: Radio },
  { to: '/alerts', label: 'Security events', icon: AlertTriangle },
  { to: '/rules', label: 'Detection rules', icon: SlidersHorizontal },
  { to: '/analytics', label: 'Traffic analytics', icon: ChartLine },
  { to: '/incidents', label: 'Incidents', icon: BriefcaseBusiness },
  { to: '/intelligence', label: 'Threat intelligence', icon: Fingerprint },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/security', label: 'Audit & posture', icon: ClipboardCheck },
  { to: '/health', label: 'System health', icon: HeartPulse },
]

export function Layout() {
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Shield size={22} /></div>
          <div><strong>LOCAL SENTINEL</strong><span>Network monitor</span></div>
        </div>
        <div className="nav-caption">MONITORING</div>
        <nav aria-label="Main navigation">
          {navigation.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end} className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}>
              <Icon size={17} strokeWidth={1.8} /><span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-note">
          <span className="status-dot" /> Local API
          <small>Loopback connection only</small>
        </div>
      </aside>
      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb"><Activity size={15} /> DEFENSIVE MONITORING</div>
          <div className="topbar-status"><span className="status-dot" /> Detection only</div>
        </header>
        <div className="page-content"><Outlet /></div>
      </main>
    </div>
  )
}
