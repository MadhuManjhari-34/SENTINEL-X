
import { BrowserRouter, Routes, Route, NavLink, useLocation } from 'react-router-dom'
import {
  LayoutDashboard, ShieldAlert, Server, FileText,
  ChartNoAxesCombined, Settings, LogOut, Bell,
  Search, ChevronRight, Network, Activity, ShieldCheck
} from 'lucide-react'
import './App.css'

const navigation = [
  { label: 'Dashboard', path: '/', icon: LayoutDashboard },
  { label: 'Threats', path: '/threats', icon: ShieldAlert },
  { label: 'Assets', path: '/assets', icon: Server },
  { label: 'Analytics', path: '/analytics', icon: ChartNoAxesCombined },
  { label: 'Logs', path: '/logs', icon: FileText },
  { label: 'Reports', path: '/reports', icon: Activity },
]

const incidents = [
  { title: 'SYN Flood Indicator', source: '10.0.0.5', severity: 'CRITICAL', time: '2 min ago' },
  { title: 'Port Scan Indicator', source: '10.0.0.8', severity: 'HIGH', time: '8 min ago' },
  { title: 'Unusual Traffic Pattern', source: '192.0.2.14', severity: 'MEDIUM', time: '14 min ago' },
]

function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-icon"><ShieldCheck size={23} /></div>
        <div><strong>SENTINEL X</strong><small>CYBER DEFENSE LAB</small></div>
      </div>

      <div className="side-label">COMMAND WORKSPACE</div>

      <nav className="side-nav">
        {navigation.map(({ label, path, icon: Icon }) => (
          <NavLink key={path} to={path} end={path === '/'}>
            <Icon size={17} />
            <span>{label}</span>
            <ChevronRight className="nav-arrow" size={14} />
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-bottom">
        <div className="engine-status">
          <span className="status-light" />
          <div><strong>Detection Engine</strong><small>Local prototype</small></div>
        </div>
        <div className="analyst">
          <div className="analyst-avatar">A</div>
          <div><strong>Security Analyst</strong><small>LAB ACCESS</small></div>
          <LogOut size={15} />
        </div>
      </div>
    </aside>
  )
}

function Topbar() {
  const location = useLocation()
  const current = navigation.find(item => item.path === location.pathname)?.label || 'Dashboard'

  return (
    <header className="topbar">
      <div className="breadcrumb">SENTINEL X <span>/</span> {current.toUpperCase()}</div>
      <div className="topbar-actions">
        <span className="lab-indicator"><i /> LOCAL LAB</span>
        <button className="top-icon" aria-label="Search"><Search size={17} /></button>
        <button className="top-icon" aria-label="Notifications"><Bell size={17} /></button>
        <div className="top-avatar">A</div>
      </div>
    </header>
  )
}

function NetworkTopology() {
  const nodes = [
    { x: 50, y: 48, name: 'CORE', type: 'core' },
    { x: 20, y: 20, name: 'NODE 01', type: 'normal' },
    { x: 78, y: 20, name: 'NODE 02', type: 'danger' },
    { x: 18, y: 78, name: 'NODE 03', type: 'normal' },
    { x: 80, y: 76, name: 'NODE 04', type: 'danger' },
    { x: 50, y: 12, name: 'NODE 05', type: 'normal' },
    { x: 50, y: 88, name: 'NODE 06', type: 'normal' },
  ]

  return (
    <section className="panel topology-panel">
      <div className="panel-heading">
        <div><span className="eyebrow">NETWORK VISIBILITY</span><h2>Live network topology</h2></div>
        <span className="live-chip"><i /> LAB SIMULATION</span>
      </div>
      <div className="topology-map">
        <svg viewBox="0 0 100 100" preserveAspectRatio="none">
          {nodes.slice(1).map((node, i) => (
            <line key={i} x1="50" y1="48" x2={node.x} y2={node.y} />
          ))}
        </svg>
        {nodes.map(node => (
          <div key={node.name} className={`topology-node ${node.type}`} style={{ left: `${node.x}%`, top: `${node.y}%` }}>
            <span className="node-pulse"><Network size={node.type === 'core' ? 17 : 13} /></span>
            <small>{node.name}</small>
          </div>
        ))}
        <div className="topology-legend"><span /> HEALTHY NODE <span className="legend-threat" /> FLAGGED NODE</div>
      </div>
    </section>
  )
}

function IncidentPanel() {
  return (
    <section className="panel incident-panel">
      <div className="panel-heading">
        <div><span className="eyebrow">SECURITY MONITORING</span><h2>Critical incidents</h2></div>
        <ShieldAlert size={18} className="purple-icon" />
      </div>
      {incidents.map(item => (
        <div className="incident-item" key={item.title}>
          <div className={`incident-symbol ${item.severity.toLowerCase()}`}><ShieldAlert size={16} /></div>
          <div className="incident-copy">
            <strong>{item.title}</strong>
            <small>{item.source} · {item.time}</small>
          </div>
          <span className={`severity ${item.severity.toLowerCase()}`}>{item.severity}</span>
        </div>
      ))}
      <p className="panel-note">Detection indicators require analyst validation.</p>
    </section>
  )
}

function Dashboard() {
  return (
    <>
      <div className="page-title">
        <div><span className="eyebrow">SECURITY OPERATIONS / OVERVIEW</span><h1>Command Centre</h1><p>Your unified view of network activity and security events.</p></div>
        <span className="session-chip">◷ &nbsp; LAB SESSION · DEC 30, 2026</span>
      </div>

      <section className="hero-panel">
        <div className="hero-copy">
          <span className="eyebrow"><i /> DEFENSE OVERVIEW</span>
          <h2>See the threats.<br /><em>Protect the network.</em></h2>
          <p>Monitor network activity, investigate suspicious behaviour and understand emerging security indicators.</p>
          <NavLink to="/threats" className="hero-button">Explore threats <ChevronRight size={15} /></NavLink>
        </div>
        <div className="hero-emblem"><div className="emblem-ring ring-one" /><div className="emblem-ring ring-two" /><div className="emblem-core">SX</div></div>
      </section>

      <section className="stats-grid">
        {[
          { label: 'EVENTS PROCESSED', value: '10', note: 'Lab events analysed', icon: Activity, color: 'cyan' },
          { label: 'DETECTION INDICATORS', value: '02', note: 'Patterns identified', icon: ShieldAlert, color: 'purple' },
          { label: 'HIGH SEVERITY', value: '01', note: 'Requires investigation', icon: ShieldAlert, color: 'wine' },
          { label: 'ENGINE STATUS', value: 'Ready', note: 'Local detection engine', icon: ShieldCheck, color: 'green' },
        ].map(item => {
          const Icon = item.icon
          return <div className={`stat-card ${item.color}`} key={item.label}>
            <div className="stat-top"><span>{item.label}</span><Icon size={17} /></div>
            <strong>{item.value}</strong><small>{item.note}</small>
          </div>
        })}
      </section>

      <section className="dashboard-grid">
        <NetworkTopology />
        <IncidentPanel />
      </section>

      <section className="bottom-grid">
        <div className="panel mini-panel">
          <span className="eyebrow">ALERT OVERVIEW</span><h2>Detection summary</h2>
          <div className="alert-bars">
            <div><i style={{ height: '85%' }} /><small>Critical</small></div>
            <div><i style={{ height: '55%' }} /><small>High</small></div>
            <div><i style={{ height: '35%' }} /><small>Medium</small></div>
            <div><i style={{ height: '20%' }} /><small>Info</small></div>
          </div>
          <p className="panel-note">Illustrative severity distribution · Lab data</p>
        </div>
        <div className="panel mini-panel">
          <span className="eyebrow">THREAT INTELLIGENCE</span><h2>Threat indicators</h2>
          <div className="threat-line"><span>Network scanning</span><b>Detected</b></div>
          <div className="threat-line"><span>SYN activity</span><b>Flagged</b></div>
          <div className="threat-line"><span>IOC enrichment</span><b>Pending</b></div>
          <p className="panel-note">IOC feed integration pending.</p>
        </div>
        <div className="panel mini-panel">
          <span className="eyebrow">ASSET HEALTH</span><h2>Lab infrastructure</h2>
          <div className="asset-line"><span>Detection engine</span><b>Ready</b></div>
          <div className="asset-line"><span>Event dataset</span><b>Loaded</b></div>
          <div className="asset-line"><span>Threat feeds</span><b>Pending</b></div>
          <p className="panel-note">Local prototype environment.</p>
        </div>
      </section>
    </>
  )
}

function SectionPage({ title, description }: { title: string; description: string }) {
  return (
    <div className="section-page">
      <span className="eyebrow">SENTINEL X / SECURITY WORKSPACE</span>
      <h1>{title}</h1>
      <p>{description}</p>
      <div className="panel coming-panel">
        <ShieldCheck size={34} />
        <h2>{title} workspace</h2>
        <p>This section is created. Its analysis tools and backend integration are the next development tasks.</p>
        <span className="live-chip">LOCAL LAB · DEVELOPMENT</span>
      </div>
    </div>
  )
}

function AppLayout() {
  return (
    <div className="app-shell">
      <Sidebar />
      <main className="workspace">
        <Topbar />
        <div className="page-content">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/threats" element={<SectionPage title="Threat Intelligence" description="Investigate indicators, suspicious behaviour and threat context." />} />
            <Route path="/assets" element={<SectionPage title="Asset Intelligence" description="Review lab assets and infrastructure health." />} />
            <Route path="/analytics" element={<SectionPage title="Traffic Analytics" description="Explore network events, protocols and traffic patterns." />} />
            <Route path="/logs" element={<SectionPage title="Investigation Logs" description="Review detection events and investigation evidence." />} />
            <Route path="/reports" element={<SectionPage title="Incident Reports" description="Review security findings and incident summaries." />} />
            <Route path="*" element={<SectionPage title="Page not found" description="The requested workspace does not exist." />} />
          </Routes>
        </div>
        <footer className="app-footer"><strong>SENTINEL X</strong> AUTONOMOUS CYBER DEFENSE LAB <span>LOCAL DEMONSTRATION DATA · V1.0</span></footer>
      </main>
    </div>
  )
}

function App() {
  return <BrowserRouter><AppLayout /></BrowserRouter>
}

export default App
