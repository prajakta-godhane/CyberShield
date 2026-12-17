import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import axios from "axios";
import {
  Activity, AlertTriangle, ArrowDownToLine, ArrowDownUp, Bell, Check,
  ChevronRight, CircleHelp, Clock3, Database, Download,
  Filter, LayoutDashboard, Laptop, Monitor, Network, RefreshCw,
  Search, Settings, Shield, ShieldAlert,
  Sparkles, X, Zap
} from "lucide-react";
import {
  Area, AreaChart, CartesianGrid, Cell, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis
} from "recharts";
import "./App.css";

const api = axios.create({ baseURL: "/api" });
let csrfTokenValue = "";
api.interceptors.request.use((config) => {
  if (["post", "put", "patch", "delete"].includes(config.method?.toLowerCase()) && csrfTokenValue) {
    config.headers["X-CSRF-Token"] = csrfTokenValue;
  }
  return config;
});
const PAGES = {
  overview: { title: "Security overview", subtitle: "A live view of your network posture and recent activity.", icon: LayoutDashboard },
  devices: { title: "Monitored devices", subtitle: "Registered sensors and their latest capture status.", icon: Monitor },
  alerts: { title: "Security alerts", subtitle: "Investigate model predictions linked to captured traffic.", icon: ShieldAlert },
  network: { title: "Network activity", subtitle: "Inspect captured flows, protocols, and model outcomes.", icon: Network },
  validation: { title: "Model validation", subtitle: "Measure live performance from independently reviewed flow labels.", icon: Check },
  settings: { title: "Workspace settings", subtitle: "Control refresh behavior and review connected services.", icon: Settings },
};
const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "devices", label: "Devices", icon: Monitor },
  { id: "alerts", label: "Security alerts", icon: ShieldAlert },
  { id: "network", label: "Network activity", icon: Activity },
  { id: "validation", label: "Model validation", icon: Check },
];
const CHART_COLORS = ["#55d6b0", "#72a8ff", "#a38cff", "#f2b76a", "#71849c"];

function pageFromHash() {
  const page = window.location.hash.replace(/^#\/?/, "");
  return Object.hasOwn(PAGES, page) ? page : "overview";
}

function App() {
  const [page, setPage] = useState(pageFromHash);
  const [authStatus, setAuthStatus] = useState("checking");
  const [currentUser, setCurrentUser] = useState(null);
  const [authError, setAuthError] = useState("");
  const [agents, setAgents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [health, setHealth] = useState(null);
  const [networkFlows, setNetworkFlows] = useState([]);
  const [networkSummary, setNetworkSummary] = useState({ protocol_counts: {}, prediction_summary: {} });
  const [modelValidation, setModelValidation] = useState(null);
  const [alertSummary, setAlertSummary] = useState({ total: 0, attacks: 0, normal: 0, live: 0, withoutOutcome: 0 });
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);
  const [clockNow, setClockNow] = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(() => localStorage.getItem("cybershield-auto-refresh") !== "false");
  const [refreshInterval, setRefreshInterval] = useState(() => {
    const saved = Number(localStorage.getItem("cybershield-refresh-seconds"));
    return [5, 10, 30].includes(saved) ? saved : 5;
  });
  const [alertFilter, setAlertFilter] = useState("All alerts");
  const [alertSearch, setAlertSearch] = useState("");
  const [flowSearch, setFlowSearch] = useState("");
  const [protocolFilter, setProtocolFilter] = useState("All protocols");
  const [selectedAgent, setSelectedAgent] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [selectedFlow, setSelectedFlow] = useState(null);
  const [reviewer, setReviewer] = useState(() => localStorage.getItem("cybershield-reviewer") || "");
  const refreshInFlight = useRef(false);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const [csrf, auth] = await Promise.all([api.get("/auth/csrf"), api.get("/auth/session")]);
        csrfTokenValue = csrf.data.csrf_token || "";
        if (!mounted) return;
        setCurrentUser(auth.data.authenticated ? auth.data : null);
        setAuthStatus(auth.data.authenticated ? "authenticated" : "unauthenticated");
        if (!auth.data.authenticated) setLoading(false);
      } catch {
        if (mounted) {
          setAuthStatus("unavailable");
          setAuthError("Cannot reach the CyberShield API. Check that the API is running.");
          setLoading(false);
        }
      }
    })();
    return () => { mounted = false; };
  }, []);

  const fetchDashboardData = useCallback(async () => {
    if (authStatus !== "authenticated" || refreshInFlight.current) return;
    refreshInFlight.current = true;
    setRefreshing(true);
    const results = await Promise.allSettled([
      api.get("/health"), api.get("/agents"), api.get("/alerts"),
      api.get("/network-flows"), api.get("/model-validation")
    ]);
    if (results[0].status === "fulfilled") setHealth(results[0].value.data);
    if (results[1].status === "fulfilled") setAgents(results[1].value.data.agents || []);
    if (results[2].status === "fulfilled") {
      const result = results[2].value.data;
      setAlerts(result.alerts || []);
      setAlertSummary({
        total: result.total_alerts || 0,
        attacks: result.attack_alerts || 0,
        normal: result.normal_alerts || 0,
        live: result.live_alerts || 0,
        withoutOutcome: result.alerts_without_flow_outcome || 0,
      });
    }
    if (results[3].status === "fulfilled") {
      const result = results[3].value.data;
      setNetworkFlows(result.flows || []);
      setNetworkSummary({
        ...result,
        protocol_counts: result.protocol_counts || {},
        prediction_summary: result.prediction_summary || {},
      });
    }
    if (results[4].status === "fulfilled") setModelValidation(results[4].value.data);
    const failed = results.filter((result) => result.status === "rejected");
    const dbUnavailable = results[0].status === "fulfilled"
      && results[0].value.data.database_status === "unavailable";
    setError(dbUnavailable
      ? "The API is reachable, but the database is unavailable."
      : failed.length
        ? `${failed.length} live data source${failed.length === 1 ? " is" : "s are"} unavailable. Check the API and database.`
        : "");
    setLoading(false);
    setRefreshing(false);
    refreshInFlight.current = false;
    setLastUpdated(new Date());
    setClockNow(Date.now());
  }, [authStatus]);

  useEffect(() => {
    if (authStatus !== "authenticated") return undefined;
    const firstLoad = window.setTimeout(fetchDashboardData, 0);
    if (!autoRefresh) return undefined;
    const timer = window.setInterval(fetchDashboardData, refreshInterval * 1000);
    return () => { window.clearTimeout(firstLoad); window.clearInterval(timer); };
  }, [authStatus, autoRefresh, fetchDashboardData, refreshInterval]);

  useEffect(() => {
    const timer = window.setInterval(() => setClockNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    const onHashChange = () => setPage(pageFromHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    if (!selectedAlert) return undefined;
    const onEscape = (event) => event.key === "Escape" && setSelectedAlert(null);
    window.addEventListener("keydown", onEscape);
    return () => window.removeEventListener("keydown", onEscape);
  }, [selectedAlert]);

  const navigateTo = (nextPage) => {
    if (!Object.hasOwn(PAGES, nextPage)) return;
    window.location.hash = nextPage;
    setPage(nextPage);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const predictionSummary = networkSummary.prediction_summary || {};
  const pageInfo = PAGES[page];
  const pageTimestamp = lastUpdated
    ? `${Math.max(0, Math.floor((clockNow - lastUpdated.getTime()) / 1000))}s ago`
    : "Waiting for first update";
  const agentName = (id) => agents.find((agent) => agent.agent_id === id)?.hostname || id || "Unknown device";
  const alertsFiltered = useMemo(() => alerts.filter((alert) => {
    const name = (agents.find((agent) => agent.agent_id === alert.agent_id)?.hostname || alert.agent_id || "unknown device").toLowerCase();
    const query = alertSearch.toLowerCase().trim();
    const sourceLive = alert.event_source === "live_capture";
    const matchesFilter = alertFilter === "All alerts"
      || (alertFilter === "Live capture" && sourceLive)
      || (alertFilter === "Historical" && !sourceLive)
      || (alertFilter === "High model score" && Number(alert.probability) >= 0.9);
    const matchesQuery = !query || name.includes(query) || String(alert.alert_id).includes(query);
    return matchesFilter && matchesQuery;
  }), [alerts, alertFilter, alertSearch, agents]);
  const flowsFiltered = useMemo(() => networkFlows.filter((flow) => {
    const query = flowSearch.toLowerCase().trim();
    const matchesProtocol = protocolFilter === "All protocols" || flow.protocol === protocolFilter;
    const haystack = `${flow.source_ip} ${flow.destination_ip} ${flow.hostname} ${flow.capture_id} ${flow.protocol}`.toLowerCase();
    return matchesProtocol && (!query || haystack.includes(query));
  }), [networkFlows, flowSearch, protocolFilter]);
  const protocolData = Object.entries(networkSummary.protocol_counts || {})
    .map(([name, value]) => ({ name, value: Number(value) }))
    .sort((a, b) => b.value - a.value);
  const trafficData = useMemo(() => makeTrafficTrend(networkFlows), [networkFlows]);
  const liveDevices = agents.filter((agent) => agent.status === "Online").length;
  const setRefresh = (enabled) => {
    localStorage.setItem("cybershield-auto-refresh", String(enabled));
    setAutoRefresh(enabled);
  };
  const setIntervalSeconds = (seconds) => {
    localStorage.setItem("cybershield-refresh-seconds", String(seconds));
    setRefreshInterval(seconds);
  };

  const handleLogin = async (credentials) => {
    setAuthError("");
    try {
      const result = await api.post("/auth/login", credentials);
      csrfTokenValue = result.data.csrf_token || csrfTokenValue;
      setCurrentUser(result.data);
      setAuthStatus("authenticated");
      setLoading(true);
    } catch (reason) {
      setAuthError(reason.response?.data?.error || "Login failed. Check your credentials and try again.");
    }
  };

  const handleLogout = async () => {
    try { await api.post("/auth/logout"); } finally {
      setCurrentUser(null);
      setAuthStatus("unauthenticated");
      setLoading(false);
      setAgents([]); setAlerts([]); setNetworkFlows([]); setModelValidation(null);
    }
  };

  const saveFlowReview = async (review) => {
    await api.post("/flow-reviews", review);
    localStorage.setItem("cybershield-reviewer", review.reviewer);
    setReviewer(review.reviewer);
    setSelectedFlow(null);
    await fetchDashboardData();
  };

  const exportFlows = () => {
    const columns = ["flow_id", "capture_id", "session_id", "protocol", "source_ip", "source_port", "destination_ip", "destination_port", "total_packets", "total_bytes", "duration", "model_prediction", "attack_probability"];
    const quote = (value) => `"${String(value ?? "").replaceAll('"', '""')}"`;
    const csv = [columns.join(","), ...flowsFiltered.map((flow) => columns.map((column) => quote(column === "capture_id" ? flow[column] : flow[column])).join(","))].join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "cybershield-network-flows.csv";
    link.click();
    URL.revokeObjectURL(url);
  };

  if (authStatus === "checking") return <div className="auth-loading"><RefreshCw size={22} className="spin" /><span>Checking your secure session…</span></div>;
  if (authStatus !== "authenticated") return <LoginScreen error={authError} unavailable={authStatus === "unavailable"} onSubmit={handleLogin} />;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <button className="brand" type="button" onClick={() => navigateTo("overview")} aria-label="CyberShield overview">
          <span className="brand-mark"><Shield size={22} strokeWidth={2.2} /></span>
          <span className="brand-copy"><strong>CyberShield</strong><small>NETWORK DEFENSE</small></span>
        </button>
        <div className="nav-label">WORKSPACE</div>
        <nav className="primary-nav" aria-label="Main navigation">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button key={id} className={`nav-item ${page === id ? "active" : ""}`} type="button" onClick={() => navigateTo(id)} aria-label={label} title={label} aria-current={page === id ? "page" : undefined}>
              <Icon size={18} /><span>{label}</span>{id === "alerts" && alertSummary.live > 0 && <em>{alertSummary.live}</em>}
            </button>
          ))}
        </nav>
        <div className="sidebar-divider" />
        <button className={`nav-item ${page === "settings" ? "active" : ""}`} type="button" onClick={() => navigateTo("settings")} aria-label="Settings" title="Settings" aria-current={page === "settings" ? "page" : undefined}>
          <Settings size={18} /><span>Settings</span>
        </button>
        <div className="sidebar-spacer" />
        <div className="sidebar-health">
          <span className={`health-orb ${health?.status === "healthy" ? "is-online" : ""}`} />
          <div><strong>{health?.status === "healthy" ? "System operational" : "Checking services"}</strong><small>{health?.database_status === "available" ? "API and database connected" : "Waiting for service status"}</small></div>
          <ChevronRight size={15} />
        </div>
        <div className="sidebar-version">CyberShield · Live workspace</div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumbs"><span>Workspace</span><ChevronRight size={14} /><strong>{pageInfo.title}</strong></div>
          <div className="top-actions">
            <div className={`capture-pill ${health?.demo_mode ? "demo" : health?.sensor_status === "online" ? "online" : ""}`}><span className="status-dot" />{health?.demo_mode ? "Sample replay" : health?.sensor_status === "online" ? "Capture live" : "Capture offline"}</div>
            <button className="icon-button" type="button" onClick={fetchDashboardData} disabled={refreshing} aria-label="Refresh data" title="Refresh data"><RefreshCw size={17} className={refreshing ? "spin" : ""} /></button>
            <button className="icon-button notification-button" type="button" onClick={() => navigateTo("alerts")} aria-label="View security alerts" title="View alerts"><Bell size={17} />{alertSummary.live > 0 && <i />}</button>
            <div className="profile-chip"><span>{(currentUser?.username || "U").slice(0, 2).toUpperCase()}</span><div><strong>{currentUser?.username || "User"}</strong><small>{currentUser?.role || "analyst"}</small></div><button className="text-link logout-button" type="button" onClick={handleLogout}>Sign out</button></div>
          </div>
        </header>

        <div className="page-heading">
          <div><div className="eyebrow"><span className="eyebrow-line" />CYBERSHIELD / {page.toUpperCase()}</div><h1>{pageInfo.title}</h1><p>{pageInfo.subtitle}</p></div>
          <div className="updated-meta"><Clock3 size={14} /><span>{refreshing ? "Syncing live data…" : `Updated ${pageTimestamp}`}</span>{autoRefresh && <span className="refresh-countdown">· refreshes every {refreshInterval}s</span>}</div>
        </div>

        {health?.demo_mode && <div className="demo-banner"><strong>DEMO MODE</strong><span>Replayed UNSW-NB15 sample flows with synthetic IP addresses. No live device traffic is connected.</span></div>}
        {error && <div className="error-banner"><AlertTriangle size={16} /><span>{error}</span><button type="button" onClick={fetchDashboardData}>Retry</button></div>}
        {loading ? <div className="loading-state"><RefreshCw size={22} className="spin" /><span>Connecting to live security services…</span></div> : (
          <div className="page-view" key={page}>
            {page === "overview" && <OverviewPage
              agents={agents} alerts={alerts} health={health} networkFlows={networkFlows}
              networkSummary={networkSummary} predictionSummary={predictionSummary}
              alertSummary={alertSummary} protocolData={protocolData} trafficData={trafficData}
              liveDevices={liveDevices} onNavigate={navigateTo} onOpenAlert={setSelectedAlert}
              agentName={agentName} formatTime={formatTime}
            />}
            {page === "devices" && <DevicesPage agents={agents} flows={networkFlows} alerts={alerts} selectedAgent={selectedAgent} setSelectedAgent={setSelectedAgent} formatTime={formatTime} />}
            {page === "alerts" && <AlertsPage alerts={alertsFiltered} summary={alertSummary} predictionSummary={predictionSummary} search={alertSearch} setSearch={setAlertSearch} filter={alertFilter} setFilter={setAlertFilter} onOpenAlert={setSelectedAlert} agentName={agentName} formatTime={formatTime} />}
            {page === "network" && <NetworkPage flows={flowsFiltered} summary={networkSummary} allFlowCount={networkFlows.length} search={flowSearch} setSearch={setFlowSearch} protocolFilter={protocolFilter} setProtocolFilter={setProtocolFilter} protocolData={protocolData} exportFlows={exportFlows} formatTime={formatTime} onReview={setSelectedFlow} />}
            {page === "validation" && <ModelValidationPage validation={modelValidation} flows={networkFlows} onReview={setSelectedFlow} formatTime={formatTime} onRefresh={fetchDashboardData} />}
            {page === "settings" && <SettingsPage health={health} agents={agents} autoRefresh={autoRefresh} setAutoRefresh={setRefresh} refreshInterval={refreshInterval} setRefreshInterval={setIntervalSeconds} lastUpdated={lastUpdated} formatTime={formatTime} />}
          </div>
        )}
        <footer className="app-footer"><span>CyberShield</span><span>Live telemetry · predictions require analyst review</span><button type="button" onClick={() => navigateTo("settings")}><CircleHelp size={14} /> Help & settings</button></footer>
      </main>

      {selectedAlert && <AlertDialog alert={selectedAlert} deviceName={agentName(selectedAlert.agent_id)} onClose={() => setSelectedAlert(null)} />}
      {selectedFlow && <FlowReviewDialog flow={selectedFlow} reviewer={reviewer} onClose={() => setSelectedFlow(null)} onSubmit={saveFlowReview} />}
    </div>
  );
}

function LoginScreen({ error, unavailable, onSubmit }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const submit = async (event) => {
    event.preventDefault();
    setSubmitting(true);
    await onSubmit({ username, password });
    setSubmitting(false);
  };
  return <main className="auth-shell"><section className="auth-card"><div className="brand-mark auth-brand-mark"><Shield size={22} /></div><div className="eyebrow">CYBERSHIELD · SECURE WORKSPACE</div><h1>Sign in</h1><p>Use your dashboard account to access network telemetry.</p>{unavailable ? <div className="auth-error" role="alert">{error}</div> : <form className="auth-form" onSubmit={submit}><label>Username<input autoComplete="username" required value={username} onChange={(event) => setUsername(event.target.value)} /></label><label>Password<input type="password" autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)} /></label>{error && <div className="auth-error" role="alert">{error}</div>}<button className="button-primary" type="submit" disabled={submitting}>{submitting ? "Signing in…" : "Sign in securely"}</button></form>}<small>Dashboard data is available only to authenticated users.</small></section></main>;
}

function OverviewPage({ agents, alerts, health, networkFlows, networkSummary, predictionSummary, alertSummary, protocolData, trafficData, liveDevices, onNavigate, onOpenAlert, agentName, formatTime }) {
  const recentAlerts = alerts.slice(0, 5);
  const model = health?.model || "Model status unavailable";
  return <>
    <section className="hero-card">
      <div className="hero-glow" />
      <div className="hero-copy"><div className="hero-kicker"><Sparkles size={14} />{health?.demo_mode ? "REPLAYED SAMPLE DATA" : "LIVE SECURITY POSTURE"}</div><h2>Your network at a glance.</h2><p>{health?.demo_mode ? "This workspace shows replayed UNSW-NB15 sample flows with synthetic endpoints." : `Capture is ${health?.sensor_status === "online" ? "running and reporting new flow data." : "not currently reporting fresh flow data."} Review new predictions and inspect the underlying captured traffic.`}</p><div className="hero-actions"><button className="button-primary" type="button" onClick={() => onNavigate("network")}><Activity size={16} /> Explore network activity</button><button className="button-quiet" type="button" onClick={() => onNavigate("alerts")}>Review alerts <ChevronRight size={15} /></button></div></div>
      <div className="hero-model"><div className="model-orbit"><Shield size={28} /></div><span>ACTIVE MODEL</span><strong>{model}</strong><small><span className="status-dot" /> Inference service ready</small></div>
    </section>

    <section className="metric-grid">
      <MetricCard label="Monitored devices" value={agents.length} note={`${liveDevices} reporting live`} icon={<Monitor />} tone="blue" action={() => onNavigate("devices")} />
      <MetricCard label="Captured flows" value={formatNumber(networkSummary.total_flows)} note={`${networkSummary.returned_flows || networkFlows.length} recent rows loaded`} icon={<Network />} tone="violet" action={() => onNavigate("network")} />
      <MetricCard label="Scored flows" value={formatNumber(predictionSummary.scored_flows)} note="Outcomes saved with current API version" icon={<Zap />} tone="amber" action={() => onNavigate("network")} />
      <MetricCard label="Alert events" value={formatNumber(alertSummary.total)} note={`${alertSummary.live} linked to live capture`} icon={<ShieldAlert />} tone="rose" action={() => onNavigate("alerts")} />
    </section>

    <section className="chart-grid">
      <div className="surface-card chart-card traffic-chart-card"><SectionHeading eyebrow="ACTIVITY" title="Captured flow activity" action="Open network" onAction={() => onNavigate("network")} /><div className="chart-subtitle">Flow records in the latest sample, grouped by capture time</div><div className="chart-box"><ResponsiveContainer width="100%" height="100%"><AreaChart data={trafficData} margin={{ top: 12, right: 12, bottom: 0, left: -22 }}><defs><linearGradient id="flowGradient" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#4dd8b0" stopOpacity={0.3} /><stop offset="95%" stopColor="#4dd8b0" stopOpacity={0} /></linearGradient></defs><CartesianGrid vertical={false} stroke="#1d2c42" strokeDasharray="4 5" /><XAxis dataKey="time" axisLine={false} tickLine={false} tick={{ fill: "#7688a0", fontSize: 11 }} /><YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: "#7688a0", fontSize: 11 }} /><Tooltip contentStyle={tooltipStyle} /><Area type="monotone" dataKey="flows" name="Flows" stroke="#4dd8b0" strokeWidth={2.5} fill="url(#flowGradient)" activeDot={{ r: 5, fill: "#a8ffe3" }} /></AreaChart></ResponsiveContainer></div><div className="chart-footnote"><span className="legend-dot mint" /> Latest {networkFlows.length} records <span className="chart-note-muted">· Refreshes from the API</span></div></div>
      <div className="surface-card protocol-chart-card"><SectionHeading eyebrow="PROTOCOLS" title="Traffic composition" action="View all" onAction={() => onNavigate("network")} /><div className="donut-wrap"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={protocolData} dataKey="value" nameKey="name" innerRadius={66} outerRadius={93} paddingAngle={3} stroke="none">{protocolData.map((item, index) => <Cell key={item.name} fill={CHART_COLORS[index % CHART_COLORS.length]} />)}</Pie><Tooltip contentStyle={tooltipStyle} /></PieChart></ResponsiveContainer><div className="donut-center"><strong>{formatNumber(networkSummary.total_flows)}</strong><small>total flows</small></div></div><div className="protocol-legend">{protocolData.slice(0, 4).map((item, index) => <div key={item.name}><span><i style={{ background: CHART_COLORS[index % CHART_COLORS.length] }} />{item.name}</span><strong>{formatNumber(item.value)}</strong></div>)}{protocolData.length === 0 && <EmptyState title="No protocol data yet" copy="A protocol breakdown will appear after the first upload." />}</div></div>
    </section>

    <section className="lower-grid">
      <div className="surface-card table-card"><SectionHeading eyebrow="RECENT ACTIVITY" title="Latest alerts" action="View alerts" onAction={() => onNavigate("alerts")} />{recentAlerts.length ? <div className="compact-alert-list">{recentAlerts.map((alert) => <button className="compact-alert" type="button" key={alert.alert_id} onClick={() => onOpenAlert(alert)}><span className="alert-state-icon"><ShieldAlert size={16} /></span><span className="compact-alert-main"><strong>Prediction above threshold</strong><small>{agentName(alert.agent_id)} · {formatTime(alert.created_at)}</small></span><span className="confidence">{(Number(alert.probability) * 100).toFixed(1)}%</span><ChevronRight size={15} /></button>)}</div> : <EmptyState title="No alert events" copy="A row appears here when a scored flow crosses the model threshold." />}</div>
      <div className="surface-card health-card"><SectionHeading eyebrow="SERVICES" title="System status" action="Manage" onAction={() => onNavigate("settings")} /><HealthItem label="Capture agent" detail={health?.sensor_status === "online" ? "Fresh flow uploads received" : "No fresh uploads"} ok={health?.sensor_status === "online"} /><HealthItem label="Flask API" detail={health?.status === "healthy" ? "Operational" : "Unavailable"} ok={health?.status === "healthy"} /><HealthItem label="Database" detail={health?.database_status === "available" ? "Connected" : "Unavailable"} ok={health?.database_status === "available"} /><HealthItem label="Prediction model" detail={model} ok={Boolean(health?.model)} /><div className="health-callout"><ArrowDownUp size={15} /><span>{predictionSummary.scored_flows ? `${formatNumber(predictionSummary.attack_predictions)} attack and ${formatNumber(predictionSummary.normal_predictions)} normal outcomes recorded.` : "Prediction outcomes will appear here for captures processed after the outcome tracking update."}</span></div></div>
    </section>
  </>;
}

function DevicesPage({ agents, flows, alerts, selectedAgent, setSelectedAgent, formatTime }) {
  const deviceFlows = selectedAgent ? flows.filter((flow) => flow.agent_id === selectedAgent.agent_id) : [];
  const deviceAlerts = selectedAgent ? alerts.filter((alert) => alert.agent_id === selectedAgent.agent_id) : [];
  return <>
    <section className="metric-grid three-metrics"><MetricCard label="Registered devices" value={agents.length} note="Known capture agents" icon={<Monitor />} tone="blue" /><MetricCard label="Currently online" value={agents.filter((item) => item.status === "Online").length} note="Fresh upload in the last 3 minutes" icon={<WifiIcon />} tone="mint" /><MetricCard label="Devices with alerts" value={new Set(alerts.map((item) => item.agent_id)).size} note="From the latest alert sample" icon={<ShieldAlert />} tone="rose" /></section>
    <section className="surface-card table-card"><SectionHeading eyebrow="SENSOR INVENTORY" title="Registered devices" detail="Select a device to inspect its activity." /><div className="table-wrap"><table><thead><tr><th>DEVICE</th><th>IP ADDRESS</th><th>PLATFORM</th><th>STATUS</th><th>LAST SEEN</th><th /></tr></thead><tbody>{agents.map((agent) => <tr key={agent.agent_id} className={selectedAgent?.agent_id === agent.agent_id ? "selected-row" : ""}><td><div className="device-name-cell"><span className="device-avatar"><Laptop size={17} /></span><span><strong>{agent.hostname}</strong><small>{agent.agent_id}</small></span></div></td><td>{agent.ip_address || "—"}</td><td>{agent.operating_system || "—"}</td><td><span className={`status-label ${agent.status === "Online" ? "success" : "muted"}`}><i />{agent.status || "Unknown"}</span></td><td>{formatTime(agent.last_seen)}</td><td><button className="row-action" type="button" onClick={() => setSelectedAgent(agent)}>Details <ChevronRight size={14} /></button></td></tr>)}{agents.length === 0 && <tr><td colSpan="6"><EmptyState title="No devices registered" copy="Start the capture agent to add this computer." /></td></tr>}</tbody></table></div></section>
    {selectedAgent && <section className="device-inspector surface-card"><div className="inspector-heading"><div className="device-avatar large"><Laptop size={21} /></div><div><div className="eyebrow">DEVICE DETAIL</div><h2>{selectedAgent.hostname}</h2><p>{selectedAgent.ip_address} · {selectedAgent.operating_system}</p></div><button className="icon-button small" type="button" onClick={() => setSelectedAgent(null)} aria-label="Close device details"><X size={16} /></button></div><div className="inspector-metrics"><MiniMetric label="Agent status" value={selectedAgent.status || "Unknown"} /><MiniMetric label="Recent flow rows" value={deviceFlows.length} /><MiniMetric label="Linked alerts" value={deviceAlerts.length} /><MiniMetric label="Last seen" value={formatTime(selectedAgent.last_seen)} /></div><p className="muted-copy">Capture flows are aggregated by session and may not represent each individual packet. Prediction alerts are model outputs and need analyst review.</p></section>}
  </>;
}

function AlertsPage({ alerts, summary, predictionSummary, search, setSearch, filter, setFilter, onOpenAlert, agentName, formatTime }) {
  const liveAlerts = alerts.filter((alert) => alert.event_source === "live_capture");
  const liveThreshold = Number(liveAlerts[0]?.threshold_value);
  const nearCutoff = liveThreshold > 0
    ? liveAlerts.filter((alert) => Number(alert.probability) - liveThreshold < 0.05).length
    : 0;
  const cutoffLabel = liveThreshold > 0 ? `${(liveThreshold * 100).toFixed(1)}%` : "configured";
  return <>
    <div className="info-banner"><span className="info-icon"><AlertTriangle size={16} /></span><div><strong>Why can all alert events say “Attack”?</strong><p>This is a positive-only investigation queue: it lists flows whose model score crossed the {cutoffLabel} threshold. It does not represent every captured packet or flow. Since outcome logging started, {formatNumber(predictionSummary.attack_predictions)} of {formatNumber(predictionSummary.scored_flows)} scored flows are Attack and {formatNumber(predictionSummary.normal_predictions)} are Normal. {summary.withoutOutcome > 0 ? `${formatNumber(summary.withoutOutcome)} ${summary.withoutOutcome === 1 ? "alert event has" : "alert events have"} no linked per-flow outcome because ${summary.withoutOutcome === 1 ? "it predates" : "they predate"} outcome logging. ` : ""}{nearCutoff > 0 ? `${nearCutoff} of ${liveAlerts.length} displayed live alerts are within five percentage points of the cutoff. ` : ""}The displayed percentage is an uncalibrated model score, not a measured chance of compromise. These are model predictions, not confirmed incidents; validate live results against labeled traffic before treating them as detections.</p></div><button type="button" className="text-link" onClick={() => { window.location.hash = "network"; }}>View flow outcomes <ChevronRight size={14} /></button></div>
    <section className="metric-grid four-metrics"><MetricCard label="Alert events" value={formatNumber(summary.total)} note="Threshold-crossing predictions" icon={<ShieldAlert />} tone="rose" /><MetricCard label="Live-linked alerts" value={formatNumber(summary.live)} note="Capture provenance recorded" icon={<Activity />} tone="mint" /><MetricCard label="Scored flow outcomes" value={formatNumber(predictionSummary.scored_flows)} note="Tracked since outcome logging" icon={<Zap />} tone="amber" /><MetricCard label="Normal flow outcomes" value={formatNumber(predictionSummary.normal_predictions)} note="Not stored as alert events" icon={<Check />} tone="blue" /></section>
    <section className="surface-card table-card"><div className="table-heading-row"><SectionHeading eyebrow="FLOW-LEVEL INVESTIGATION QUEUE" title="Threshold-crossing flow events" detail="One row per flagged flow, not per packet. Only Attack predictions appear here; view all Attack, Normal, and unscored flows in Network Activity." action="View all outcomes" onAction={() => { window.location.hash = "network"; }} /><span className="table-total"><span className="status-dot alert-dot" />{alerts.length} visible</span></div><div className="table-tools"><label className="search-field"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search device or alert ID" /><kbd>⌘ K</kbd></label><label className="select-field"><Filter size={15} /><select value={filter} onChange={(event) => setFilter(event.target.value)}><option>All alerts</option><option>Live capture</option><option>Historical</option><option>High model score</option></select></label></div><div className="table-wrap"><table><thead><tr><th>ALERT EVENT</th><th>DEVICE</th><th>PREDICTION</th><th>MODEL SCORE</th><th>SOURCE</th><th>DETECTED</th><th /></tr></thead><tbody>{alerts.map((alert) => <tr key={alert.alert_id} onClick={() => onOpenAlert(alert)} className="clickable-row"><td><strong className="mono">#{alert.alert_id}</strong></td><td><strong>{agentName(alert.agent_id)}</strong></td><td><span className="prediction-tag attack"><i />Attack prediction</span></td><td><div className="probability-cell"><strong>{(Number(alert.probability) * 100).toFixed(1)}%</strong><span className="probability-track"><i style={{ width: `${Math.min(100, Number(alert.probability) * 100)}%` }} /></span></div></td><td><span className={`source-tag ${alert.event_source === "live_capture" ? "live" : "historic"}`}>{alert.event_source === "live_capture" ? "Live capture" : "Historical"}</span></td><td>{alert.event_source === "live_capture" ? formatTime(alert.details?.provenance?.captured_at_epoch ? Number(alert.details.provenance.captured_at_epoch) * 1000 : alert.created_at) : formatTime(alert.created_at)}</td><td><button className="row-action" type="button" onClick={(event) => { event.stopPropagation(); onOpenAlert(alert); }}>Investigate <ChevronRight size={14} /></button></td></tr>)}{alerts.length === 0 && <tr><td colSpan="7"><EmptyState title="No matching alert events" copy="Adjust the filters or wait for the next live capture." /></td></tr>}</tbody></table></div><div className="table-footer"><span>Showing {alerts.length} of the latest 100 alert records</span><span>Positive flow predictions only · not packet counts</span></div></section>
  </>;
}

function NetworkPage({ flows, summary, allFlowCount, search, setSearch, protocolFilter, setProtocolFilter, protocolData, exportFlows, formatTime, onReview }) {
  const predictions = summary.prediction_summary || {};
  const protocols = protocolData.map((item) => item.name);
  return <>
    <section className="metric-grid four-metrics"><MetricCard label="Total flows" value={formatNumber(summary.total_flows)} note={`${allFlowCount} latest rows loaded`} icon={<Network />} tone="blue" /><MetricCard label="Packets observed" value={formatNumber(summary.total_packets)} note="Aggregated across stored flows" icon={<ArrowDownToLine />} tone="violet" /><MetricCard label="Scored flows" value={formatNumber(predictions.scored_flows)} note={`${formatNumber(predictions.needs_review_flows)} withheld for input drift`} icon={<Zap />} tone="amber" /><MetricCard label="Normal outcomes" value={formatNumber(predictions.normal_predictions)} note={`${formatNumber(predictions.attack_predictions)} Attack · ${formatNumber(predictions.needs_review_flows)} need review`} icon={<Check />} tone="mint" /></section>
    <div className="info-banner"><span className="info-icon"><AlertTriangle size={16} /></span><div><strong>Live model validation is incomplete</strong><p>Flows with feature values outside the UNSW training range are stored as “Needs review” without an Attack/Normal score. Remaining scores are still predictions: local accuracy and false-positive rate have not been measured against independently labeled traffic.</p></div></div>
    <section className="surface-card flow-toolbar-card"><div className="flow-title"><div><div className="eyebrow">LIVE TELEMETRY</div><h2>Captured network flows</h2><p>Newest 100 records from registered sensors. Session numbers are local to each capture.</p></div><button className="button-secondary" type="button" onClick={exportFlows}><Download size={15} />Export CSV</button></div><div className="table-tools"><label className="search-field"><Search size={16} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search IP, device, capture ID…" /></label><label className="select-field"><Filter size={15} /><select value={protocolFilter} onChange={(event) => setProtocolFilter(event.target.value)}><option>All protocols</option>{protocols.map((protocol) => <option key={protocol}>{protocol}</option>)}</select></label><span className="table-total">{flows.length} flows shown</span></div></section>
    <section className="surface-card table-card flow-table-card"><div className="table-wrap"><table><thead><tr><th>FLOW</th><th>SESSION / SENSOR</th><th>PROTOCOL</th><th>SOURCE</th><th>DESTINATION</th><th>PACKETS</th><th>BYTES</th><th>MODEL OUTCOME</th><th>CAPTURE TIME</th><th>REVIEW</th></tr></thead><tbody>{flows.map((flow, index) => <tr key={flow.flow_id}><td><span className="mono">#{index + 1}</span></td><td><div className="session-name"><strong>{flow.capture_id ? `Session ${flow.session_id ?? "—"}` : "Legacy flow"}</strong><small>{flow.hostname || flow.agent_id || "Unknown sensor"}</small></div></td><td><span className="protocol-chip">{flow.protocol || "—"}</span></td><td className="endpoint">{flow.source_ip}{flow.source_port ? `:${flow.source_port}` : ""}</td><td className="endpoint">{flow.destination_ip}{flow.destination_port ? `:${flow.destination_port}` : ""}</td><td>{formatNumber(flow.total_packets)}</td><td>{formatBytes(flow.total_bytes)}</td><td>{flow.model_prediction ? <span className={`prediction-tag ${flow.model_prediction.toLowerCase()}`}><i />{flow.model_prediction}<small>{flow.attack_probability == null ? "" : ` · ${(Number(flow.attack_probability) * 100).toFixed(1)}%`}</small></span> : <span className={`unknown-outcome ${flow.inference_status === "needs_review" ? "needs-review" : ""}`} title={[flow.inference_reason, ...(flow.model_input_drift || [])].filter(Boolean).join(" · ") || "No persisted model outcome"}>{flow.inference_status === "needs_review" ? "Needs review" : flow.inference_status === "skipped" ? "Unscored" : "Outcome unavailable"}</span>}</td><td>{formatTime(flow.captured_at_epoch ? Number(flow.captured_at_epoch) * 1000 : flow.captured_at)}</td><td><button className="row-action" type="button" onClick={() => onReview(flow)}>Label flow <ChevronRight size={14} /></button></td></tr>)}{flows.length === 0 && <tr><td colSpan="10"><EmptyState title="No matching flows" copy="Change the search or protocol filter, or wait for a sensor upload." /></td></tr>}</tbody></table></div><div className="table-footer"><span>Newest {flows.length} of {formatNumber(summary.total_flows)} stored flows</span><span>{formatNumber(predictions.scored_flows)} scored · {formatNumber(predictions.needs_review_flows)} need review</span></div></section>
  </>;
}

function ModelValidationPage({ validation, flows, onReview, formatTime, onRefresh }) {
  const metrics = validation || {};
  const confusion = metrics.confusion_matrix || {};
  const candidates = flows.slice(0, 20);
  const percent = (value) => value == null ? "—" : `${(Number(value) * 100).toFixed(2)}%`;
  const interval = (value) => value ? `${percent(value[0])} – ${percent(value[1])}` : "Not measurable";
  return <>
    <div className="info-banner"><span className="info-icon"><AlertTriangle size={16} /></span><div><strong>Ground truth must be independent</strong><p>Label a flow only when you have evidence outside this model, such as an authorized test with known outcome, incident response findings, or reviewed endpoint evidence. Do not use the displayed prediction as the label. Inconclusive labels are retained but excluded from metrics.</p></div><button className="text-link" type="button" onClick={onRefresh}>Refresh <RefreshCw size={14} /></button></div>
    <section className="metric-grid validation-metrics"><MetricCard label="Reviewed flows" value={formatNumber(metrics.current_model_reviewed_flows || 0)} note={`${formatNumber(metrics.reviewed_flows || 0)} total labels recorded`} icon={<Check />} tone="blue" /><MetricCard label="Accuracy" value={percent(metrics.accuracy)} note={`95% CI ${interval(metrics.accuracy_95_ci)}`} icon={<Shield />} tone="mint" /><MetricCard label="Benign sample" value={formatNumber(metrics.benign_samples || 0)} note="Needed to estimate false positives" icon={<Database />} tone="violet" /><MetricCard label="False positive rate" value={percent(metrics.false_positive_rate)} note={`95% CI ${interval(metrics.false_positive_rate_95_ci)}`} icon={<AlertTriangle />} tone="rose" /><MetricCard label="Recall on labeled malicious flows" value={percent(metrics.recall)} note={`95% CI ${interval(metrics.recall_95_ci)}`} icon={<Activity />} tone="amber" /></section>
    <section className="validation-grid"><div className="surface-card table-card"><SectionHeading eyebrow="EVIDENCE GATE" title={metrics.gate_status === "local_metrics_passed_holdout_required" ? "Local metrics meet target; holdout still required" : "Collect independent labels"} detail={`Target: ≥${formatNumber(metrics.minimum_samples?.benign || 1000)} benign and ≥${formatNumber(metrics.minimum_samples?.malicious || 100)} malicious labels; FPR upper 95% CI ≤${percent(metrics.acceptance_targets?.false_positive_rate_upper_95_ci)}, recall lower 95% CI ≥${percent(metrics.acceptance_targets?.recall_lower_95_ci)}.`} /><p className="muted-copy">Current metrics are for the active model and feature pipeline only. A local label gate cannot replace a frozen, representative holdout evaluation. Production readiness: <strong>No</strong>.</p><div className="inspector-metrics"><MiniMetric label="True positive" value={formatNumber(confusion.true_positive || 0)} /><MiniMetric label="False positive" value={formatNumber(confusion.false_positive || 0)} /><MiniMetric label="True negative" value={formatNumber(confusion.true_negative || 0)} /><MiniMetric label="False negative" value={formatNumber(confusion.false_negative || 0)} /></div></div><div className="surface-card table-card"><SectionHeading eyebrow="LABEL WORKFLOW" title="Recent flows" detail="Open a flow and record an evidence based outcome." /><div className="flow-review-picks">{candidates.map((flow, index) => <div className="review-pick" key={flow.flow_id}><div><strong>Flow #{flow.flow_id || index + 1}</strong><small>{flow.hostname || flow.agent_id || "Unknown device"} · {formatTime(flow.captured_at_epoch ? Number(flow.captured_at_epoch) * 1000 : flow.captured_at)}</small></div><span className={`review-model-tag ${flow.model_prediction === "Attack" ? "rose" : ""}`}>{(flow.model_prediction || flow.inference_status || "unscored").replaceAll("_", " ")}</span><button className="row-action" type="button" onClick={() => onReview(flow)}>Label <ChevronRight size={14} /></button></div>)}{candidates.length === 0 && <EmptyState title="No flow records yet" copy="Live capture flows will be available here for review." />}</div></div></section>
    <section className="surface-card table-card"><SectionHeading eyebrow="LATEST LABELS" title="Analyst review history" detail={`${formatNumber(metrics.verdict_counts?.benign || 0)} benign · ${formatNumber(metrics.verdict_counts?.malicious || 0)} malicious · ${formatNumber(metrics.verdict_counts?.inconclusive || 0)} inconclusive`} /><div className="review-history">{(metrics.recent_reviews || []).slice(0, 12).map((item) => <div className="review-history-row" key={item.review_id}><span>Flow #{item.flow_id}</span><span>{item.verdict}</span><span>{item.reviewer}</span><span>{item.model_prediction || "unscored"}</span><span>{formatTime(item.created_at)}</span></div>)}{!metrics.recent_reviews?.length && <EmptyState title="No independent labels recorded" copy="Use the label action above after checking evidence outside the model." />}</div></section>
  </>;
}

function FlowReviewDialog({ flow, reviewer: initialReviewer, onClose, onSubmit }) {
  const [verdict, setVerdict] = useState("inconclusive");
  const [reviewer, setReviewer] = useState(initialReviewer);
  const [notes, setNotes] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const submit = async (event) => {
    event.preventDefault();
    setSaving(true); setError("");
    try { await onSubmit({ flow_id: flow.flow_id, verdict, reviewer: reviewer.trim(), notes: notes.trim() }); }
    catch (reason) { setError(reason.response?.data?.error || "Could not save this review."); setSaving(false); }
  };
  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => event.target === event.currentTarget && onClose()}><section className="detail-modal review-modal" role="dialog" aria-modal="true" aria-labelledby="flow-review-title"><div className="modal-header"><div><div className="eyebrow">INDEPENDENT FLOW REVIEW · #{flow.flow_id}</div><h2 id="flow-review-title">Record observed outcome</h2><p>The model result is shown for comparison only; do not use it as ground truth.</p></div><button className="icon-button small" type="button" onClick={onClose} aria-label="Close"><X size={17} /></button></div><div className="inspector-metrics"><MiniMetric label="Model output" value={flow.model_prediction || "No score"} /><MiniMetric label="Model score" value={flow.attack_probability == null ? "—" : `${(Number(flow.attack_probability) * 100).toFixed(1)}%`} /><MiniMetric label="Feature pipeline" value={flow.feature_pipeline_version || "Not recorded"} /></div><form className="review-form" onSubmit={submit}><label>Observed outcome<select required value={verdict} onChange={(event) => setVerdict(event.target.value)}><option value="inconclusive">Inconclusive / insufficient evidence</option><option value="benign">Benign, independently verified</option><option value="malicious">Malicious, independently verified</option></select></label><label>Reviewer name<input required minLength="2" maxLength="128" value={reviewer} onChange={(event) => setReviewer(event.target.value)} placeholder="Name or reviewer ID" /></label><label>Evidence and review notes<textarea required maxLength="2000" value={notes} onChange={(event) => setNotes(event.target.value)} placeholder="Describe the independent evidence and how the outcome was established." rows="4" /></label>{error && <p className="form-error">{error}</p>}<div className="modal-actions"><button className="button-secondary" type="button" onClick={onClose}>Cancel</button><button className="button-primary" type="submit" disabled={saving}><Check size={15} />{saving ? "Saving…" : "Save independent label"}</button></div></form></section></div>;
}

function SettingsPage({ health, agents, autoRefresh, setAutoRefresh, refreshInterval, setRefreshInterval, lastUpdated, formatTime }) {
  return <div className="settings-layout"><section className="surface-card settings-card"><SectionHeading eyebrow="PREFERENCES" title="Live updates" detail="These controls affect this browser only." /><div className="setting-line"><div className="setting-icon mint-setting"><RefreshCw size={17} /></div><div className="setting-copy"><strong>Automatic dashboard refresh</strong><p>Poll the API for new alerts, device status, and flow records.</p></div><button className={`toggle ${autoRefresh ? "on" : ""}`} type="button" role="switch" aria-checked={autoRefresh} onClick={() => setAutoRefresh(!autoRefresh)}><span /></button></div><div className="setting-line"><div className="setting-icon blue-setting"><Clock3 size={17} /></div><div className="setting-copy"><strong>Refresh interval</strong><p>Choose how often live data is requested.</p></div><select className="setting-select" disabled={!autoRefresh} value={refreshInterval} onChange={(event) => setRefreshInterval(Number(event.target.value))}><option value={5}>5 seconds</option><option value={10}>10 seconds</option><option value={30}>30 seconds</option></select></div><div className="setting-line"><div className="setting-icon violet-setting"><Bell size={17} /></div><div className="setting-copy"><strong>Prediction language</strong><p>Alert events are model predictions based on flow features, not confirmed incidents.</p></div><span className="setting-badge">Always shown</span></div></section><section className="surface-card settings-card"><SectionHeading eyebrow="CONNECTIONS" title="Connected services" detail="Current status reported by the CyberShield API." /><HealthItem label="Flask API" detail={health?.status === "healthy" ? "Operational" : "Unavailable"} ok={health?.status === "healthy"} /><HealthItem label="Database" detail={health?.database_status === "available" ? "Connected" : "Unavailable"} ok={health?.database_status === "available"} /><HealthItem label="Capture agent" detail={health?.sensor_status === "online" ? "Live uploads received" : "No fresh uploads"} ok={health?.sensor_status === "online"} /><HealthItem label="Model" detail={health?.model || "Unavailable"} ok={Boolean(health?.model)} /><HealthItem label="Local accuracy validation" detail={health?.live_accuracy_measured ? "Measured" : "Not measured yet"} ok={Boolean(health?.live_accuracy_measured)} /><div className="service-summary"><div><Database size={16} /><span>Registered devices</span></div><strong>{agents.length}</strong></div><div className="service-summary"><div><Clock3 size={16} /><span>Last dashboard refresh</span></div><strong>{formatTime(lastUpdated)}</strong></div></section><div className="info-banner settings-note"><span className="info-icon"><CircleHelp size={16} /></span><div><strong>Capture requires a running local agent</strong><p>On macOS, run the agent from the project terminal. Packet capture permission is requested by macOS; enter your password only in that terminal.</p></div></div></div>;
}

function AlertDialog({ alert, deviceName, onClose }) {
  const provenance = alert.details?.provenance || {};
  const probability = Number(alert.probability);
  const details = [
    ["Prediction", alert.prediction], ["Uncalibrated model score", `${(probability * 100).toFixed(2)}%`],
    ["Decision threshold", `${(Number(alert.threshold_value) * 100).toFixed(2)}%`],
    ["Device", deviceName], ["Detected", formatTime(alert.created_at)],
    ["Model", provenance.model_name ? `${provenance.model_name} ${provenance.model_version || ""}` : "Not recorded"],
    ["Capture ID", provenance.capture_id || "Not recorded"], ["Source flow / session", provenance.source_flow_id ? `${provenance.source_flow_id} / ${provenance.session_id ?? "—"}` : "Not recorded"],
  ];
  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => event.target === event.currentTarget && onClose()}><section className="detail-modal" role="dialog" aria-modal="true" aria-labelledby="alert-modal-title"><div className="modal-header"><div><div className="eyebrow">MODEL EVENT · #{alert.alert_id}</div><h2 id="alert-modal-title">Alert investigation</h2><p>Review the prediction and its recorded capture provenance.</p></div><button className="icon-button small" type="button" onClick={onClose} aria-label="Close"><X size={17} /></button></div><div className="modal-detail-grid">{details.map(([label, value]) => <MiniMetric key={label} label={label} value={value} />)}</div><div className="modal-warning"><AlertTriangle size={17} /><p>This is an ML prediction based on submitted network flow features. It does not independently confirm a security incident. Review the source flow and surrounding activity before taking action.</p></div><button className="button-primary modal-done" type="button" onClick={onClose}><Check size={15} /> Done reviewing</button></section></div>;
}

function MetricCard({ label, value, note, icon, tone, action }) {
  const content = <><div className={`metric-icon ${tone}`}>{icon}</div><div className="metric-copy"><span>{label}</span><strong>{value}</strong><small>{note}</small></div>{action && <ChevronRight className="metric-arrow" size={16} />}</>;
  return action ? <button className="metric-card clickable-metric" type="button" onClick={action}>{content}</button> : <div className="metric-card">{content}</div>;
}

function SectionHeading({ eyebrow, title, detail, action, onAction }) {
  return <div className="section-heading"><div><div className="eyebrow">{eyebrow}</div><h2>{title}</h2>{detail && <p>{detail}</p>}</div>{action && <button className="text-link" type="button" onClick={onAction}>{action}<ChevronRight size={14} /></button>}</div>;
}

function HealthItem({ label, detail, ok }) {
  return <div className="health-item"><div className="health-item-label"><span className={`health-orb ${ok ? "is-online" : ""}`} /><strong>{label}</strong></div><span title={detail}>{detail}</span></div>;
}

function MiniMetric({ label, value }) {
  return <div className="mini-metric"><span>{label}</span><strong>{value || "—"}</strong></div>;
}

function EmptyState({ title, copy }) {
  return <div className="empty-state"><span><Activity size={18} /></span><strong>{title}</strong><p>{copy}</p></div>;
}

function WifiIcon() { return <Activity />; }

function makeTrafficTrend(flows) {
  const buckets = new Map();
  flows.forEach((flow) => {
    const rawTime = flow.captured_at_epoch ? Number(flow.captured_at_epoch) * 1000 : new Date(flow.captured_at || 0).getTime();
    if (!Number.isFinite(rawTime) || rawTime <= 0) return;
    const minute = Math.floor(rawTime / 60000) * 60000;
    buckets.set(minute, (buckets.get(minute) || 0) + 1);
  });
  return [...buckets.entries()].sort(([a], [b]) => a - b).slice(-12).map(([time, count]) => ({ time: new Date(time).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }), flows: count }));
}

function formatTime(value) {
  if (!value) return "—";
  const date = typeof value === "number" ? new Date(value) : new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function formatNumber(value) { return Number(value || 0).toLocaleString(); }
function formatBytes(value) {
  const bytes = Number(value || 0);
  if (bytes < 1024) return `${formatNumber(bytes)} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
}
const tooltipStyle = { background: "#111d30", border: "1px solid #2b3c53", borderRadius: 10, color: "#e9f0fa", fontSize: 12 };

export default App;
