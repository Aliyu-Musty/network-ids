import React, { useState, useEffect } from 'react';
import StatCard from '../components/StatCard';
import LiveTrafficChart from '../components/LiveTrafficChart';
import AlertsTable from '../components/AlertsTable';
import { LiveAlertSocket } from '../services/websocket';
import api from '../services/api';
import { formatLagosTime } from '../utils/time';
import { ShieldCheck, AlertOctagon, Activity, Radio } from 'lucide-react';

const Dashboard = () => {
  const [stats, setStats] = useState({
    total_packets: 0,
    total_attacks: 0,
    critical_alerts: 0,
    active_threats: 0,
  });

  const [alerts, setAlerts] = useState([]);
  const [chartData, setChartData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [snifferRunning, setSnifferRunning] = useState(false);

  useEffect(() => {
    // Fetch stats, traffic history, and recent alerts
    const fetchData = async () => {
      try {
        setError(null);
        const [statsRes, historyRes, alertsRes, statusRes] = await Promise.all([
          api.get('/traffic/stats'),
          api.get('/traffic/history'),
          api.get('/alerts/?limit=10&current_session_only=true'),
          api.get('/traffic/sniffer/status'),
        ]);
        setStats(statsRes.data);
        setChartData(
          (historyRes.data || []).map((point) => ({
            ...point,
            time: formatLagosTime(point.time, false),
          }))
        );
        setAlerts(alertsRes.data);
        setSnifferRunning(Boolean(statusRes.data?.is_running));
      } catch (err) {
        console.error('Failed to load dashboard data:', err);
        setError('Failed to load live dashboard data.');
      } finally {
        setLoading(false);
      }
    };
    fetchData();

    const intervalId = setInterval(fetchData, 10000);

    // Connect to WebSocket for live incoming alerts
    const socket = new LiveAlertSocket((newAlert) => {
  // Only display actual attack predictions.
  if (newAlert.is_attack !== true) {
    return;
  }

  setAlerts((prev) => [newAlert, ...prev].slice(0, 20));

  // Refresh statistics from the database instead of
  // manually incrementing potentially inaccurate values.
  fetchData();
});

    socket.connect();
    return () => {
      clearInterval(intervalId);
      socket.disconnect();
    };
  }, []);

  const handleToggleSniffer = async () => {
    try {
      const endpoint = snifferRunning ? '/traffic/sniffer/stop' : '/traffic/sniffer/start';
      const res = await api.post(endpoint);
      setSnifferRunning(Boolean(res.data?.is_running));
    } catch (err) {
      console.error('Failed to toggle sniffer:', err);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900 border border-slate-800 p-5 rounded-2xl">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
            <span>Real-Time Security Operations</span>
            <span className="flex h-2.5 w-2.5 relative">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-500"></span>
            </span>
          </h1>
          <p className="text-sm text-slate-400">Scapy packet sniffer and XGBoost classification active.</p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={handleToggleSniffer}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition border ${
              snifferRunning
                ? 'bg-rose-500/20 text-rose-300 border-rose-500/40 hover:bg-rose-500/30'
                : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40 hover:bg-emerald-500/30'
            }`}
          >
            {snifferRunning ? 'Stop Monitoring' : 'Start Monitoring'}
          </button>
          <div className="flex items-center space-x-2 text-xs font-mono bg-slate-800/80 px-3 py-1.5 rounded-lg border border-slate-700 text-slate-300">
            <Radio className={`h-4 w-4 ${snifferRunning ? 'text-emerald-400 animate-pulse' : 'text-slate-500'}`} />
            <span>{snifferRunning ? 'LISTENING ON ALL INTERFACES' : 'MONITORING PAUSED'}</span>
          </div>
        </div>
      </div>

      {/* Metric Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
        <StatCard title="Total Packets Monitored" value={stats.total_packets.toLocaleString()} icon={Activity} color="indigo" />
        <StatCard title="Total Attacks Flagged" value={stats.total_attacks.toLocaleString()} icon={AlertOctagon} color="rose" />
        <StatCard title="Critical Severity Alerts" value={stats.critical_alerts.toLocaleString()} icon={ShieldCheck} color="amber" />
        <StatCard title="Active Live Threats" value={stats.active_threats.toLocaleString()} icon={Radio} color="emerald" />
      </div>

      {/* Real-time Traffic Graph */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-base font-semibold text-slate-200">Live Traffic & Threat Volume</h2>
          <span className="text-xs text-slate-500">
            {loading ? 'Loading...' : error ? error : '5m intervals (last 60m)'}
          </span>
        </div>
        <LiveTrafficChart data={chartData} />
      </div>

      {/* Live Alerts Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-sm">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-base font-semibold text-slate-200">Recent Detected Threats</h2>
          <span className="text-xs text-indigo-400 font-medium">Real-Time Stream Active</span>
        </div>
        <AlertsTable alerts={alerts} />
      </div>
    </div>
  );
};

export default Dashboard;
