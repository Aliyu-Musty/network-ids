import React, { useState, useEffect } from 'react';
import LiveTrafficChart from '../components/LiveTrafficChart';
import api from '../services/api';
import { formatLagosTime } from '../utils/time';

const TrafficAnalytics = () => {
  const [data, setData] = useState({
    history: [],
    attack_types: [],
    severity_counts: [],
    top_source_ips: [],
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchAnalytics = async () => {
      try {
        setError(null);
        const res = await api.get('/traffic/analytics');
        setData({
          ...res.data,
          history: (res.data.history || []).map((pt) => ({
            ...pt,
            time: formatLagosTime(pt.time, false),
          })),
        });
      } catch (err) {
        console.error('Failed to load traffic analytics:', err);
        setError('Failed to load traffic analytics.');
      } finally {
        setLoading(false);
      }
    };
    fetchAnalytics();
    const id = setInterval(fetchAnalytics, 10000);
    return () => clearInterval(id);
  }, []);

  return (
    <div className="space-y-6">
      <div className="bg-slate-900 border border-slate-800 p-5 rounded-2xl">
        <h1 className="text-xl font-bold text-slate-100">Traffic Analytics</h1>
        <p className="text-sm text-slate-400">
          {loading ? 'Loading...' : error ? error : 'Real-time session traffic and threat breakdown'}
        </p>
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6">
        <h2 className="text-base font-semibold text-slate-200 mb-4">Traffic Over Time</h2>
        <LiveTrafficChart data={data.history} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6">
          <h2 className="text-base font-semibold text-slate-200 mb-4">Attack Types</h2>
          {data.attack_types.length === 0 ? (
            <p className="text-sm text-slate-500 italic">No attacks recorded.</p>
          ) : (
            <ul className="space-y-2 text-sm text-slate-300">
              {data.attack_types.map((item) => (
                <li key={item.name} className="flex justify-between border-b border-slate-800 pb-1">
                  <span>{item.name}</span>
                  <span className="font-semibold text-slate-100">{item.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6">
          <h2 className="text-base font-semibold text-slate-200 mb-4">Severity Counts</h2>
          {data.severity_counts.length === 0 ? (
            <p className="text-sm text-slate-500 italic">No severity records.</p>
          ) : (
            <ul className="space-y-2 text-sm text-slate-300">
              {data.severity_counts.map((item) => (
                <li key={item.name} className="flex justify-between border-b border-slate-800 pb-1">
                  <span>{item.name}</span>
                  <span className="font-semibold text-slate-100">{item.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6">
          <h2 className="text-base font-semibold text-slate-200 mb-4">Top Source IPs</h2>
          {data.top_source_ips.length === 0 ? (
            <p className="text-sm text-slate-500 italic">No source IPs recorded.</p>
          ) : (
            <ul className="space-y-2 text-sm text-slate-300">
              {data.top_source_ips.map((item) => (
                <li key={item.ip} className="flex justify-between border-b border-slate-800 pb-1 font-mono text-xs">
                  <span className="text-indigo-300">{item.ip}</span>
                  <span className="font-semibold text-slate-100">{item.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
};

export default TrafficAnalytics;
