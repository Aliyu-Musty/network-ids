import React, { useState, useEffect } from 'react';
import { Sliders, Save } from 'lucide-react';
import api from '../services/api';

const Settings = () => {
  const [interfaceName, setInterfaceName] = useState('');
  const [threshold, setThreshold] = useState(0.75);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [statusMessage, setStatusMessage] = useState(null);

  useEffect(() => {
    const loadSettings = async () => {
      try {
        const res = await api.get('/traffic/settings');
        setInterfaceName(res.data.interface ?? '');
        setThreshold(res.data.confidence_threshold ?? 0.75);
      } catch (err) {
        console.error('Failed to load settings:', err);
        setStatusMessage({ type: 'error', text: 'Failed to load saved settings.' });
      } finally {
        setLoading(false);
      }
    };
    loadSettings();
  }, []);

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    setStatusMessage(null);
    try {
      const res = await api.put('/traffic/settings', {
        interface: interfaceName,
        confidence_threshold: threshold,
      });
      setInterfaceName(res.data.interface ?? '');
      setThreshold(res.data.confidence_threshold ?? threshold);
      setStatusMessage({ type: 'success', text: 'Configuration successfully updated.' });
    } catch (err) {
      console.error('Failed to save settings:', err);
      const detail = err.response?.data?.detail || 'Failed to save configuration.';
      setStatusMessage({ type: 'error', text: detail });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="bg-slate-900 border border-slate-800 p-5 rounded-2xl">
        <h1 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
          <Sliders className="h-5 w-5 text-indigo-400" />
          <span>System & Detection Configuration</span>
        </h1>
        <p className="text-sm text-slate-400 mt-1">Configure packet sniffer thresholds and ML classification limits.</p>
      </div>

      <form onSubmit={handleSave} className="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-6">
        <div>
          <label className="block text-sm font-medium text-slate-300 mb-2">
            Network Sniffer Interface
          </label>
          <input
            type="text"
            value={interfaceName}
            disabled={loading}
            onChange={(e) => setInterfaceName(e.target.value)}
            placeholder="Leave empty for default interface"
            className="w-full bg-slate-950 border border-slate-800 rounded-lg px-4 py-2.5 text-sm text-slate-200 focus:outline-none focus:border-indigo-500 disabled:opacity-50"
          />
          <p className="text-xs text-slate-500 mt-1">Leave empty to allow Scapy to listen on default active network adapter.</p>
        </div>

        <div>
          <div className="flex justify-between items-center mb-2">
            <label className="text-sm font-medium text-slate-300">
              XGBoost Threat Confidence Threshold: {(threshold * 100).toFixed(0)}%
            </label>
          </div>
          <input
            type="range"
            min="0.5"
            max="0.99"
            step="0.01"
            value={threshold}
            disabled={loading}
            onChange={(e) => setThreshold(parseFloat(e.target.value))}
            className="w-full accent-indigo-500"
          />
          <p className="text-xs text-slate-500 mt-1">Only predictions with confidence above this value trigger security alerts.</p>
        </div>

        {statusMessage && (
          <div
            className={`p-3 rounded-lg text-sm border ${
              statusMessage.type === 'success'
                ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400'
                : 'bg-rose-500/10 border-rose-500/20 text-rose-400'
            }`}
          >
            {statusMessage.text}
          </div>
        )}

        <div className="pt-4 border-t border-slate-800">
          <button
            type="submit"
            disabled={loading || saving}
            className="flex items-center space-x-2 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-medium px-5 py-2.5 rounded-lg text-sm transition shadow-lg shadow-indigo-600/30"
          >
            <Save className="h-4 w-4" />
            <span>{saving ? 'Saving...' : 'Save Preferences'}</span>
          </button>
        </div>
      </form>
    </div>
  );
};

export default Settings;
