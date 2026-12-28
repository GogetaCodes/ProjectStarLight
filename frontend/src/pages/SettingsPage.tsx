import React, { useState, useEffect } from 'react';
import { Save, Key, Server, Database, Cpu, Wifi, RefreshCw } from 'lucide-react';
import { fetchConfig, fetchHealth, fetchSystemVersion, HealthStatus, SystemVersion } from '../api/client';
import { runtimeConfig } from '../runtimeConfig';

const SettingsPage: React.FC = () => {
  const [apiKey, setApiKey] = useState(localStorage.getItem('apiKey') || '');
  const [config, setConfig] = useState<Record<string, any> | null>(null);
  const [version, setVersion] = useState<SystemVersion | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    Promise.allSettled([fetchConfig(), fetchSystemVersion(), fetchHealth()]).then(
      ([cRes, vRes, hRes]) => {
        if (cRes.status === 'fulfilled') setConfig(cRes.value.data);
        if (vRes.status === 'fulfilled') setVersion(vRes.value.data);
        if (hRes.status === 'fulfilled') setHealth(hRes.value.data);
      }
    );
  }, []);

  const handleSaveKey = () => {
    localStorage.setItem('apiKey', apiKey);
    // Notify same-tab listeners (Layout banner, etc.) that the key changed.
    // `storage` events only fire cross-tab, so we dispatch a custom event
    // for in-tab reactivity.
    window.dispatchEvent(new Event('outside:apikey-changed'));
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const ConfigRow: React.FC<{ label: string; value: any }> = ({ label, value }) => (
    <div className="flex items-center justify-between py-2.5 border-b border-slate-800 last:border-0">
      <span className="text-sm text-slate-400">{label}</span>
      <span className="text-sm text-slate-200 font-mono">{String(value)}</span>
    </div>
  );

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-2xl font-bold text-white">Settings</h1>
        <p className="text-sm text-slate-500">System configuration and API access</p>
      </div>

      {/* API Key */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex items-center gap-3 mb-4">
          <Key className="w-5 h-5 text-cyan-400" />
          <h2 className="text-sm font-semibold text-white">API Authentication</h2>
        </div>
        <p className="text-xs text-slate-500 mb-3">
          Set the API key used for authenticated backend requests. This is stored locally in your browser.
        </p>
        <div className="flex items-center gap-3">
          <input
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder="Enter API key…"
            className="flex-1 px-4 py-2 bg-slate-800 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50 font-mono"
          />
          <button
            onClick={handleSaveKey}
            className={`flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
              saved
                ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                : 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 hover:bg-cyan-500/30'
            }`}
          >
            <Save className="w-4 h-4" />
            {saved ? 'Saved!' : 'Save'}
          </button>
        </div>
      </div>

      {/* System version */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex items-center gap-3 mb-4">
          <Server className="w-5 h-5 text-purple-400" />
          <h2 className="text-sm font-semibold text-white">System Info</h2>
        </div>
        <div>
          <ConfigRow label="Version" value={version?.version || health?.version || '—'} />
          <ConfigRow label="Component" value={version?.component || 'Backend'} />
          <ConfigRow label="Python" value={version?.python || '—'} />
          <ConfigRow label="PyTorch" value={version?.pytorch || '—'} />
          <ConfigRow label="GPU Support" value={version?.gpu_support || (health?.gpu_status?.cuda_available ? 'yes' : 'no')} />
          <ConfigRow label="Device" value={health?.gpu_status?.current_device || '—'} />
        </div>
      </div>

      {/* Backend config */}
      {config && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center gap-3 mb-4">
            <Database className="w-5 h-5 text-amber-400" />
            <h2 className="text-sm font-semibold text-white">Backend Configuration</h2>
          </div>
          <div>
            {Object.entries(config).map(([key, value]) => (
              <ConfigRow key={key} label={key.replace(/_/g, ' ')} value={value} />
            ))}
          </div>
        </div>
      )}

      {/* Connection test */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex items-center gap-3 mb-4">
          <Wifi className="w-5 h-5 text-emerald-400" />
          <h2 className="text-sm font-semibold text-white">Connection Status</h2>
        </div>
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm text-slate-400">Backend API</span>
            <span className={`flex items-center gap-1.5 text-sm font-medium ${health ? 'text-emerald-400' : 'text-red-400'}`}>
              <span className={`w-2 h-2 rounded-full ${health ? 'bg-emerald-400' : 'bg-red-400'}`} />
              {health ? 'Connected' : 'Disconnected'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-sm text-slate-400">API URL</span>
            <span className="text-sm text-slate-200 font-mono">
              {runtimeConfig().api_base}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};

export default SettingsPage;
