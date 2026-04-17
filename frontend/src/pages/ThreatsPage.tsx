import React, { useState } from 'react';
import { ShieldAlert, AlertTriangle, Info, ChevronDown, ChevronRight, Search } from 'lucide-react';

interface Alert {
  id: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  type: string;
  source: string;
  destination: string;
  description: string;
  score: number;
  action: string;
  timestamp: string;
  details?: string;
}

// Demo alerts
const DEMO_ALERTS: Alert[] = [
  {
    id: 1,
    severity: 'critical',
    type: 'DDoS Attack',
    source: '192.168.1.105',
    destination: '10.0.0.1:80',
    description: 'SYN flood detected — 15,000 SYN packets/sec from single source',
    score: 0.95,
    action: 'BLOCK',
    timestamp: new Date(Date.now() - 120000).toLocaleTimeString(),
    details: 'High volume of half-open TCP connections. Source IP sending SYN packets at rate exceeding threshold. Behavioral analysis confirms volumetric DDoS pattern.',
  },
  {
    id: 2,
    severity: 'high',
    type: 'Port Scan',
    source: '172.16.0.44',
    destination: '10.0.0.0/24',
    description: 'Sequential port scan detected across subnet — 1,024 ports probed',
    score: 0.82,
    action: 'ALERT',
    timestamp: new Date(Date.now() - 300000).toLocaleTimeString(),
    details: 'Source systematically probing ports 1-1024 on multiple hosts. Pattern consistent with Nmap SYN scan. No payload detected.',
  },
  {
    id: 3,
    severity: 'medium',
    type: 'Brute Force',
    source: '10.10.5.22',
    destination: '10.0.0.5:22',
    description: 'SSH brute-force attempt — 47 failed authentication attempts in 60s',
    score: 0.68,
    action: 'MONITOR',
    timestamp: new Date(Date.now() - 600000).toLocaleTimeString(),
    details: 'Multiple failed SSH login attempts from single source. Username enumeration pattern detected. Rate limiting recommended.',
  },
  {
    id: 4,
    severity: 'low',
    type: 'Anomalous Traffic',
    source: '10.0.1.15',
    destination: '203.0.113.50:443',
    description: 'Unusual outbound data volume to external IP — 2.3 GB in 15 minutes',
    score: 0.35,
    action: 'MONITOR',
    timestamp: new Date(Date.now() - 900000).toLocaleTimeString(),
    details: 'Large outbound transfer to external IP not in known CDN ranges. Could be legitimate backup or potential data exfiltration. Behavioral score elevated.',
  },
  {
    id: 5,
    severity: 'info',
    type: 'New Device',
    source: '10.0.2.99',
    destination: '—',
    description: 'Previously unseen MAC address joined the network',
    score: 0.1,
    action: 'ALLOW',
    timestamp: new Date(Date.now() - 1800000).toLocaleTimeString(),
  },
];

const sevConfig: Record<string, { bg: string; border: string; text: string; icon: React.ReactNode; dot: string }> = {
  critical: {
    bg: 'bg-red-500/10',
    border: 'border-red-500/30',
    text: 'text-red-400',
    dot: 'bg-red-500',
    icon: <ShieldAlert className="w-5 h-5 text-red-400" />,
  },
  high: {
    bg: 'bg-orange-500/10',
    border: 'border-orange-500/30',
    text: 'text-orange-400',
    dot: 'bg-orange-500',
    icon: <AlertTriangle className="w-5 h-5 text-orange-400" />,
  },
  medium: {
    bg: 'bg-amber-500/10',
    border: 'border-amber-500/30',
    text: 'text-amber-400',
    dot: 'bg-amber-500',
    icon: <AlertTriangle className="w-5 h-5 text-amber-400" />,
  },
  low: {
    bg: 'bg-emerald-500/10',
    border: 'border-emerald-500/30',
    text: 'text-emerald-400',
    dot: 'bg-emerald-500',
    icon: <Info className="w-5 h-5 text-emerald-400" />,
  },
  info: {
    bg: 'bg-slate-500/10',
    border: 'border-slate-500/30',
    text: 'text-slate-400',
    dot: 'bg-slate-500',
    icon: <Info className="w-5 h-5 text-slate-400" />,
  },
};

const ThreatsPage: React.FC = () => {
  const [expanded, setExpanded] = useState<number | null>(null);
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [search, setSearch] = useState('');

  const filtered = DEMO_ALERTS.filter((a) => {
    if (sevFilter !== 'all' && a.severity !== sevFilter) return false;
    if (search) {
      const q = search.toLowerCase();
      return (
        a.type.toLowerCase().includes(q) ||
        a.source.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const counts = DEMO_ALERTS.reduce((acc, a) => {
    acc[a.severity] = (acc[a.severity] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white">Threats & Alerts</h1>
        <p className="text-sm text-slate-500">Security events detected by the AI engine</p>
      </div>

      {/* Severity summary */}
      <div className="flex items-center gap-3 flex-wrap">
        {['all', 'critical', 'high', 'medium', 'low', 'info'].map((sev) => {
          const active = sevFilter === sev;
          const cfg = sev === 'all' ? null : sevConfig[sev];
          return (
            <button
              key={sev}
              onClick={() => setSevFilter(sev)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                active
                  ? sev === 'all'
                    ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-400'
                    : `${cfg!.bg} ${cfg!.border} ${cfg!.text}`
                  : 'bg-slate-900 border-slate-700 text-slate-500 hover:text-slate-300'
              }`}
            >
              {sev === 'all' ? 'All' : sev.charAt(0).toUpperCase() + sev.slice(1)}
              <span className="ml-1.5 opacity-60">
                {sev === 'all' ? DEMO_ALERTS.length : counts[sev] || 0}
              </span>
            </button>
          );
        })}
      </div>

      {/* Search */}
      <div className="relative max-w-md">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
        <input
          type="text"
          placeholder="Search alerts…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="w-full pl-10 pr-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50"
        />
      </div>

      {/* Alert list */}
      <div className="space-y-3">
        {filtered.map((alert) => {
          const cfg = sevConfig[alert.severity];
          const isOpen = expanded === alert.id;
          return (
            <div
              key={alert.id}
              className={`${cfg.bg} border ${cfg.border} rounded-xl overflow-hidden transition-all`}
            >
              <button
                onClick={() => setExpanded(isOpen ? null : alert.id)}
                className="w-full px-5 py-4 flex items-start gap-4 text-left"
              >
                <div className="mt-0.5">{cfg.icon}</div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-3">
                    <span className={`text-sm font-semibold ${cfg.text}`}>{alert.type}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider ${cfg.bg} ${cfg.text} border ${cfg.border}`}>
                      {alert.severity}
                    </span>
                    <span className={`ml-auto px-2 py-0.5 rounded text-[10px] font-medium ${
                      alert.action === 'BLOCK' ? 'bg-red-500/20 text-red-400' :
                      alert.action === 'ALERT' ? 'bg-orange-500/20 text-orange-400' :
                      alert.action === 'MONITOR' ? 'bg-amber-500/20 text-amber-400' :
                      'bg-emerald-500/20 text-emerald-400'
                    }`}>
                      {alert.action}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1 truncate">{alert.description}</p>
                  <div className="flex items-center gap-4 mt-2 text-xs text-slate-500">
                    <span>Src: <span className="font-mono text-slate-400">{alert.source}</span></span>
                    <span>Dst: <span className="font-mono text-slate-400">{alert.destination}</span></span>
                    <span>Score: <span className={`font-medium ${cfg.text}`}>{(alert.score * 100).toFixed(0)}%</span></span>
                    <span className="ml-auto">{alert.timestamp}</span>
                  </div>
                </div>
                {isOpen ? <ChevronDown className="w-4 h-4 text-slate-500 mt-1" /> : <ChevronRight className="w-4 h-4 text-slate-500 mt-1" />}
              </button>
              {isOpen && alert.details && (
                <div className="px-14 pb-4 text-sm text-slate-400 border-t border-slate-800/50 pt-3">
                  {alert.details}
                </div>
              )}
            </div>
          );
        })}
        {filtered.length === 0 && (
          <div className="text-center py-12 text-slate-600">
            <ShieldAlert className="w-10 h-10 mx-auto mb-3 opacity-30" />
            <p className="text-sm">No alerts match the current filter</p>
          </div>
        )}
      </div>
    </div>
  );
};

export default ThreatsPage;
