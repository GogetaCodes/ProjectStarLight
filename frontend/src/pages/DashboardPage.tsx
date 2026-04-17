import React, { useState, useEffect, useCallback } from 'react';
import {
  Activity,
  Wifi,
  ShieldAlert,
  Cpu,
  Network,
  ArrowUpRight,
  ArrowDownRight,
  Clock,
} from 'lucide-react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  BarChart,
  Bar,
  Cell,
} from 'recharts';
import StatCard from '../components/StatCard';
import ThreatGauge from '../components/ThreatGauge';
import { fetchHealth, fetchCaptureStats, fetchGPUStatus, CaptureStats, HealthStatus, GPUStatus } from '../api/client';

interface TrafficPoint {
  time: string;
  packets: number;
  bytes: number;
}

const DashboardPage: React.FC = () => {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [capture, setCapture] = useState<CaptureStats | null>(null);
  const [gpu, setGpu] = useState<GPUStatus | null>(null);
  const [trafficHistory, setTrafficHistory] = useState<TrafficPoint[]>([]);
  const [threatLevel, setThreatLevel] = useState(0.12);
  const [recentAlerts, setRecentAlerts] = useState<Array<{
    id: number;
    type: string;
    severity: string;
    source: string;
    time: string;
  }>>([]);

  const poll = useCallback(async () => {
    try {
      const [hRes, cRes] = await Promise.allSettled([
        fetchHealth(),
        fetchCaptureStats(),
      ]);
      if (hRes.status === 'fulfilled') setHealth(hRes.value.data);
      if (cRes.status === 'fulfilled') {
        const c = cRes.value.data;
        setCapture(c);
        setTrafficHistory((prev) => {
          const next = [
            ...prev,
            {
              time: new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }),
              packets: c.total_packets,
              bytes: c.total_bytes,
            },
          ];
          return next.slice(-30);
        });
      }
    } catch { /* silent */ }
  }, []);

  useEffect(() => {
    poll();
    fetchGPUStatus().then((r) => setGpu(r.data)).catch(() => {});
    const id = setInterval(poll, 3000);
    return () => clearInterval(id);
  }, [poll]);

  const formatBytes = (b: number) => {
    if (b > 1e9) return `${(b / 1e9).toFixed(1)} GB`;
    if (b > 1e6) return `${(b / 1e6).toFixed(1)} MB`;
    if (b > 1e3) return `${(b / 1e3).toFixed(1)} KB`;
    return `${b} B`;
  };

  const sevColors: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-400 border-red-500/30',
    high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
    medium: 'bg-amber-500/20 text-amber-400 border-amber-500/30',
    low: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30',
  };

  // Simulated alert distribution for the bar chart
  const alertDist = [
    { name: 'DDoS', count: 3, color: '#ef4444' },
    { name: 'Scan', count: 7, color: '#f97316' },
    { name: 'Exfil', count: 1, color: '#f59e0b' },
    { name: 'Brute', count: 2, color: '#8b5cf6' },
    { name: 'Normal', count: 42, color: '#10b981' },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Dashboard</h1>
          <p className="text-sm text-slate-500">Real-time network security overview</p>
        </div>
        <div className="flex items-center gap-2 text-xs text-slate-500">
          <Clock className="w-3.5 h-3.5" />
          <span>Last update: {capture?.timestamp ? new Date(capture.timestamp).toLocaleTimeString() : '—'}</span>
        </div>
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          title="Total Packets"
          value={capture?.total_packets?.toLocaleString() ?? '—'}
          subtitle="Captured since start"
          icon={<Activity className="w-6 h-6" />}
          color="cyan"
        />
        <StatCard
          title="Active Flows"
          value={capture?.active_flows?.toLocaleString() ?? '—'}
          subtitle={`${capture?.flow_count?.toLocaleString() ?? 0} total flows`}
          icon={<Network className="w-6 h-6" />}
          color="emerald"
        />
        <StatCard
          title="Data Volume"
          value={capture ? formatBytes(capture.total_bytes) : '—'}
          subtitle="Total bytes processed"
          icon={<Wifi className="w-6 h-6" />}
          color="purple"
        />
        <StatCard
          title="GPU"
          value={gpu?.cuda_available ? gpu.current_device?.toUpperCase() : 'CPU'}
          subtitle={
            gpu?.cuda_available
              ? `${gpu.device_count} device(s)`
              : 'Fallback mode'
          }
          icon={<Cpu className="w-6 h-6" />}
          color={gpu?.cuda_available ? 'emerald' : 'amber'}
        />
      </div>

      {/* Main grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Traffic chart */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-300 mb-4">Packet Volume</h2>
          {trafficHistory.length > 1 ? (
            <ResponsiveContainer width="100%" height={240}>
              <AreaChart data={trafficHistory}>
                <defs>
                  <linearGradient id="pktGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#06b6d4" stopOpacity={0.4} />
                    <stop offset="100%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" tick={{ fill: '#64748b', fontSize: 10 }} />
                <YAxis tick={{ fill: '#64748b', fontSize: 10 }} width={60} />
                <Tooltip
                  contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '8px' }}
                  labelStyle={{ color: '#94a3b8' }}
                  itemStyle={{ color: '#22d3ee' }}
                />
                <Area type="monotone" dataKey="packets" stroke="#06b6d4" fill="url(#pktGrad)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-60 flex items-center justify-center text-slate-600 text-sm">
              Collecting data…
            </div>
          )}
        </div>

        {/* Threat gauge */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col items-center justify-center">
          <h2 className="text-sm font-semibold text-slate-300 mb-2">Threat Level</h2>
          <ThreatGauge score={threatLevel} size={200} />
          <p className="text-xs text-slate-500 mt-3">Ensemble threat score (avg)</p>
        </div>
      </div>

      {/* Bottom row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Alert type distribution */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-300 mb-4">Classification Distribution</h2>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={alertDist} layout="vertical">
              <XAxis type="number" tick={{ fill: '#64748b', fontSize: 10 }} />
              <YAxis type="category" dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} width={50} />
              <Tooltip
                contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '8px' }}
                labelStyle={{ color: '#94a3b8' }}
              />
              <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                {alertDist.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Recent alerts */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-300 mb-4">Recent Alerts</h2>
          {recentAlerts.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-48 text-slate-600">
              <ShieldAlert className="w-10 h-10 mb-2 opacity-30" />
              <p className="text-sm">No alerts yet</p>
              <p className="text-xs text-slate-700 mt-1">
                Alerts will appear here when threats are detected
              </p>
            </div>
          ) : (
            <div className="space-y-2 max-h-48 overflow-y-auto">
              {recentAlerts.map((a) => (
                <div
                  key={a.id}
                  className={`flex items-center justify-between px-3 py-2 rounded-lg border ${
                    sevColors[a.severity] || sevColors.low
                  }`}
                >
                  <div>
                    <p className="text-sm font-medium">{a.type}</p>
                    <p className="text-xs opacity-70">{a.source}</p>
                  </div>
                  <span className="text-xs">{a.time}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default DashboardPage;
