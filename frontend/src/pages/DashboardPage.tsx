import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Activity,
  Wifi,
  ShieldAlert,
  Cpu,
  Network,
  Clock,
  Radio,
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
import ModelHealthWidget from '../components/ModelHealthWidget';
import LiveThreatFeed from '../components/LiveThreatFeed';
import { useFlowWebSocket } from '../hooks/useFlowWebSocket';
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

  // REM-004: live flow stream from /api/v1/ws/flows.
  const { flows, isConnected } = useFlowWebSocket();

  // Average ensemble threat score across the live buffer (clipped to [0,1]).
  const threatLevel = useMemo(() => {
    if (flows.length === 0) return 0;
    const sum = flows.reduce((acc, f) => acc + (f.threat_score || 0), 0);
    return Math.max(0, Math.min(1, sum / flows.length));
  }, [flows]);

  // Distribution of predicted classes across the live buffer.
  const alertDist = useMemo(() => {
    const palette: Record<string, string> = {
      DDOS: '#ef4444',
      DOS: '#dc2626',
      PORT_SCAN: '#f97316',
      WEB_ATTACK: '#a855f7',
      BRUTE_FORCE: '#8b5cf6',
      EXPLOITATION: '#ec4899',
      C2: '#f59e0b',
      EXFILTRATION: '#eab308',
      LATERAL_MOVEMENT: '#fb923c',
      INSIDER_THREAT: '#facc15',
      TROJAN: '#f43f5e',
      UNKNOWN: '#64748b',
      BENIGN: '#10b981',
    };
    const counts: Record<string, number> = {};
    for (const f of flows) {
      const k = f.classification || 'UNKNOWN';
      counts[k] = (counts[k] || 0) + 1;
    }
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([name, count]) => ({
        name,
        count,
        color: palette[name] ?? '#64748b',
      }));
  }, [flows]);

  // Counts of recommended/response actions across the buffer.
  const actionCounts = useMemo(() => {
    const acc: Record<string, number> = { BLOCK: 0, ALERT: 0, MONITOR: 0, ALLOW: 0 };
    for (const f of flows) {
      const a = (f.response_action ?? f.recommended_action ?? 'MONITOR').toUpperCase();
      acc[a] = (acc[a] || 0) + 1;
    }
    return acc;
  }, [flows]);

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

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Dashboard</h1>
          <p className="text-sm text-slate-500">Real-time network security overview</p>
        </div>
        <div className="flex items-center gap-3">
          <div
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-medium ${
              isConnected
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                : 'bg-rose-500/15 text-rose-300 border-rose-500/30'
            }`}
          >
            <Radio className="w-3 h-3" />
            {isConnected ? 'Live' : 'Reconnecting…'}
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Clock className="w-3.5 h-3.5" />
            <span>Last update: {capture?.timestamp ? new Date(capture.timestamp).toLocaleTimeString() : '—'}</span>
          </div>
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

      {/* Action summary + Model health */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 grid grid-cols-2 sm:grid-cols-4 gap-4">
          <StatCard
            title="BLOCK"
            value={actionCounts.BLOCK?.toLocaleString() ?? '0'}
            subtitle="Live decisions"
            icon={<ShieldAlert className="w-6 h-6" />}
            color="red"
          />
          <StatCard
            title="ALERT"
            value={actionCounts.ALERT?.toLocaleString() ?? '0'}
            subtitle="Live decisions"
            icon={<ShieldAlert className="w-6 h-6" />}
            color="amber"
          />
          <StatCard
            title="MONITOR"
            value={actionCounts.MONITOR?.toLocaleString() ?? '0'}
            subtitle="Live decisions"
            icon={<ShieldAlert className="w-6 h-6" />}
            color="cyan"
          />
          <StatCard
            title="ALLOW"
            value={actionCounts.ALLOW?.toLocaleString() ?? '0'}
            subtitle="Live decisions"
            icon={<ShieldAlert className="w-6 h-6" />}
            color="emerald"
          />
        </div>
        <ModelHealthWidget />
      </div>

      {/* Bottom row — classification distribution + live feed */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-slate-300 mb-4">
          Classification Distribution {flows.length > 0 && (
            <span className="text-xs text-slate-500 font-normal">
              (live · {flows.length} flows)
            </span>
          )}
        </h2>
        {alertDist.length === 0 ? (
          <div className="h-48 flex items-center justify-center text-slate-600 text-sm">
            Awaiting flows…
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={alertDist} layout="vertical">
              <XAxis type="number" tick={{ fill: '#64748b', fontSize: 10 }} />
              <YAxis type="category" dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} width={120} />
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
        )}
      </div>

      {/* Live threat feed (top threats + recent flows) */}
      <LiveThreatFeed flows={flows} isConnected={isConnected} />
    </div>
  );
};

export default DashboardPage;
