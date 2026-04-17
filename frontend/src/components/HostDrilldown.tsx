import React, { useState, useEffect } from 'react';
import {
  X, Globe, Server, AlertTriangle, Activity, ChevronDown, ChevronRight,
  Clock, User, Network, Shield,
} from 'lucide-react';
import {
  LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
  BarChart, Bar, Cell,
} from 'recharts';
import { lookupIPReputation, fetchFlows, IPReputationResponse, FlowAnalysis } from '../api/client';

interface HostDrilldownProps {
  ip: string;
  onClose: () => void;
}

const RISK_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#10b981',
  unknown: '#6b7280',
};

const PROTOCOL_COLORS = ['#06b6d4', '#8b5cf6', '#10b981', '#f59e0b', '#ef4444'];

function Section({ title, children, defaultOpen = true }: { title: string; children: React.ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="border border-slate-700 rounded-lg overflow-hidden">
      <button
        onClick={() => setOpen(!open)}
        className="w-full flex items-center justify-between px-4 py-3 bg-slate-800 hover:bg-slate-750 text-sm font-semibold text-slate-200 transition-colors"
      >
        {title}
        {open ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
      </button>
      {open && <div className="p-4 bg-slate-900">{children}</div>}
    </div>
  );
}

const HostDrilldown: React.FC<HostDrilldownProps> = ({ ip, onClose }) => {
  const [rep, setRep] = useState<IPReputationResponse | null>(null);
  const [recentFlows, setRecentFlows] = useState<FlowAnalysis[]>([]);
  const [loading, setLoading] = useState(true);

  const isPrivate = ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('172.');

  useEffect(() => {
    setLoading(true);
    const promises: Promise<any>[] = [
      fetchFlows({ src_ip: ip, page_size: 50 }),
    ];
    if (!isPrivate) {
      promises.push(lookupIPReputation(ip));
    }
    Promise.all(promises)
      .then(([flowsRes, repRes]) => {
        setRecentFlows(flowsRes.data.flows || []);
        if (repRes) setRep(repRes.data);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [ip, isPrivate]);

  // Port usage histogram
  const portCounts: Record<number, number> = {};
  const protocolCounts: Record<string, number> = {};
  const threatHistory: { time: string; score: number }[] = [];

  recentFlows.forEach((f) => {
    portCounts[f.dst_port] = (portCounts[f.dst_port] || 0) + 1;
    protocolCounts[f.protocol] = (protocolCounts[f.protocol] || 0) + 1;
    threatHistory.push({
      time: new Date(f.timestamp).toLocaleTimeString(),
      score: Math.round(f.threat_score * 100),
    });
  });

  const topPorts = Object.entries(portCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([port, count]) => ({ port: `${port}`, count }));

  const protocolData = Object.entries(protocolCounts).map(([name, value]) => ({ name, value }));

  const maxScore = Math.max(...recentFlows.map((f) => f.threat_score), 0);
  const avgScore = recentFlows.length
    ? recentFlows.reduce((s, f) => s + f.threat_score, 0) / recentFlows.length
    : 0;

  const riskLevel =
    maxScore >= 0.8 ? 'critical' :
    maxScore >= 0.6 ? 'high' :
    maxScore >= 0.4 ? 'medium' :
    maxScore >= 0.2 ? 'low' : 'unknown';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-3xl max-h-[92vh] overflow-y-auto shadow-2xl">
        {/* Header */}
        <div className="sticky top-0 z-10 bg-slate-900 border-b border-slate-700 px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div
              className="w-10 h-10 rounded-full flex items-center justify-center"
              style={{ backgroundColor: `${RISK_COLORS[riskLevel]}20` }}
            >
              <Server className="w-5 h-5" style={{ color: RISK_COLORS[riskLevel] }} />
            </div>
            <div>
              <h2 className="text-lg font-bold text-white font-mono">{ip}</h2>
              <p className="text-xs text-slate-400">
                {isPrivate ? 'Private Network Host' : 'External Host'} &nbsp;·&nbsp;
                <span style={{ color: RISK_COLORS[riskLevel] }} className="capitalize font-medium">
                  {riskLevel} risk
                </span>
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-2 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-4">
          {loading && (
            <div className="flex items-center justify-center py-12 text-slate-500 text-sm animate-pulse">
              Loading host intelligence…
            </div>
          )}

          {/* Quick Stats */}
          {!loading && (
            <div className="grid grid-cols-3 gap-3">
              {[
                { label: 'Flows', value: recentFlows.length },
                { label: 'Peak Score', value: `${Math.round(maxScore * 100)}%` },
                { label: 'Avg Score', value: `${Math.round(avgScore * 100)}%` },
              ].map(({ label, value }) => (
                <div key={label} className="bg-slate-800 rounded-lg p-3 text-center">
                  <p className="text-2xl font-bold text-white">{value}</p>
                  <p className="text-xs text-slate-400 mt-0.5">{label}</p>
                </div>
              ))}
            </div>
          )}

          {/* OTX Reputation */}
          {!isPrivate && rep && !rep.error && (
            <Section title="OTX Reputation">
              <div className="space-y-3">
                <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-xs">
                  {[
                    ['Country', rep.country_name || rep.country_code || '—'],
                    ['City', rep.city || '—'],
                    ['ASN', rep.as_name || `AS${rep.asn}` || '—'],
                    ['Pulse Count', rep.pulse_count],
                    ['Rep Score', rep.reputation_score],
                    ['Threat Score', `${Math.round(rep.threat_score_normalized * 100)}%`],
                  ].map(([k, v]) => (
                    <div key={String(k)} className="bg-slate-800 rounded p-2">
                      <p className="text-slate-500 text-[10px] uppercase">{k}</p>
                      <p className="text-slate-200 font-medium">{String(v)}</p>
                    </div>
                  ))}
                </div>
                <div className="flex flex-wrap gap-1">
                  {rep.is_known_attacker && <span className="text-[10px] bg-red-500/20 text-red-400 px-2 py-0.5 rounded">Attacker</span>}
                  {rep.is_known_scanner && <span className="text-[10px] bg-orange-500/20 text-orange-400 px-2 py-0.5 rounded">Scanner</span>}
                  {rep.is_tor_exit && <span className="text-[10px] bg-purple-500/20 text-purple-400 px-2 py-0.5 rounded">Tor Exit</span>}
                  {rep.is_proxy && <span className="text-[10px] bg-sky-500/20 text-sky-400 px-2 py-0.5 rounded">Proxy</span>}
                  {rep.threat_types.slice(0, 3).map((t) => (
                    <span key={t} className="text-[10px] bg-amber-500/20 text-amber-400 px-2 py-0.5 rounded">{t}</span>
                  ))}
                </div>
                {rep.related_pulses.slice(0, 3).map((p) => (
                  <div key={p.id} className="bg-slate-800 rounded p-2 text-xs">
                    <p className="text-slate-200 font-medium truncate">{p.name}</p>
                    <p className="text-slate-500">{new Date(p.created).toLocaleDateString()}</p>
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* Behavioral Risk Timeline */}
          {!loading && threatHistory.length > 0 && (
            <Section title="Behavioral Risk Timeline">
              <div className="h-40">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={threatHistory.slice(-30)}>
                    <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                    <XAxis dataKey="time" tick={{ fontSize: 9, fill: '#64748b' }} interval="preserveStartEnd" />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 9, fill: '#64748b' }} />
                    <Tooltip
                      contentStyle={{ background: '#1e293b', border: '1px solid #334155', fontSize: 11 }}
                      formatter={(v: number) => [`${v}%`, 'Threat Score']}
                    />
                    <Line
                      type="monotone" dataKey="score" stroke="#ef4444"
                      dot={false} strokeWidth={2}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </Section>
          )}

          {/* Port Usage */}
          {!loading && topPorts.length > 0 && (
            <Section title="Port Usage Histogram (Top 10 Destinations)">
              <div className="h-40">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={topPorts}>
                    <XAxis dataKey="port" tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} />
                    <Tooltip
                      contentStyle={{ background: '#1e293b', border: '1px solid #334155', fontSize: 11 }}
                    />
                    <Bar dataKey="count" fill="#06b6d4" radius={[2, 2, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Section>
          )}

          {/* Protocol Distribution */}
          {!loading && protocolData.length > 0 && (
            <Section title="Protocol Distribution">
              <div className="flex flex-wrap gap-2">
                {protocolData.map(({ name, value }, i) => (
                  <div
                    key={name}
                    className="flex items-center gap-2 bg-slate-800 rounded-lg px-3 py-2"
                  >
                    <span
                      className="w-2 h-2 rounded-full"
                      style={{ backgroundColor: PROTOCOL_COLORS[i % PROTOCOL_COLORS.length] }}
                    />
                    <span className="text-sm text-slate-300 font-medium">{name}</span>
                    <span className="text-xs text-slate-500">{value}</span>
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* Recent Flows */}
          {!loading && recentFlows.length > 0 && (
            <Section title={`Recent Flows (${recentFlows.length})`} defaultOpen={false}>
              <div className="space-y-1 max-h-60 overflow-y-auto">
                {recentFlows.slice(0, 20).map((f) => (
                  <div
                    key={f.flow_id}
                    className="flex items-center justify-between text-xs bg-slate-800 rounded px-3 py-2"
                  >
                    <span className="text-slate-400 font-mono">{f.dst_ip}:{f.dst_port}</span>
                    <span className="text-slate-400">{f.protocol}</span>
                    <span
                      className="font-semibold"
                      style={{ color: RISK_COLORS[
                        f.threat_score >= 0.8 ? 'critical' :
                        f.threat_score >= 0.6 ? 'high' :
                        f.threat_score >= 0.3 ? 'medium' : 'low'
                      ] }}
                    >
                      {Math.round(f.threat_score * 100)}%
                    </span>
                    <span className="text-slate-500">{new Date(f.timestamp).toLocaleTimeString()}</span>
                  </div>
                ))}
              </div>
            </Section>
          )}

          {!loading && recentFlows.length === 0 && (
            <p className="text-center text-slate-500 text-sm py-8">No recent flows found for this host.</p>
          )}
        </div>
      </div>
    </div>
  );
};

export default HostDrilldown;
