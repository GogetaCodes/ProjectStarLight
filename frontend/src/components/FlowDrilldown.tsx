import React, { useState, useEffect } from 'react';
import {
  X, Shield, AlertTriangle, Activity, Server, Globe,
  ChevronDown, ChevronRight, ExternalLink, Clock, Zap,
} from 'lucide-react';
import {
  RadarChart, Radar, PolarGrid, PolarAngleAxis, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, Tooltip, Cell,
} from 'recharts';
import { FlowAnalysis, lookupIPReputation, IPReputationResponse } from '../api/client';

interface FlowDrilldownProps {
  flow: FlowAnalysis;
  onClose: () => void;
}

const THREAT_COLORS: Record<string, string> = {
  BENIGN: '#10b981',
  RECONNAISSANCE: '#f59e0b',
  DENIAL_OF_SERVICE: '#ef4444',
  EXPLOITATION: '#dc2626',
  EXFILTRATION: '#7c3aed',
  C2_COMMUNICATION: '#f97316',
  LATERAL_MOVEMENT: '#8b5cf6',
  BRUTE_FORCE: '#fbbf24',
  WEB_ATTACK: '#06b6d4',
  INSIDER_THREAT: '#a855f7',
  UNKNOWN: '#6b7280',
};

const ACTION_COLORS: Record<string, string> = {
  ALLOW: 'text-emerald-400 bg-emerald-400/10',
  MONITOR: 'text-sky-400 bg-sky-400/10',
  ALERT: 'text-amber-400 bg-amber-400/10',
  BLOCK: 'text-red-400 bg-red-400/10',
};

const MITRE_ATTACK_LINKS: Record<string, string> = {
  'TA0043': 'https://attack.mitre.org/tactics/TA0043/',
  'TA0040': 'https://attack.mitre.org/tactics/TA0040/',
  'TA0002': 'https://attack.mitre.org/tactics/TA0002/',
  'TA0010': 'https://attack.mitre.org/tactics/TA0010/',
  'T1046': 'https://attack.mitre.org/techniques/T1046/',
  'T1498': 'https://attack.mitre.org/techniques/T1498/',
  'T1203': 'https://attack.mitre.org/techniques/T1203/',
  'T1190': 'https://attack.mitre.org/techniques/T1190/',
  'T1048': 'https://attack.mitre.org/techniques/T1048/',
};

function ScoreGauge({ label, value, color }: { label: string; value: number; color: string }) {
  const pct = Math.round(value * 100);
  return (
    <div className="flex flex-col items-center gap-1">
      <div className="relative w-16 h-16">
        <svg viewBox="0 0 36 36" className="w-full h-full -rotate-90">
          <circle cx="18" cy="18" r="15.9" fill="none" stroke="#1e293b" strokeWidth="3" />
          <circle
            cx="18" cy="18" r="15.9" fill="none"
            stroke={color} strokeWidth="3"
            strokeDasharray={`${pct} 100`}
            strokeLinecap="round"
          />
        </svg>
        <span className="absolute inset-0 flex items-center justify-center text-xs font-bold text-white">
          {pct}%
        </span>
      </div>
      <span className="text-[10px] text-slate-400 text-center leading-tight">{label}</span>
    </div>
  );
}

function Section({
  title, children, defaultOpen = true,
}: { title: string; children: React.ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="border border-slate-700 rounded-lg overflow-hidden">
      <button
        onClick={() => setOpen(!open)}
        className="w-full flex items-center justify-between px-4 py-3 bg-slate-800 hover:bg-slate-750 transition-colors text-sm font-semibold text-slate-200"
      >
        {title}
        {open ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
      </button>
      {open && <div className="p-4 bg-slate-900">{children}</div>}
    </div>
  );
}

function IPReputationPanel({ ip, label }: { ip: string; label: string }) {
  const [rep, setRep] = useState<IPReputationResponse | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setLoading(true);
    lookupIPReputation(ip)
      .then((r) => setRep(r.data))
      .catch(() => setRep(null))
      .finally(() => setLoading(false));
  }, [ip]);

  const isPrivate = ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('172.');

  return (
    <div className="bg-slate-800 rounded-lg p-4 space-y-2">
      <div className="flex items-center justify-between">
        <span className="text-xs text-slate-400 font-medium uppercase tracking-wider">{label}</span>
        <code className="text-sm text-cyan-400 font-mono">{ip}</code>
      </div>

      {isPrivate && (
        <span className="inline-flex text-xs bg-slate-700 text-slate-300 px-2 py-0.5 rounded">
          Private / RFC-1918
        </span>
      )}

      {loading && <p className="text-xs text-slate-500 animate-pulse">Looking up OTX…</p>}

      {rep && !rep.error && !isPrivate && (
        <div className="space-y-1 text-xs">
          <div className="flex items-center gap-2">
            <Globe className="w-3 h-3 text-slate-400" />
            <span className="text-slate-300">
              {rep.country_name || rep.country_code || 'Unknown'}{rep.city ? `, ${rep.city}` : ''}
            </span>
          </div>
          {rep.as_name && (
            <div className="flex items-center gap-2">
              <Server className="w-3 h-3 text-slate-400" />
              <span className="text-slate-300 truncate">{rep.as_name}</span>
            </div>
          )}
          <div className="flex flex-wrap gap-1 mt-2">
            {rep.is_known_attacker && (
              <span className="bg-red-500/20 text-red-400 px-2 py-0.5 rounded text-[10px]">
                Known Attacker
              </span>
            )}
            {rep.is_known_scanner && (
              <span className="bg-orange-500/20 text-orange-400 px-2 py-0.5 rounded text-[10px]">
                Known Scanner
              </span>
            )}
            {rep.is_tor_exit && (
              <span className="bg-purple-500/20 text-purple-400 px-2 py-0.5 rounded text-[10px]">
                Tor Exit Node
              </span>
            )}
            {rep.pulse_count > 0 && (
              <span className="bg-amber-500/20 text-amber-400 px-2 py-0.5 rounded text-[10px]">
                {rep.pulse_count} OTX Pulses
              </span>
            )}
          </div>
          {rep.threat_types.length > 0 && (
            <p className="text-slate-400 pt-1">
              Threat types: {rep.threat_types.slice(0, 3).join(', ')}
            </p>
          )}
        </div>
      )}

      {rep?.error && (
        <p className="text-xs text-slate-500">OTX unavailable — {rep.error}</p>
      )}
    </div>
  );
}

const FlowDrilldown: React.FC<FlowDrilldownProps> = ({ flow, onClose }) => {
  const threatColor = THREAT_COLORS[flow.classification] || THREAT_COLORS.UNKNOWN;
  const scorePct = Math.round(flow.threat_score * 100);

  // Build radar data from available model scores
  const radarData = [
    { subject: 'Anomaly', value: 0 },
    { subject: 'Classifier', value: 0 },
    { subject: 'Payload', value: 0 },
    { subject: 'Behavioral', value: 0 },
    { subject: 'Signature', value: 0 },
  ];

  // Build byte distribution
  const byteData = [
    { name: 'Sent', bytes: flow.bytes_sent },
    { name: 'Received', bytes: flow.bytes_received },
  ];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-4xl max-h-[92vh] overflow-y-auto shadow-2xl">
        {/* Header */}
        <div className="sticky top-0 z-10 bg-slate-900 border-b border-slate-700 px-6 py-4 flex items-start justify-between">
          <div className="space-y-1">
            <div className="flex items-center gap-3">
              <span
                className="w-3 h-3 rounded-full"
                style={{ backgroundColor: threatColor }}
              />
              <h2 className="text-lg font-bold text-white">{flow.classification}</h2>
              <span
                className={`text-xs font-semibold px-2 py-0.5 rounded ${
                  ACTION_COLORS[(flow as any).action || 'ALLOW']
                }`}
              >
                {(flow as any).action || 'ALLOW'}
              </span>
            </div>
            <code className="text-sm text-slate-400 font-mono">{flow.flow_key}</code>
          </div>
          <div className="flex items-center gap-3">
            <div className="text-right">
              <p className="text-2xl font-bold" style={{ color: threatColor }}>
                {scorePct}%
              </p>
              <p className="text-xs text-slate-400">Threat Score</p>
            </div>
            <button
              onClick={onClose}
              className="p-2 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        <div className="p-6 space-y-4">
          {/* Flow Metadata */}
          <Section title="Flow Metadata">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              {[
                ['Protocol', flow.protocol],
                ['Duration', `${flow.duration_seconds.toFixed(2)}s`],
                ['Packets Sent', flow.packets_sent.toLocaleString()],
                ['Packets Recv', flow.packets_received.toLocaleString()],
                ['Bytes Sent', `${(flow.bytes_sent / 1024).toFixed(1)} KB`],
                ['Bytes Recv', `${(flow.bytes_received / 1024).toFixed(1)} KB`],
                ['Packet Rate', `${flow.packet_rate.toFixed(0)}/s`],
                ['First Seen', new Date(flow.first_seen).toLocaleTimeString()],
                ['State', flow.state],
                ['TCP Flags', flow.tcp_flags || '—'],
                ['Src OS', flow.src_os?.os_family || 'Unknown'],
                ['Dst OS', flow.dst_os?.os_family || 'Unknown'],
              ].map(([k, v]) => (
                <div key={k} className="bg-slate-800 rounded p-2">
                  <p className="text-slate-500 uppercase tracking-wider text-[10px]">{k}</p>
                  <p className="text-slate-200 font-medium mt-0.5 truncate">{v}</p>
                </div>
              ))}
            </div>

            {/* Byte distribution bar */}
            <div className="mt-4 h-20">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={byteData} layout="vertical">
                  <XAxis type="number" hide />
                  <YAxis dataKey="name" type="category" width={60} tick={{ fontSize: 10, fill: '#94a3b8' }} />
                  <Tooltip
                    contentStyle={{ background: '#1e293b', border: '1px solid #334155', fontSize: 11 }}
                    formatter={(v: number) => [`${(v / 1024).toFixed(1)} KB`]}
                  />
                  <Bar dataKey="bytes" radius={[0, 4, 4, 0]}>
                    <Cell fill="#06b6d4" />
                    <Cell fill="#8b5cf6" />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Section>

          {/* Model Scores */}
          <Section title="Model Score Breakdown">
            <div className="flex flex-wrap gap-4 justify-center">
              <ScoreGauge label="Ensemble" value={flow.threat_score} color={threatColor} />
              <ScoreGauge label="Anomaly" value={radarData[0].value} color="#06b6d4" />
              <ScoreGauge label="Classifier" value={radarData[1].value} color="#f59e0b" />
              <ScoreGauge label="Payload" value={radarData[2].value} color="#ef4444" />
              <ScoreGauge label="Behavioral" value={radarData[3].value} color="#8b5cf6" />
              <ScoreGauge label="Signature" value={radarData[4].value} color="#10b981" />
            </div>

            <div className="mt-4 h-48">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={radarData}>
                  <PolarGrid stroke="#334155" />
                  <PolarAngleAxis dataKey="subject" tick={{ fontSize: 10, fill: '#94a3b8' }} />
                  <Radar
                    dataKey="value"
                    stroke={threatColor}
                    fill={threatColor}
                    fillOpacity={0.2}
                  />
                </RadarChart>
              </ResponsiveContainer>
            </div>
          </Section>

          {/* Category Detail */}
          {flow.category_detail && (
            <Section title="Threat Classification Detail">
              <p className="text-sm text-slate-300 mb-3">{flow.category_detail.summary}</p>
              <p className="text-xs text-slate-400 leading-relaxed mb-3">
                {flow.category_detail.detail}
              </p>

              {flow.category_detail.indicators.length > 0 && (
                <div className="mb-3">
                  <p className="text-xs text-slate-500 uppercase mb-2">Indicators</p>
                  <div className="flex flex-wrap gap-1">
                    {flow.category_detail.indicators.map((ind) => (
                      <span key={ind} className="text-xs bg-slate-800 text-slate-300 px-2 py-0.5 rounded border border-slate-700">
                        {ind}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {flow.category_detail.mitre_tactics.length > 0 && (
                <div>
                  <p className="text-xs text-slate-500 uppercase mb-2">MITRE ATT&CK</p>
                  <div className="flex flex-wrap gap-2">
                    {flow.category_detail.mitre_tactics.map((tactic) => {
                      const id = tactic.split(' ')[0];
                      const url = MITRE_ATTACK_LINKS[id];
                      return url ? (
                        <a
                          key={tactic}
                          href={url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-xs flex items-center gap-1 text-cyan-400 hover:text-cyan-300 bg-cyan-400/5 hover:bg-cyan-400/10 px-2 py-1 rounded border border-cyan-400/20 transition-colors"
                        >
                          {tactic} <ExternalLink className="w-2.5 h-2.5" />
                        </a>
                      ) : (
                        <span key={tactic} className="text-xs text-slate-400 bg-slate-800 px-2 py-1 rounded">
                          {tactic}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}
            </Section>
          )}

          {/* IP Intelligence */}
          <Section title="IP Intelligence">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <IPReputationPanel ip={flow.src_ip} label="Source IP" />
              <IPReputationPanel ip={flow.dst_ip} label="Destination IP" />
            </div>
          </Section>

          {/* Service Info */}
          {(flow.src_service || flow.dst_service) && (
            <Section title="Service Context">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {[flow.src_service, flow.dst_service].map((svc, i) => svc && (
                  <div key={i} className="bg-slate-800 rounded-lg p-3 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-slate-400">{i === 0 ? 'Source' : 'Destination'} Service</span>
                      <span className={`text-xs px-2 py-0.5 rounded font-medium ${
                        svc.risk === 'critical' ? 'bg-red-500/20 text-red-400' :
                        svc.risk === 'high' ? 'bg-orange-500/20 text-orange-400' :
                        svc.risk === 'medium' ? 'bg-amber-500/20 text-amber-400' :
                        'bg-emerald-500/20 text-emerald-400'
                      }`}>
                        {svc.risk.toUpperCase()} RISK
                      </span>
                    </div>
                    <p className="text-sm font-semibold text-white">
                      Port {svc.port} — {svc.service}
                    </p>
                    <p className="text-xs text-slate-400">{svc.description}</p>
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* OTX Enrichment */}
          {flow.otx && (
            <Section title="OTX Threat Intelligence" defaultOpen={flow.otx.src_is_known_attacker || flow.otx.dst_is_known_attacker}>
              <div className="space-y-3 text-xs">
                {flow.otx.adjustment_reasons.length > 0 && (
                  <div className="bg-amber-500/10 border border-amber-500/20 rounded-lg p-3">
                    <p className="text-amber-400 font-semibold mb-1">Score Adjustment: +{(flow.otx.score_adjustment * 100).toFixed(0)}%</p>
                    <ul className="list-disc list-inside text-amber-300/80 space-y-0.5">
                      {flow.otx.adjustment_reasons.map((r) => <li key={r}>{r}</li>)}
                    </ul>
                  </div>
                )}
                {flow.otx.reclassification_hint && (
                  <div className="bg-purple-500/10 border border-purple-500/20 rounded-lg p-3">
                    <p className="text-purple-400">
                      <span className="font-semibold">Reclassification hint:</span> {flow.otx.reclassification_hint}
                    </p>
                  </div>
                )}
                <div className="grid grid-cols-2 gap-3">
                  {[
                    { label: 'Src Pulses', value: flow.otx.src_pulse_count },
                    { label: 'Dst Pulses', value: flow.otx.dst_pulse_count },
                    { label: 'Src Country', value: flow.otx.src_country || '—' },
                    { label: 'Dst Country', value: flow.otx.dst_country || '—' },
                  ].map(({ label, value }) => (
                    <div key={label} className="bg-slate-800 rounded p-2">
                      <p className="text-slate-500 text-[10px] uppercase">{label}</p>
                      <p className="text-slate-200 font-medium">{value}</p>
                    </div>
                  ))}
                </div>
              </div>
            </Section>
          )}

          {/* Timestamp */}
          <div className="flex items-center gap-2 text-xs text-slate-500 pt-2">
            <Clock className="w-3 h-3" />
            <span>Flow captured: {new Date(flow.timestamp).toLocaleString()}</span>
          </div>
        </div>
      </div>
    </div>
  );
};

export default FlowDrilldown;
