import React, { useState } from 'react';
import {
  X, ShieldAlert, AlertTriangle, ChevronDown, ChevronRight,
  Globe, Clock, ExternalLink, Activity,
} from 'lucide-react';
import { IPReputationResponse } from '../api/client';

export interface ThreatRecord {
  id: number | string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  type: string;
  source: string;
  destination: string;
  description: string;
  score: number;
  action: string;
  timestamp: string;
  details?: string;
  mitre_tactics?: string[];
  src_rep?: IPReputationResponse | null;
  dst_rep?: IPReputationResponse | null;
  related_alerts?: Array<{ id: string | number; type: string; timestamp: string; score: number }>;
}

interface ThreatDrilldownProps {
  threat: ThreatRecord;
  onClose: () => void;
  onInspectHost?: (ip: string) => void;
}

const SEVERITY_STYLES: Record<string, { bar: string; badge: string; bg: string }> = {
  critical: { bar: 'bg-red-500', badge: 'bg-red-500/20 text-red-400', bg: 'border-red-500/20' },
  high: { bar: 'bg-orange-500', badge: 'bg-orange-500/20 text-orange-400', bg: 'border-orange-500/20' },
  medium: { bar: 'bg-amber-500', badge: 'bg-amber-500/20 text-amber-400', bg: 'border-amber-500/20' },
  low: { bar: 'bg-sky-500', badge: 'bg-sky-500/20 text-sky-400', bg: 'border-sky-500/20' },
  info: { bar: 'bg-slate-500', badge: 'bg-slate-500/20 text-slate-400', bg: 'border-slate-500/20' },
};

const ACTION_STYLES: Record<string, string> = {
  BLOCK: 'bg-red-500/15 text-red-400 border border-red-500/30',
  ALERT: 'bg-amber-500/15 text-amber-400 border border-amber-500/30',
  MONITOR: 'bg-sky-500/15 text-sky-400 border border-sky-500/30',
  ALLOW: 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30',
};

const MITRE_LINKS: Record<string, string> = {
  TA0001: 'https://attack.mitre.org/tactics/TA0001/',
  TA0002: 'https://attack.mitre.org/tactics/TA0002/',
  TA0003: 'https://attack.mitre.org/tactics/TA0003/',
  TA0004: 'https://attack.mitre.org/tactics/TA0004/',
  TA0005: 'https://attack.mitre.org/tactics/TA0005/',
  TA0006: 'https://attack.mitre.org/tactics/TA0006/',
  TA0007: 'https://attack.mitre.org/tactics/TA0007/',
  TA0008: 'https://attack.mitre.org/tactics/TA0008/',
  TA0009: 'https://attack.mitre.org/tactics/TA0009/',
  TA0010: 'https://attack.mitre.org/tactics/TA0010/',
  TA0011: 'https://attack.mitre.org/tactics/TA0011/',
  TA0040: 'https://attack.mitre.org/tactics/TA0040/',
  TA0043: 'https://attack.mitre.org/tactics/TA0043/',
};

function Section({ title, children, defaultOpen = true }: { title: string; children: React.ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="border border-slate-700 rounded-lg overflow-hidden">
      <button
        onClick={() => setOpen(!open)}
        className="w-full flex items-center justify-between px-4 py-3 bg-slate-800 text-sm font-semibold text-slate-200 transition-colors hover:bg-slate-750"
      >
        {title}
        {open ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
      </button>
      {open && <div className="p-4 bg-slate-900">{children}</div>}
    </div>
  );
}

function IPSummary({
  label, ip, rep, onInspect,
}: {
  label: string;
  ip: string;
  rep: IPReputationResponse | null | undefined;
  onInspect?: (ip: string) => void;
}) {
  return (
    <div className="bg-slate-800 rounded-lg p-3 space-y-2">
      <div className="flex items-center justify-between">
        <span className="text-xs text-slate-400 uppercase tracking-wider">{label}</span>
        <div className="flex items-center gap-2">
          <code className="text-xs text-cyan-400 font-mono">{ip}</code>
          {onInspect && (
            <button
              onClick={() => onInspect(ip)}
              className="text-slate-500 hover:text-cyan-400 transition-colors"
              title="Open host profile"
            >
              <Activity className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>
      {rep && !rep.error ? (
        <div className="text-xs space-y-1">
          {(rep.country_name || rep.country_code) && (
            <div className="flex items-center gap-1.5 text-slate-300">
              <Globe className="w-3 h-3 text-slate-500" />
              {rep.country_name || rep.country_code}{rep.city ? ` · ${rep.city}` : ''}
            </div>
          )}
          {rep.as_name && <p className="text-slate-400 truncate">{rep.as_name}</p>}
          <div className="flex flex-wrap gap-1 mt-1">
            {rep.is_known_attacker && (
              <span className="bg-red-500/20 text-red-400 px-1.5 py-0.5 rounded text-[10px]">Attacker</span>
            )}
            {rep.is_known_scanner && (
              <span className="bg-orange-500/20 text-orange-400 px-1.5 py-0.5 rounded text-[10px]">Scanner</span>
            )}
            {rep.is_tor_exit && (
              <span className="bg-purple-500/20 text-purple-400 px-1.5 py-0.5 rounded text-[10px]">Tor</span>
            )}
            {rep.pulse_count > 0 && (
              <span className="bg-amber-500/20 text-amber-400 px-1.5 py-0.5 rounded text-[10px]">
                {rep.pulse_count} pulses
              </span>
            )}
          </div>
        </div>
      ) : (
        <p className="text-xs text-slate-500">
          {ip.startsWith('10.') || ip.startsWith('192.168.') ? 'Private network' : 'No OTX data'}
        </p>
      )}
    </div>
  );
}

const ThreatDrilldown: React.FC<ThreatDrilldownProps> = ({ threat, onClose, onInspectHost }) => {
  const style = SEVERITY_STYLES[threat.severity] || SEVERITY_STYLES.info;
  const scorePct = Math.round(threat.score * 100);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-2xl max-h-[90vh] overflow-y-auto shadow-2xl">
        {/* Header */}
        <div className={`sticky top-0 z-10 bg-slate-900 border-b ${style.bg} border-slate-700 px-6 py-4`}>
          <div className="flex items-start justify-between">
            <div className="space-y-1">
              <div className="flex items-center gap-3 flex-wrap">
                <span className={`text-xs font-bold px-2 py-0.5 rounded uppercase ${style.badge}`}>
                  {threat.severity}
                </span>
                <h2 className="text-lg font-bold text-white">{threat.type}</h2>
                <span className={`text-xs font-semibold px-2 py-1 rounded ${ACTION_STYLES[threat.action] || ACTION_STYLES.ALLOW}`}>
                  {threat.action}
                </span>
              </div>
              <p className="text-sm text-slate-400">{threat.description}</p>
            </div>
            <div className="flex items-center gap-3 flex-shrink-0 ml-3">
              <div className="text-center">
                <p className="text-2xl font-bold text-white">{scorePct}%</p>
                <p className="text-xs text-slate-400">Score</p>
              </div>
              <button
                onClick={onClose}
                className="p-2 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
          </div>
        </div>

        <div className="p-6 space-y-4">
          {/* Score bar */}
          <div className="space-y-1">
            <div className="flex justify-between text-xs text-slate-400">
              <span>Threat Score</span>
              <span>{scorePct}%</span>
            </div>
            <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
              <div
                className={`h-full ${style.bar} transition-all duration-500`}
                style={{ width: `${scorePct}%` }}
              />
            </div>
          </div>

          {/* Source & Destination */}
          <Section title="Source & Destination">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <IPSummary
                label="Source"
                ip={threat.source.split(':')[0]}
                rep={threat.src_rep}
                onInspect={onInspectHost}
              />
              <IPSummary
                label="Destination"
                ip={threat.destination.split(':')[0]}
                rep={threat.dst_rep}
                onInspect={onInspectHost}
              />
            </div>
          </Section>

          {/* Details */}
          {threat.details && (
            <Section title="Analysis Detail">
              <p className="text-sm text-slate-300 leading-relaxed">{threat.details}</p>
            </Section>
          )}

          {/* MITRE ATT&CK */}
          {threat.mitre_tactics && threat.mitre_tactics.length > 0 && (
            <Section title="MITRE ATT&CK Mapping">
              <div className="flex flex-wrap gap-2">
                {threat.mitre_tactics.map((tactic) => {
                  const id = tactic.split(' ')[0];
                  const url = MITRE_LINKS[id];
                  return url ? (
                    <a
                      key={tactic}
                      href={url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300 bg-cyan-400/5 hover:bg-cyan-400/10 px-2 py-1 rounded border border-cyan-400/20 transition-colors"
                    >
                      {tactic} <ExternalLink className="w-2.5 h-2.5 flex-shrink-0" />
                    </a>
                  ) : (
                    <span key={tactic} className="text-xs text-slate-400 bg-slate-800 px-2 py-1 rounded">{tactic}</span>
                  );
                })}
              </div>
            </Section>
          )}

          {/* Related Alerts */}
          {threat.related_alerts && threat.related_alerts.length > 0 && (
            <Section title={`Related Alerts (${threat.related_alerts.length})`} defaultOpen={false}>
              <div className="space-y-1">
                {threat.related_alerts.map((a) => (
                  <div
                    key={a.id}
                    className="flex items-center justify-between text-xs bg-slate-800 rounded px-3 py-2"
                  >
                    <span className="text-slate-300 font-medium">{a.type}</span>
                    <span className="text-amber-400 font-semibold">{Math.round(a.score * 100)}%</span>
                    <span className="text-slate-500">{new Date(a.timestamp).toLocaleTimeString()}</span>
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* Response Action History */}
          <Section title="Response Action">
            <div className={`rounded-lg p-3 border ${ACTION_STYLES[threat.action] || ''} text-sm`}>
              <p className="font-semibold">{threat.action}</p>
              <p className="text-xs mt-1 opacity-80">
                {threat.action === 'BLOCK'
                  ? 'Traffic from this source has been blocked at the firewall perimeter.'
                  : threat.action === 'ALERT'
                  ? 'Alert generated and logged. Traffic is being monitored.'
                  : threat.action === 'MONITOR'
                  ? 'Traffic is being monitored with enhanced logging.'
                  : 'Traffic allowed. Low threat score within baseline.'}
              </p>
            </div>
          </Section>

          {/* Timestamp */}
          <div className="flex items-center gap-2 text-xs text-slate-500 pt-1">
            <Clock className="w-3 h-3" />
            <span>Detected: {threat.timestamp}</span>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ThreatDrilldown;
