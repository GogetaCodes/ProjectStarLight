/**
 * REM-004 — Live Threat Feed.
 *
 * Renders the streaming flow buffer from useFlowWebSocket(). Two panels:
 *   * Top Threats   — sorted by threat_score desc, score >= 0.6
 *   * Recent Flows  — chronological tail (newest first), capped at 50
 *
 * Click a row -> opens FlowDetailModal with the full raw payload.
 */
import { useState } from 'react';
import { Activity, AlertTriangle, Radio } from 'lucide-react';
import { LiveFlow } from '../hooks/useFlowWebSocket';
import FlowDetailModal from './FlowDetailModal';

interface Props {
  flows: LiveFlow[];
  isConnected: boolean;
}

const ACTION_COLORS: Record<string, string> = {
  BLOCK: 'bg-rose-500/20 text-rose-300 border-rose-500/30',
  REDIRECT: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  ALERT: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
  MONITOR: 'bg-sky-500/20 text-sky-300 border-sky-500/30',
  ALLOW: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
};

function ActionBadge({ action }: { action?: string }) {
  const a = (action || 'MONITOR').toUpperCase();
  const cls = ACTION_COLORS[a] ?? ACTION_COLORS.MONITOR;
  return (
    <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-semibold ${cls}`}>
      {a}
    </span>
  );
}

function ScoreBar({ score }: { score: number }) {
  const pct = Math.max(0, Math.min(100, Math.round(score * 100)));
  const color = score >= 0.8 ? 'bg-rose-500' : score >= 0.6 ? 'bg-amber-500' : 'bg-emerald-500';
  return (
    <div className="relative w-24 h-2 bg-slate-800 rounded overflow-hidden">
      <div className={`h-full ${color}`} style={{ width: `${pct}%` }} />
    </div>
  );
}

function FlowRow({
  flow,
  onClick,
  showAction,
}: {
  flow: LiveFlow;
  onClick: () => void;
  showAction: boolean;
}) {
  const action = flow.response_action ?? flow.recommended_action ?? 'MONITOR';
  return (
    <tr
      className="hover:bg-slate-800/50 cursor-pointer transition-colors"
      onClick={onClick}
    >
      <td className="px-3 py-2 text-xs text-slate-500 font-mono whitespace-nowrap">
        {flow.ts ? new Date(flow.ts).toLocaleTimeString() : '—'}
      </td>
      <td className="px-3 py-2 text-xs text-slate-300 font-mono">
        {flow.src_ip ?? '—'}
        <span className="text-slate-600">:{flow.src_port ?? 0}</span>
      </td>
      <td className="px-3 py-2 text-xs text-slate-300 font-mono">
        {flow.dst_ip ?? '—'}
        <span className="text-slate-600">:{flow.dst_port ?? 0}</span>
      </td>
      <td className="px-3 py-2 text-xs">
        <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
          {flow.classification}
        </span>
      </td>
      <td className="px-3 py-2">
        <div className="flex items-center gap-2">
          <ScoreBar score={flow.threat_score} />
          <span className="text-xs text-slate-400 font-mono w-9 text-right">
            {(flow.threat_score * 100).toFixed(0)}%
          </span>
        </div>
      </td>
      {showAction && (
        <td className="px-3 py-2 text-right">
          <ActionBadge action={action} />
        </td>
      )}
    </tr>
  );
}

export default function LiveThreatFeed({ flows, isConnected }: Props) {
  const [selected, setSelected] = useState<LiveFlow | null>(null);

  const topThreats = [...flows]
    .filter((f) => f.threat_score >= 0.6)
    .sort((a, b) => b.threat_score - a.threat_score)
    .slice(0, 10);

  const recent = flows.slice(0, 50);

  return (
    <>
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Top Threats */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              Top Threats
            </h2>
            <span className="text-xs text-slate-500">{topThreats.length} active</span>
          </div>
          {topThreats.length === 0 ? (
            <div className="h-48 flex flex-col items-center justify-center text-slate-600 text-sm">
              <AlertTriangle className="w-8 h-8 mb-2 opacity-30" />
              <p>No high-risk flows detected</p>
              <p className="text-xs text-slate-700 mt-1">
                {isConnected ? 'Live · waiting for traffic' : 'Disconnected'}
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-slate-800 text-left">
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Time</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Source</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Destination</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Class</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Score</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {topThreats.map((flow, i) => (
                    <FlowRow
                      key={`${flow.entry_id ?? i}-top`}
                      flow={flow}
                      onClick={() => setSelected(flow)}
                      showAction
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Recent Flows */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-300 flex items-center gap-2">
              <Radio className={`w-4 h-4 ${isConnected ? 'text-emerald-400' : 'text-slate-600'}`} />
              Recent Flows
            </h2>
            <span className="text-xs text-slate-500">{recent.length} buffered</span>
          </div>
          {recent.length === 0 ? (
            <div className="h-48 flex flex-col items-center justify-center text-slate-600 text-sm">
              <Activity className="w-8 h-8 mb-2 opacity-30" />
              <p>{isConnected ? 'Awaiting flows from worker…' : 'Reconnecting…'}</p>
            </div>
          ) : (
            <div className="overflow-x-auto max-h-96 overflow-y-auto">
              <table className="w-full">
                <thead className="sticky top-0 bg-slate-900">
                  <tr className="border-b border-slate-800 text-left">
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Time</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Source</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Destination</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Class</th>
                    <th className="px-3 py-2 text-[10px] font-semibold text-slate-500 uppercase tracking-wide">Score</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.map((flow, i) => (
                    <FlowRow
                      key={`${flow.entry_id ?? i}-recent`}
                      flow={flow}
                      onClick={() => setSelected(flow)}
                      showAction={false}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {selected && (
        <FlowDetailModal flow={selected} onClose={() => setSelected(null)} />
      )}
    </>
  );
}
