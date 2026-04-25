/**
 * REM-004 — Flow detail modal.
 *
 * Renders the full ML + enforcement payload for a single live flow that
 * the user clicked in LiveThreatFeed. The data is taken straight from
 * the WebSocket buffer (no extra API call) — this is the same compact
 * record persisted at ``scored:flow:<entry_id>`` by the worker.
 */
import { X, ShieldAlert, Cpu } from 'lucide-react';
import { LiveFlow } from '../hooks/useFlowWebSocket';

interface Props {
  flow: LiveFlow;
  onClose: () => void;
}

const ACTION_TONE: Record<string, string> = {
  BLOCK: 'text-rose-300 bg-rose-500/15 border-rose-500/30',
  REDIRECT: 'text-orange-300 bg-orange-500/15 border-orange-500/30',
  ALERT: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
  MONITOR: 'text-sky-300 bg-sky-500/15 border-sky-500/30',
  ALLOW: 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30',
};

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex flex-col">
      <span className="text-[10px] uppercase tracking-wide text-slate-500 font-semibold">
        {label}
      </span>
      <span className="text-sm text-slate-200 font-mono break-all">{value ?? '—'}</span>
    </div>
  );
}

export default function FlowDetailModal({ flow, onClose }: Props) {
  const action = (flow.response_action ?? flow.recommended_action ?? 'MONITOR').toUpperCase();
  const tone = ACTION_TONE[action] ?? ACTION_TONE.MONITOR;
  const scorePct = (flow.threat_score * 100).toFixed(1);

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="bg-slate-900 border border-slate-700 rounded-xl shadow-2xl max-w-3xl w-full max-h-[90vh] overflow-y-auto"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="sticky top-0 bg-slate-900 border-b border-slate-800 px-6 py-4 flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold text-white">Flow Details</h2>
            <p className="text-xs text-slate-500 font-mono">
              entry_id: {flow.entry_id ?? '—'}
            </p>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white transition-colors"
            aria-label="Close"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-6">
          {/* Connection */}
          <section>
            <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3">
              Connection
            </h3>
            <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
              <Field label="Source" value={`${flow.src_ip ?? '?'}:${flow.src_port ?? 0}`} />
              <Field label="Destination" value={`${flow.dst_ip ?? '?'}:${flow.dst_port ?? 0}`} />
              <Field label="Protocol" value={flow.protocol ?? '—'} />
              <Field label="Timestamp" value={flow.ts ?? '—'} />
            </div>
          </section>

          {/* ML Verdict */}
          <section className="bg-slate-950/50 border border-slate-800 rounded-lg p-4">
            <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3 flex items-center gap-2">
              <Cpu className="w-3.5 h-3.5" />
              ML Verdict
            </h3>
            <div className="flex items-center gap-6 mb-4">
              <div>
                <div className="text-xs text-slate-500">Predicted class</div>
                <div className="text-2xl font-bold text-white font-mono">
                  {flow.classification}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500">Threat score</div>
                <div className="text-2xl font-bold text-white">{scorePct}%</div>
              </div>
              <div>
                <div className="text-xs text-slate-500">Confidence</div>
                <div className="text-2xl font-bold text-white">
                  {(flow.confidence * 100).toFixed(1)}%
                </div>
              </div>
            </div>
            {flow.classification === 'UNKNOWN' && (
              <p className="text-xs text-amber-400 bg-amber-500/10 border border-amber-500/30 rounded px-3 py-2">
                Predicted class auto-routed to UNKNOWN under REM-006 due to
                insufficient training support. Flagged for human review.
              </p>
            )}
          </section>

          {/* Enforcement */}
          <section>
            <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3 flex items-center gap-2">
              <ShieldAlert className="w-3.5 h-3.5" />
              Response Decision
            </h3>
            <div className="space-y-3">
              <div className={`inline-flex items-center px-3 py-1.5 rounded-lg border font-mono text-sm font-semibold ${tone}`}>
                {action}
              </div>
              <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
                <Field label="Severity" value={flow.response_severity} />
                <Field label="Source" value={flow.response_source} />
                <Field label="Enforcement mode" value={flow.enforcement_mode} />
                <Field
                  label="Enforced"
                  value={
                    flow.enforcement_enforced === undefined
                      ? '—'
                      : flow.enforcement_enforced
                      ? 'yes'
                      : 'no'
                  }
                />
                <Field
                  label="Success"
                  value={
                    flow.enforcement_success === undefined
                      ? '—'
                      : flow.enforcement_success
                      ? 'yes'
                      : 'no'
                  }
                />
              </div>
              {flow.response_reason && (
                <div className="bg-slate-950 border border-slate-800 rounded p-3">
                  <div className="text-[10px] uppercase tracking-wide text-slate-500 font-semibold mb-1">
                    Reason
                  </div>
                  <div className="text-sm text-slate-300">{flow.response_reason}</div>
                </div>
              )}
            </div>
          </section>

          {/* Raw payload */}
          <section>
            <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">
              Raw Payload
            </h3>
            <pre className="bg-slate-950 border border-slate-800 rounded p-3 text-[11px] text-slate-400 font-mono overflow-x-auto">
              {JSON.stringify(flow, null, 2)}
            </pre>
          </section>
        </div>
      </div>
    </div>
  );
}
