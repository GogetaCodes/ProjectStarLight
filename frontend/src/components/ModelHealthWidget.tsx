/**
 * REM-004 — Model Health widget.
 *
 * Polls the backend's /readyz endpoint (no auth required) and surfaces
 * the per-class state introduced for REM-006: which classes have enough
 * training support, which auto-route to UNKNOWN, and what enforcement
 * mode is active.
 */
import React, { useEffect, useState } from 'react';
import { Brain, AlertTriangle, ShieldCheck, ShieldOff } from 'lucide-react';

interface MlModelsBlock {
  status: 'healthy' | 'degraded' | 'error';
  total_classes: number;
  enabled_classes: number;
  disabled_class_names: string[];
  enforcement_mode?: string;
  detail?: string;
}

interface ReadyzResponse {
  status: 'ready' | 'not_ready';
  timestamp: string;
  checks: {
    models_loaded?: string;
    redis?: string;
    ml_models?: MlModelsBlock;
  };
}

const POLL_MS = 10_000;

function readyzUrl(): string {
  if (typeof window === 'undefined') return '/readyz';
  // Vite dev server has no proxy, hit backend directly. In container,
  // nginx exposes /backend/readyz on the same origin.
  if (window.location.port === '3000' || window.location.port === '5173') {
    return `http://${window.location.hostname}:8000/readyz`;
  }
  return '/backend/readyz';
}

export default function ModelHealthWidget() {
  const [data, setData] = useState<ReadyzResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const url = readyzUrl();

    const tick = async () => {
      try {
        const resp = await fetch(url, { cache: 'no-store' });
        const json = (await resp.json()) as ReadyzResponse;
        if (!cancelled) {
          setData(json);
          setError(null);
        }
      } catch (e) {
        if (!cancelled) setError(String(e));
      }
    };

    tick();
    const id = window.setInterval(tick, POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, []);

  const ml = data?.checks.ml_models;
  const isReady = data?.status === 'ready';
  const headlineColor =
    error || !data
      ? 'text-rose-400'
      : isReady && ml?.status === 'healthy'
      ? 'text-emerald-400'
      : 'text-amber-400';

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-semibold text-slate-300 flex items-center gap-2">
          <Brain className="w-4 h-4" />
          ML Model Health
        </h2>
        <span className={`text-xs font-medium uppercase tracking-wide ${headlineColor}`}>
          {error ? 'Unavailable' : isReady ? (ml?.status ?? 'unknown') : 'Not Ready'}
        </span>
      </div>

      {error && (
        <p className="text-xs text-rose-400">/readyz unreachable: {error}</p>
      )}

      {!error && data && (
        <div className="space-y-3 text-sm">
          <div className="flex items-center justify-between text-slate-400">
            <span>Models loaded</span>
            <span className="font-mono text-slate-200">
              {data.checks.models_loaded ?? '—'}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>Redis</span>
            <span className="font-mono text-slate-200">{data.checks.redis ?? '—'}</span>
          </div>

          {ml && (
            <>
              <div className="flex items-center justify-between text-slate-400">
                <span>Classes enabled</span>
                <span className="font-mono text-slate-200">
                  {ml.enabled_classes} / {ml.total_classes}
                </span>
              </div>
              {ml.enforcement_mode && (
                <div className="flex items-center justify-between text-slate-400">
                  <span>Enforcement mode</span>
                  <span className="inline-flex items-center gap-1 text-slate-200">
                    {ml.enforcement_mode === 'inline' ? (
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <ShieldOff className="w-3.5 h-3.5 text-amber-400" />
                    )}
                    <span className="font-mono">{ml.enforcement_mode}</span>
                  </span>
                </div>
              )}

              {ml.disabled_class_names.length > 0 && (
                <div className="bg-amber-500/10 border border-amber-500/30 rounded-lg p-3">
                  <div className="flex items-center gap-2 text-amber-400 text-xs font-semibold mb-2">
                    <AlertTriangle className="w-4 h-4" />
                    Auto-routed to UNKNOWN (REM-006)
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {ml.disabled_class_names.map((name: string) => (
                      <span
                        key={name}
                        className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-200 text-[10px] font-mono"
                      >
                        {name}
                      </span>
                    ))}
                  </div>
                  <p className="text-[11px] text-slate-400 mt-2 leading-snug">
                    Insufficient training support; predictions in these classes
                    are marked <span className="font-mono">UNKNOWN</span> and
                    flagged for human review.
                  </p>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}
