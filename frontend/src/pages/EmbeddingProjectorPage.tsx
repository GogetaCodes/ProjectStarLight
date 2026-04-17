import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  ScatterChart, Scatter, XAxis, YAxis, ZAxis, Tooltip,
  ResponsiveContainer, Cell, Legend,
} from 'recharts';
import {
  Brain, RefreshCw, Filter, Info, ZoomIn, ZoomOut,
  ChevronDown, AlertTriangle, Activity,
} from 'lucide-react';
import {
  fetchEmbeddings, fetchEmbeddingMetadata,
  EmbeddingPoint, EmbeddingProjectorData, EmbeddingMetadata,
} from '../api/client';

// ── Color palette per threat class ──────────────────────────────────────
const CLASS_COLORS: Record<string, string> = {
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

function getColor(cls: string) {
  return CLASS_COLORS[cls] || CLASS_COLORS.UNKNOWN;
}

// ── Custom tooltip ──────────────────────────────────────────────────────
function EmbeddingTooltip({ active, payload }: any) {
  if (!active || !payload?.length) return null;
  const p: EmbeddingPoint = payload[0].payload;
  return (
    <div className="bg-slate-800 border border-slate-600 rounded-lg p-3 text-xs shadow-xl max-w-xs">
      <p className="font-semibold mb-1" style={{ color: getColor(p.threat_class) }}>
        {p.threat_class}
      </p>
      <div className="space-y-0.5 text-slate-300">
        <p>Score: <span className="font-mono text-white">{(p.anomaly_score * 100).toFixed(1)}%</span></p>
        <p>Confidence: <span className="font-mono text-white">{(p.confidence * 100).toFixed(1)}%</span></p>
        <p>Src: <span className="font-mono text-cyan-400">{p.src_ip}</span></p>
        <p>Dst: <span className="font-mono text-purple-400">{p.dst_ip}</span></p>
        <p className="text-slate-500 pt-1">{new Date(p.timestamp).toLocaleTimeString()}</p>
      </div>
    </div>
  );
}

// ── Axis projection selector ────────────────────────────────────────────
type Axis = 'x' | 'y' | 'z';

const AXIS_LABELS: Record<Axis, string> = {
  x: 'Dim-1 (45% var.)',
  y: 'Dim-2 (28% var.)',
  z: 'Dim-3 (15% var.)',
};

// ── Main page ────────────────────────────────────────────────────────────
const EmbeddingProjectorPage: React.FC = () => {
  const [data, setData] = useState<EmbeddingProjectorData | null>(null);
  const [meta, setMeta] = useState<EmbeddingMetadata | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [selectedClasses, setSelectedClasses] = useState<Set<string>>(new Set());
  const [minScore, setMinScore] = useState(0);
  const [limit, setLimit] = useState(500);

  // Axis projection
  const [axisX, setAxisX] = useState<Axis>('x');
  const [axisY, setAxisY] = useState<Axis>('y');

  // Selected point
  const [selected, setSelected] = useState<EmbeddingPoint | null>(null);

  // Auto-refresh
  const [autoRefresh, setAutoRefresh] = useState(false);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [embRes, metaRes] = await Promise.all([
        fetchEmbeddings({ limit, min_anomaly_score: minScore }),
        fetchEmbeddingMetadata(),
      ]);
      setData(embRes.data);
      setMeta(metaRes.data);

      // Default select all classes
      if (selectedClasses.size === 0 && embRes.data.points.length > 0) {
        const classes = new Set(embRes.data.points.map((p) => p.threat_class));
        setSelectedClasses(classes);
      }
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Failed to load embedding data');
    } finally {
      setLoading(false);
    }
  }, [limit, minScore, selectedClasses.size]);

  useEffect(() => {
    loadData();
  }, []); // Initial load

  useEffect(() => {
    if (autoRefresh) {
      intervalRef.current = setInterval(loadData, 5000);
    } else {
      if (intervalRef.current) clearInterval(intervalRef.current);
    }
    return () => { if (intervalRef.current) clearInterval(intervalRef.current); };
  }, [autoRefresh, loadData]);

  // Filter points
  const filteredPoints = data?.points.filter(
    (p) =>
      (selectedClasses.size === 0 || selectedClasses.has(p.threat_class)) &&
      p.anomaly_score >= minScore,
  ) ?? [];

  // Group by class for colored scatter series
  const groupedByClass: Record<string, EmbeddingPoint[]> = {};
  filteredPoints.forEach((p) => {
    if (!groupedByClass[p.threat_class]) groupedByClass[p.threat_class] = [];
    groupedByClass[p.threat_class].push(p);
  });

  const allClasses = meta?.threat_classes ?? Object.keys(groupedByClass);

  const toggleClass = (cls: string) => {
    setSelectedClasses((prev) => {
      const next = new Set(prev);
      if (next.has(cls)) next.delete(cls);
      else next.add(cls);
      return next;
    });
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-3">
            <Brain className="w-7 h-7 text-cyan-400" />
            Embedding Projector
          </h1>
          <p className="text-slate-400 text-sm mt-1">
            Latent-space visualization of the anomaly autoencoder — each point is a flow, coloured
            by ML-predicted threat class.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setAutoRefresh(!autoRefresh)}
            className={`flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
              autoRefresh
                ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                : 'bg-slate-800 text-slate-400 hover:text-white'
            }`}
          >
            <Activity className={`w-4 h-4 ${autoRefresh ? 'animate-pulse' : ''}`} />
            Live
          </button>
          <button
            onClick={loadData}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 rounded-lg text-sm bg-slate-800 text-slate-300 hover:text-white hover:bg-slate-700 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Error Banner */}
      {error && (
        <div className="bg-red-500/10 border border-red-500/20 rounded-lg px-4 py-3 flex items-center gap-2 text-sm text-red-400">
          <AlertTriangle className="w-4 h-4 flex-shrink-0" />
          {error}
          <span className="text-red-300/60 text-xs ml-2">
            (The backend may not have scored any flows yet — score a flow to see embeddings)
          </span>
        </div>
      )}

      <div className="grid grid-cols-[280px_1fr] gap-6 items-start">
        {/* ── Left Panel: Controls + Legend ────────────────────────────── */}
        <div className="space-y-4">
          {/* Stats */}
          {meta && (
            <div className="bg-slate-800 rounded-xl p-4 space-y-3">
              <h3 className="text-sm font-semibold text-white">Dataset</h3>
              <div className="grid grid-cols-2 gap-2 text-xs">
                <div className="bg-slate-900 rounded p-2">
                  <p className="text-slate-500">Total Points</p>
                  <p className="text-white font-bold text-lg">{meta.total_points.toLocaleString()}</p>
                </div>
                <div className="bg-slate-900 rounded p-2">
                  <p className="text-slate-500">Avg Score</p>
                  <p className="text-white font-bold text-lg">
                    {(meta.avg_anomaly_score * 100).toFixed(1)}%
                  </p>
                </div>
                <div className="bg-slate-900 rounded p-2">
                  <p className="text-slate-500">Showing</p>
                  <p className="text-white font-bold text-lg">{filteredPoints.length.toLocaleString()}</p>
                </div>
                <div className="bg-slate-900 rounded p-2">
                  <p className="text-slate-500">Classes</p>
                  <p className="text-white font-bold text-lg">{allClasses.length}</p>
                </div>
              </div>
            </div>
          )}

          {/* Axis Projection */}
          <div className="bg-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ZoomIn className="w-4 h-4 text-slate-400" />
              Projection Axes
            </h3>
            {(['X', 'Y'] as const).map((label, i) => {
              const current = i === 0 ? axisX : axisY;
              const setter = i === 0 ? setAxisX : setAxisY;
              return (
                <div key={label} className="space-y-1">
                  <label className="text-xs text-slate-400">{label} Axis</label>
                  <div className="relative">
                    <select
                      value={current}
                      onChange={(e) => setter(e.target.value as Axis)}
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200 appearance-none pr-8"
                    >
                      {(['x', 'y', 'z'] as Axis[]).map((ax) => (
                        <option key={ax} value={ax}>{AXIS_LABELS[ax]}</option>
                      ))}
                    </select>
                    <ChevronDown className="absolute right-2 top-2.5 w-4 h-4 text-slate-500 pointer-events-none" />
                  </div>
                </div>
              );
            })}
          </div>

          {/* Filters */}
          <div className="bg-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Filter className="w-4 h-4 text-slate-400" />
              Filters
            </h3>
            <div className="space-y-1">
              <label className="text-xs text-slate-400">
                Min Anomaly Score: {(minScore * 100).toFixed(0)}%
              </label>
              <input
                type="range" min={0} max={0.9} step={0.05}
                value={minScore}
                onChange={(e) => setMinScore(parseFloat(e.target.value))}
                className="w-full accent-cyan-400"
              />
            </div>
            <div className="space-y-1">
              <label className="text-xs text-slate-400">Display Limit: {limit}</label>
              <input
                type="range" min={50} max={2000} step={50}
                value={limit}
                onChange={(e) => setLimit(parseInt(e.target.value))}
                className="w-full accent-cyan-400"
              />
            </div>
            <button
              onClick={loadData}
              className="w-full py-2 bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-medium rounded-lg hover:bg-cyan-500/20 transition-colors"
            >
              Apply Filters
            </button>
          </div>

          {/* Class Legend / Toggle */}
          <div className="bg-slate-800 rounded-xl p-4 space-y-2">
            <div className="flex items-center justify-between mb-1">
              <h3 className="text-sm font-semibold text-white">Threat Classes</h3>
              <button
                onClick={() =>
                  setSelectedClasses(
                    selectedClasses.size === allClasses.length ? new Set() : new Set(allClasses),
                  )
                }
                className="text-xs text-cyan-400 hover:underline"
              >
                {selectedClasses.size === allClasses.length ? 'Deselect all' : 'Select all'}
              </button>
            </div>
            {allClasses.map((cls) => {
              const count = meta?.class_distribution[cls] ?? groupedByClass[cls]?.length ?? 0;
              const active = selectedClasses.has(cls);
              return (
                <button
                  key={cls}
                  onClick={() => toggleClass(cls)}
                  className={`w-full flex items-center justify-between px-2 py-1.5 rounded-lg text-xs transition-colors ${
                    active ? 'bg-slate-700' : 'opacity-40 hover:opacity-60'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="w-2.5 h-2.5 rounded-full flex-shrink-0"
                      style={{ backgroundColor: getColor(cls) }}
                    />
                    <span className="text-slate-200 text-left truncate max-w-[130px]">{cls}</span>
                  </div>
                  <span className="text-slate-400 ml-1">{count.toLocaleString()}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* ── Main Chart ─────────────────────────────────────────────────── */}
        <div className="space-y-4">
          <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-700 flex items-center justify-between">
              <p className="text-sm font-semibold text-white">
                Latent Space — {AXIS_LABELS[axisX]} vs {AXIS_LABELS[axisY]}
              </p>
              <div className="flex items-center gap-1.5 text-xs text-slate-500">
                <Info className="w-3.5 h-3.5" />
                <span>Click a point to inspect</span>
              </div>
            </div>

            {loading && filteredPoints.length === 0 ? (
              <div className="h-[520px] flex items-center justify-center text-slate-500 text-sm animate-pulse">
                Loading embeddings…
              </div>
            ) : filteredPoints.length === 0 ? (
              <div className="h-[520px] flex flex-col items-center justify-center text-slate-500 gap-3">
                <Brain className="w-12 h-12 opacity-20" />
                <p className="text-sm">No embeddings yet.</p>
                <p className="text-xs text-center max-w-xs">
                  Score a flow via <code className="bg-slate-700 px-1 rounded">POST /api/v1/ml/embeddings/ingest</code>
                  {' '}to populate the projector, or enable live mode.
                </p>
              </div>
            ) : (
              <div className="h-[520px] p-2">
                <ResponsiveContainer width="100%" height="100%">
                  <ScatterChart>
                    <XAxis
                      type="number" dataKey={axisX}
                      name={AXIS_LABELS[axisX]}
                      tick={{ fontSize: 10, fill: '#64748b' }}
                      label={{ value: AXIS_LABELS[axisX], position: 'insideBottom', offset: -2, fontSize: 10, fill: '#64748b' }}
                    />
                    <YAxis
                      type="number" dataKey={axisY}
                      name={AXIS_LABELS[axisY]}
                      tick={{ fontSize: 10, fill: '#64748b' }}
                      label={{ value: AXIS_LABELS[axisY], angle: -90, position: 'insideLeft', fontSize: 10, fill: '#64748b' }}
                    />
                    <ZAxis
                      type="number" dataKey="anomaly_score"
                      range={[20, 200]}
                    />
                    <Tooltip content={<EmbeddingTooltip />} />
                    {Object.entries(groupedByClass).map(([cls, pts]) => (
                      selectedClasses.has(cls) && (
                        <Scatter
                          key={cls}
                          name={cls}
                          data={pts}
                          fill={getColor(cls)}
                          fillOpacity={0.75}
                          onClick={(p: any) => setSelected(p)}
                          cursor="pointer"
                        />
                      )
                    ))}
                  </ScatterChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          {/* Explained Variance Bar */}
          {data?.explained_variance && (
            <div className="bg-slate-800 rounded-xl p-4">
              <p className="text-xs text-slate-400 font-medium mb-3">
                Explained Variance by Latent Dimension (PCA)
              </p>
              <div className="flex items-end gap-1 h-16">
                {data.explained_variance.map((v, i) => (
                  <div key={i} className="flex flex-col items-center gap-1 flex-1">
                    <span className="text-[10px] text-slate-400">{(v * 100).toFixed(0)}%</span>
                    <div
                      className="w-full rounded-t bg-cyan-500/60"
                      style={{ height: `${v * 100 * 0.8}%`, minHeight: 4 }}
                    />
                    <span className="text-[10px] text-slate-500">D{i + 1}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Point Inspect Panel */}
      {selected && (
        <div className="bg-slate-800 border border-slate-700 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Inspecting Flow</h3>
            <button onClick={() => setSelected(null)} className="text-slate-500 hover:text-white text-xs">
              Close ×
            </button>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            {[
              ['Flow Key', selected.id],
              ['Threat Class', selected.threat_class],
              ['Anomaly Score', `${(selected.anomaly_score * 100).toFixed(1)}%`],
              ['Confidence', `${(selected.confidence * 100).toFixed(1)}%`],
              ['Source IP', selected.src_ip],
              ['Destination IP', selected.dst_ip],
              ['Dim-1', selected.x.toFixed(4)],
              ['Dim-2', selected.y.toFixed(4)],
            ].map(([k, v]) => (
              <div key={k} className="bg-slate-900 rounded p-2">
                <p className="text-slate-500 text-[10px] uppercase">{k}</p>
                <p
                  className="text-slate-200 font-mono font-medium truncate mt-0.5"
                  style={k === 'Threat Class' ? { color: getColor(String(v)) } : {}}
                >
                  {v}
                </p>
              </div>
            ))}
          </div>
          <p className="text-xs text-slate-500">
            Captured: {new Date(selected.timestamp).toLocaleString()}
          </p>
        </div>
      )}

      {/* Info Footer */}
      <div className="bg-slate-800/50 border border-slate-700/50 rounded-xl p-4 text-xs text-slate-500 leading-relaxed">
        <p className="flex items-start gap-2">
          <Info className="w-4 h-4 flex-shrink-0 mt-0.5 text-slate-600" />
          The embedding projector visualises the 8-dimensional latent space of the anomaly
          autoencoder projected to 2D. Each point represents one network flow. Tight clusters of
          the same class indicate the model has learned separable representations. Outliers
          far from their class cluster may warrant manual investigation. Point size scales with
          anomaly score — larger points are more anomalous.
        </p>
      </div>
    </div>
  );
};

export default EmbeddingProjectorPage;
