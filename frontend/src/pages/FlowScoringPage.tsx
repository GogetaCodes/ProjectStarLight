import React, { useState, useEffect, useCallback } from 'react';
import {
  Search, RefreshCw, CheckCircle, AlertTriangle,
  Shield, Activity, Cpu, Globe, Info, BookOpen, X,
  ChevronLeft, ChevronRight as ChevronRightIcon, Sparkles,
} from 'lucide-react';
import {
  fetchFlows, scoreFlowDirect, submitTrainingData, fetchTrainingDataStats,
  classifySuggest,
  FlowAnalysis, FlowScoreRequest, FlowScoreDetailedResponse, TrainingDataStats,
  ClassifySuggestResponse,
} from '../api/client';

// ── Constants ─────────────────────────────────────────────────────────────────

const THREAT_LABELS = [
  'BENIGN',
  'DDoS',
  'PortScan',
  'FTP-Patator',
  'SSH-Patator',
  'Bot',
  'DoS',
  'DoS Slowloris',
  'Infiltration',
  'WebAttack – Brute Force',
  'WebAttack – XSS',
  'WebAttack – SQL Injection',
  'Heartbleed',
];

const ACTION_COLORS: Record<string, string> = {
  ALLOW: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30',
  MONITOR: 'text-amber-400 bg-amber-500/10 border-amber-500/30',
  ALERT: 'text-orange-400 bg-orange-500/10 border-orange-500/30',
  BLOCK: 'text-red-400 bg-red-500/10 border-red-500/30',
};

const CLASS_COLORS: Record<string, string> = {
  BENIGN: 'bg-emerald-500/20 text-emerald-400',
  DDoS: 'bg-red-500/20 text-red-400',
  PortScan: 'bg-orange-500/20 text-orange-400',
  Bot: 'bg-red-500/20 text-red-400',
  Infiltration: 'bg-red-500/20 text-red-400',
  DoS: 'bg-red-500/20 text-red-400',
};

// ── Helpers ───────────────────────────────────────────────────────────────────

const scoreBar = (val: number | null | undefined, label: string, color: string) => {
  if (val == null) return null;
  const pct = Math.round(val * 100);
  return (
    <div className="space-y-1">
      <div className="flex justify-between text-xs">
        <span className="text-slate-400">{label}</span>
        <span className={color}>{pct}%</span>
      </div>
      <div className="h-1.5 bg-slate-700 rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${
            val < 0.3 ? 'bg-emerald-400' : val < 0.6 ? 'bg-amber-400' : val < 0.8 ? 'bg-orange-400' : 'bg-red-400'
          }`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
};

const fmtBytes = (b: number) => {
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / 1048576).toFixed(2)} MB`;
};

const fmtNum = (n: number) => n.toLocaleString();

// ── Sub-components ────────────────────────────────────────────────────────────

interface DetailRowProps { label: string; value: React.ReactNode }
const DetailRow: React.FC<DetailRowProps> = ({ label, value }) => (
  <div className="flex justify-between items-start gap-2 py-1.5 border-b border-slate-800 last:border-0">
    <span className="text-xs text-slate-500 flex-shrink-0 w-32">{label}</span>
    <span className="text-xs text-slate-200 text-right break-all">{value}</span>
  </div>
);

// ── Main Page ─────────────────────────────────────────────────────────────────

type PanelTab = 'flow' | 'score' | 'otx';

const FlowScoringPage: React.FC = () => {
  // Flow list
  const [flows, setFlows] = useState<FlowAnalysis[]>([]);
  const [listLoading, setListLoading] = useState(false);
  const [listError, setListError] = useState('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);
  const PAGE_SIZE = 15;

  // Selected flow + form
  const [selected, setSelected] = useState<FlowAnalysis | null>(null);
  const [form, setForm] = useState<FlowScoreRequest>({
    src_ip: '', dst_ip: '', src_port: 0, dst_port: 0,
    protocol: 'TCP', duration: 0, packets: 0, total_bytes: 0, tcp_flags: '',
  });
  const [label, setLabel] = useState('BENIGN');
  const [confidence, setConfidence] = useState(1.0);
  // Plain-terms trust tier (1-5). Mapped to backend `operator_weight`.
  const [operatorWeight, setOperatorWeight] = useState<number>(3);
  const [notes, setNotes] = useState('');

  // Score result
  const [scoring, setScoring] = useState(false);
  const [scoreResult, setScoreResult] = useState<FlowScoreDetailedResponse | null>(null);
  const [scoreError, setScoreError] = useState('');

  // LLM suggestion
  const [suggesting, setSuggesting] = useState(false);
  const [suggestion, setSuggestion] = useState<ClassifySuggestResponse | null>(null);
  const [suggestError, setSuggestError] = useState('');

  // Training submission
  const [submitting, setSubmitting] = useState(false);
  const [submitResult, setSubmitResult] = useState<string | null>(null);
  const [trainingStats, setTrainingStats] = useState<TrainingDataStats | null>(null);

  // Right panel
  const [panelTab, setPanelTab] = useState<PanelTab>('flow');
  const [panelOpen, setPanelOpen] = useState(false);

  // ── Load flows ───────────────────────────────────────────────────────────
  const loadFlows = useCallback(() => {
    setListLoading(true);
    fetchFlows({ page, page_size: PAGE_SIZE })
      .then((r) => {
        setFlows(r.data.flows);
        setTotal(r.data.total);
        setListError('');
      })
      .catch((e) => setListError(e?.response?.data?.detail || 'Failed to load flows'))
      .finally(() => setListLoading(false));
  }, [page]);

  useEffect(() => { loadFlows(); }, [loadFlows]);

  // Auto-refresh the flow list so ML/DL verdicts arriving from the
  // real-time scoring pipeline show up in the UI without a manual click.
  // Pauses while a flow is being scored or a training submission is in
  // flight to avoid yanking the user's selection out from under them.
  useEffect(() => {
    if (scoring || submitting || suggesting) return;
    const id = window.setInterval(() => {
      loadFlows();
      fetchTrainingDataStats()
        .then((r) => setTrainingStats(r.data))
        .catch(() => {});
    }, 5000);
    return () => window.clearInterval(id);
  }, [loadFlows, scoring, submitting, suggesting]);

  useEffect(() => {
    fetchTrainingDataStats()
      .then((r) => setTrainingStats(r.data))
      .catch(() => {});
  }, [submitResult]);

  // ── Select a flow → populate form ────────────────────────────────────────
  const selectFlow = (f: FlowAnalysis) => {
    setSelected(f);
    setForm({
      src_ip: f.src_ip,
      dst_ip: f.dst_ip,
      src_port: f.src_port,
      dst_port: f.dst_port,
      protocol: f.protocol,
      duration: f.duration_seconds,
      packets: f.packets_sent + f.packets_received,
      total_bytes: f.bytes_sent + f.bytes_received,
      tcp_flags: f.tcp_flags || '',
    });
    setLabel(f.classification || 'BENIGN');
    setScoreResult(null);
    setScoreError('');
    setSubmitResult(null);
    setPanelOpen(true);
    setPanelTab('flow');
  };

  // ── Score the flow via ML ─────────────────────────────────────────────────
  const handleScore = async () => {
    setScoring(true);
    setScoreError('');
    setScoreResult(null);
    try {
      const r = await scoreFlowDirect(form);
      setScoreResult(r.data);
      setPanelTab('score');
      setPanelOpen(true);
    } catch (e: any) {
      setScoreError(e?.response?.data?.detail || 'Scoring failed');
    } finally {
      setScoring(false);
    }
  };

  // ── Submit to training dataset ────────────────────────────────────────────
  const handleSubmitTraining = async () => {
    setSubmitting(true);
    setSubmitResult(null);
    try {
      const r = await submitTrainingData({
        flow: form,
        operator_label: label,
        confidence,
        operator_weight: operatorWeight,
        notes: notes || undefined,
        score_result: scoreResult
          ? (scoreResult as unknown as Record<string, unknown>)
          : undefined,
      });
      setSubmitResult(`Accepted — ${r.data.labeled_flow_count} labeled flows total`);
    } catch (e: any) {
      setSubmitResult(`Error: ${e?.response?.data?.detail || 'Submission failed'}`);
    } finally {
      setSubmitting(false);
    }
  };

  // ── Ask the LLM assistant for a suggested label + rule ────────────────────
  const handleSuggest = async () => {
    setSuggesting(true);
    setSuggestError('');
    setSuggestion(null);
    try {
      const r = await classifySuggest(form);
      setSuggestion(r.data);
      // Pre-fill the label so the operator can accept with one click.
      if (r.data.suggested_label) {
        setLabel(r.data.suggested_label);
      }
    } catch (e: any) {
      setSuggestError(e?.response?.data?.detail || 'Suggestion failed');
    } finally {
      setSuggesting(false);
    }
  };

  // ── Filtering ─────────────────────────────────────────────────────────────
  const filtered = flows.filter((f) => {
    if (!search) return true;
    const s = search.toLowerCase();
    return (
      f.src_ip.includes(s) ||
      f.dst_ip.includes(s) ||
      String(f.src_port).includes(s) ||
      String(f.dst_port).includes(s) ||
      f.protocol.toLowerCase().includes(s) ||
      f.classification.toLowerCase().includes(s)
    );
  });

  const scoreColor = (s: number) =>
    s < 0.3 ? 'text-emerald-400' : s < 0.6 ? 'text-amber-400' : s < 0.8 ? 'text-orange-400' : 'text-red-400';

  const totalPages = Math.ceil(total / PAGE_SIZE);

  // ─────────────────────────────────────────────────────────────────────────
  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Shield className="w-6 h-6 text-cyan-400" />
            Flow Scoring &amp; Training
          </h1>
          <p className="text-sm text-slate-500 mt-0.5">
            Select a captured flow, score it with the ML ensemble, then label it for training.
          </p>
        </div>
        <div className="flex items-center gap-3">
          {trainingStats && (
            <div className="text-xs text-slate-400 bg-slate-800 border border-slate-700 rounded-lg px-3 py-2">
              <span className="text-slate-500">Training samples: </span>
              <span className="text-cyan-400 font-medium">{trainingStats.total.toLocaleString()}</span>
            </div>
          )}
          <button
            onClick={loadFlows}
            className="flex items-center gap-2 px-3 py-2 text-sm bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg text-slate-300 transition-colors"
          >
            <RefreshCw className={`w-4 h-4 ${listLoading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Main 3-column layout */}
      <div className="flex gap-4 min-h-[calc(100vh-180px)]">

        {/* ── Column 1: Flow Picker ───────────────────────────────────────── */}
        <div className="w-[400px] flex-shrink-0 bg-slate-900 border border-slate-800 rounded-xl flex flex-col">
          <div className="p-3 border-b border-slate-800">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-slate-500" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by IP, port, protocol…"
                className="w-full pl-8 pr-3 py-2 text-xs bg-slate-800 border border-slate-700 rounded-lg text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          {listError && (
            <div className="mx-3 mt-2 p-2 bg-red-500/10 border border-red-500/20 rounded text-xs text-red-400">
              {listError}
            </div>
          )}

          {/* Table */}
          <div className="flex-1 overflow-y-auto text-xs">
            <table className="w-full">
              <thead className="sticky top-0 bg-slate-900 border-b border-slate-800">
                <tr>
                  <th className="text-left px-3 py-2 text-slate-500 font-medium">Src → Dst</th>
                  <th className="text-left px-3 py-2 text-slate-500 font-medium">Proto</th>
                  <th className="text-right px-3 py-2 text-slate-500 font-medium">Score</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 && !listLoading && (
                  <tr>
                    <td colSpan={3} className="px-3 py-6 text-center text-slate-600">
                      No flows match
                    </td>
                  </tr>
                )}
                {filtered.map((f) => {
                  const isSelected = selected?.flow_id === f.flow_id;
                  return (
                    <tr
                      key={f.flow_id}
                      onClick={() => selectFlow(f)}
                      className={`border-b border-slate-800 cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-cyan-500/10 border-l-2 border-l-cyan-500'
                          : 'hover:bg-slate-800'
                      }`}
                    >
                      <td className="px-3 py-2">
                        <div className="font-mono text-slate-200">{f.src_ip}:{f.src_port}</div>
                        <div className="font-mono text-slate-500">{f.dst_ip}:{f.dst_port}</div>
                      </td>
                      <td className="px-3 py-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                            CLASS_COLORS[f.classification] || 'bg-slate-500/20 text-slate-400'
                          }`}
                        >
                          {f.protocol}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-right">
                        <span className={`font-mono font-medium ${scoreColor(f.threat_score)}`}>
                          {f.threat_score.toFixed(2)}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="p-2 border-t border-slate-800 flex items-center justify-between text-xs text-slate-500">
            <span>{total.toLocaleString()} flows</span>
            <div className="flex items-center gap-1">
              <button
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page === 1}
                className="p-1 rounded hover:bg-slate-800 disabled:opacity-30 transition-colors"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <span>{page}/{Math.max(1, totalPages)}</span>
              <button
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                disabled={page >= totalPages}
                className="p-1 rounded hover:bg-slate-800 disabled:opacity-30 transition-colors"
              >
                <ChevronRightIcon className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>

        {/* ── Column 2: Scoring Workspace ────────────────────────────────── */}
        <div className="flex-1 bg-slate-900 border border-slate-800 rounded-xl flex flex-col overflow-y-auto">
          {!selected ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center gap-3 p-8">
              <Activity className="w-12 h-12 text-slate-700" />
              <p className="text-slate-500 text-sm">Select a flow from the left panel to begin scoring.</p>
              <p className="text-slate-600 text-xs">You can also fill in the form manually for any flow.</p>
            </div>
          ) : (
            <div className="p-5 space-y-5">
              {/* Flow identity header */}
              <div className="flex items-center gap-3">
                <div className="flex-1 min-w-0">
                  <p className="text-xs text-slate-500">Selected flow</p>
                  <p className="font-mono text-sm text-white truncate">{selected.flow_key}</p>
                </div>
                <button
                  onClick={() => setPanelOpen(!panelOpen)}
                  className="flex items-center gap-1.5 text-xs text-cyan-400 hover:text-cyan-300 bg-cyan-500/10 border border-cyan-500/20 rounded-lg px-3 py-1.5 transition-colors"
                >
                  <Info className="w-3.5 h-3.5" />
                  {panelOpen ? 'Hide' : 'Details'}
                </button>
              </div>

              {/* Form grid */}
              <div>
                <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3">
                  Flow Parameters
                </h3>
                <div className="grid grid-cols-2 gap-3">
                  {(
                    [
                      ['src_ip', 'Source IP', 'text'],
                      ['dst_ip', 'Destination IP', 'text'],
                      ['src_port', 'Source Port', 'number'],
                      ['dst_port', 'Destination Port', 'number'],
                      ['packets', 'Total Packets', 'number'],
                      ['total_bytes', 'Total Bytes', 'number'],
                      ['duration', 'Duration (s)', 'number'],
                    ] as [keyof FlowScoreRequest, string, string][]
                  ).map(([key, lbl, typ]) => (
                    <div key={key}>
                      <label className="block text-xs text-slate-500 mb-1">{lbl}</label>
                      <input
                        type={typ}
                        value={form[key] as string | number}
                        onChange={(e) =>
                          setForm((prev) => ({
                            ...prev,
                            [key]: typ === 'number' ? Number(e.target.value) : e.target.value,
                          }))
                        }
                        className="w-full px-3 py-2 text-sm bg-slate-800 border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
                      />
                    </div>
                  ))}

                  {/* Protocol */}
                  <div>
                    <label className="block text-xs text-slate-500 mb-1">Protocol</label>
                    <select
                      value={form.protocol}
                      onChange={(e) => setForm((prev) => ({ ...prev, protocol: e.target.value }))}
                      className="w-full px-3 py-2 text-sm bg-slate-800 border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
                    >
                      {['TCP', 'UDP', 'ICMP', 'Other'].map((p) => (
                        <option key={p} value={p}>{p}</option>
                      ))}
                    </select>
                  </div>

                  {/* TCP Flags */}
                  <div>
                    <label className="block text-xs text-slate-500 mb-1">TCP Flags (optional)</label>
                    <input
                      type="text"
                      value={form.tcp_flags || ''}
                      onChange={(e) => setForm((prev) => ({ ...prev, tcp_flags: e.target.value }))}
                      placeholder="ACK,PSH"
                      className="w-full px-3 py-2 text-sm bg-slate-800 border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500 placeholder-slate-600"
                    />
                  </div>
                </div>
              </div>

              {/* Score Action */}
              <div>
                <button
                  onClick={handleScore}
                  disabled={scoring || !form.src_ip || !form.dst_ip}
                  className="w-full flex items-center justify-center gap-2 px-4 py-2.5 bg-cyan-500 hover:bg-cyan-400 disabled:bg-slate-700 disabled:text-slate-500 rounded-lg text-sm font-semibold text-slate-900 transition-colors"
                >
                  {scoring ? (
                    <RefreshCw className="w-4 h-4 animate-spin" />
                  ) : (
                    <Cpu className="w-4 h-4" />
                  )}
                  {scoring ? 'Scoring…' : 'Score Flow via ML Ensemble'}
                </button>
                {scoreError && (
                  <p className="mt-2 text-xs text-red-400">{scoreError}</p>
                )}
              </div>

              {/* Inline score summary (click Details for full breakdown) */}
              {scoreResult && (
                <div
                  className="border border-slate-700 rounded-xl p-4 space-y-3 cursor-pointer hover:border-cyan-500/50 transition-colors"
                  onClick={() => { setPanelTab('score'); setPanelOpen(true); }}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-slate-400 font-medium">ML Ensemble Result</span>
                    <span
                      className={`text-xs font-bold px-2 py-0.5 rounded border ${
                        ACTION_COLORS[scoreResult.recommended_action] || 'text-slate-400 bg-slate-700 border-slate-600'
                      }`}
                    >
                      {scoreResult.recommended_action}
                    </span>
                  </div>
                  {scoreBar(scoreResult.ensemble_threat_score, 'Ensemble Threat Score', scoreColor(scoreResult.ensemble_threat_score))}
                  {scoreResult.classification && (
                    <div className="flex justify-between text-xs">
                      <span className="text-slate-500">Predicted Class</span>
                      <span className={CLASS_COLORS[scoreResult.classification.predicted_class] || 'text-slate-300'}>
                        {scoreResult.classification.predicted_class}{' '}
                        <span className="text-slate-500">
                          ({(scoreResult.classification.confidence * 100).toFixed(0)}% conf)
                        </span>
                      </span>
                    </div>
                  )}
                  <p className="text-[10px] text-slate-600 text-right">
                    Click to view full breakdown →
                  </p>
                </div>
              )}

              {/* Separator */}
              <div className="border-t border-slate-800" />

              {/* Training label section */}
              <div className="space-y-3">
                <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                  Add to Training Dataset
                </h3>
                <p className="text-xs text-slate-600">
                  Flows labeled here are appended as verified ground-truth and incorporated in the next model training run.
                  BENIGN flows expand the known-good baseline.
                </p>

                {/* LLM assistant: one-click suggestion */}
                <div className="space-y-2 p-3 rounded-lg bg-purple-500/5 border border-purple-500/20">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-semibold text-purple-300 uppercase tracking-wider flex items-center gap-1.5">
                      <Sparkles className="w-3.5 h-3.5" /> AI Assistant
                    </span>
                    <button
                      onClick={handleSuggest}
                      disabled={suggesting || !form.src_ip}
                      className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md bg-purple-600 hover:bg-purple-500 disabled:bg-slate-700 disabled:text-slate-500 text-white transition-colors"
                    >
                      {suggesting ? (
                        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Sparkles className="w-3.5 h-3.5" />
                      )}
                      {suggesting ? 'Thinking…' : 'Suggest label & rule'}
                    </button>
                  </div>
                  {suggestError && (
                    <div className="flex items-center gap-2 p-2 rounded text-xs bg-red-500/10 border border-red-500/20 text-red-400">
                      <AlertTriangle className="w-3.5 h-3.5 flex-shrink-0" /> {suggestError}
                    </div>
                  )}
                  {suggestion && (
                    <div className="space-y-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-slate-500">Suggested:</span>
                        <span
                          className={`px-2 py-0.5 rounded border ${
                            CLASS_COLORS[suggestion.suggested_label] || 'bg-purple-500/20 text-purple-300 border-purple-500/40'
                          }`}
                        >
                          {suggestion.suggested_label}
                        </span>
                        <span className="text-slate-500">action:</span>
                        <span
                          className={`px-2 py-0.5 rounded border ${
                            ACTION_COLORS[suggestion.suggested_action] || 'text-slate-400 bg-slate-700 border-slate-600'
                          }`}
                        >
                          {suggestion.suggested_action}
                        </span>
                        <span className="text-slate-500 ml-auto">
                          conf {(suggestion.confidence * 100).toFixed(0)}%
                        </span>
                      </div>
                      <p className="text-slate-300 leading-relaxed">{suggestion.explanation}</p>
                      {suggestion.alternative_labels.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {suggestion.alternative_labels.map((alt) => (
                            <button
                              key={alt.class}
                              onClick={() => setLabel(alt.class)}
                              className="px-2 py-0.5 text-[10px] rounded bg-slate-800 hover:bg-slate-700 text-slate-400 border border-slate-700 transition-colors"
                              title={`Use ${alt.class}`}
                            >
                              {alt.class} · {(alt.probability * 100).toFixed(0)}%
                            </button>
                          ))}
                        </div>
                      )}
                      {suggestion.suggested_rule && (
                        <details className="text-[11px]">
                          <summary className="cursor-pointer text-slate-400 hover:text-slate-200">
                            Draft firewall rule
                          </summary>
                          <div className="mt-2 space-y-2">
                            <p className="text-slate-300">{suggestion.suggested_rule.summary}</p>
                            <pre className="p-2 rounded bg-slate-950 border border-slate-800 text-slate-300 overflow-x-auto">
{suggestion.suggested_rule.iptables}
                            </pre>
                            <pre className="p-2 rounded bg-slate-950 border border-slate-800 text-slate-300 overflow-x-auto">
{suggestion.suggested_rule.suricata}
                            </pre>
                          </div>
                        </details>
                      )}
                      <p className="text-[10px] text-slate-600">
                        Source: {suggestion.backend} · {suggestion.latency_ms.toFixed(0)} ms
                      </p>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs text-slate-500 mb-1">Classification Label</label>
                    <select
                      value={label}
                      onChange={(e) => setLabel(e.target.value)}
                      className="w-full px-3 py-2 text-sm bg-slate-800 border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
                    >
                      {THREAT_LABELS.map((l) => (
                        <option key={l} value={l}>{l}</option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs text-slate-500 mb-1">
                      Operator Confidence ({Math.round(confidence * 100)}%)
                    </label>
                    <input
                      type="range"
                      min="0"
                      max="1"
                      step="0.05"
                      value={confidence}
                      onChange={(e) => setConfidence(Number(e.target.value))}
                      className="w-full mt-2.5 accent-cyan-400"
                    />
                  </div>
                </div>

                {/* Plain-terms trust tier — drives `operator_weight` sent to
                    the backend, which multiplies the balanced class weight
                    at training time. Each tier explains what it means in
                    plain language so operators don't need to reason about
                    gradient boosting. */}
                <div>
                  <label className="block text-xs text-slate-500 mb-2">
                    How sure are you? (Weights this flow during model training)
                  </label>
                  <div className="grid grid-cols-5 gap-1">
                    {[
                      { tier: 1, label: 'Unsure', desc: 'Best guess — model keeps default weight.', mul: '1×' },
                      { tier: 2, label: 'Probably', desc: 'Leans this way — modest boost.', mul: '2.5×' },
                      { tier: 3, label: 'Confident', desc: 'Reasonable analyst review.', mul: '5×' },
                      { tier: 4, label: 'Very sure', desc: 'Cross-checked against context.', mul: '7.5×' },
                      { tier: 5, label: 'Definitely', desc: 'Ground truth — "known good" or "known bad".', mul: '10×' },
                    ].map((t) => (
                      <button
                        key={t.tier}
                        onClick={() => setOperatorWeight(t.tier)}
                        title={`${t.desc}  (training weight ${t.mul})`}
                        className={`px-2 py-2 rounded-lg text-[10px] font-medium transition-colors border ${
                          operatorWeight === t.tier
                            ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/60'
                            : 'bg-slate-800 text-slate-400 border-slate-700 hover:border-slate-600 hover:text-slate-300'
                        }`}
                      >
                        <div>{t.label}</div>
                        <div className="text-[9px] opacity-70 mt-0.5">{t.mul}</div>
                      </button>
                    ))}
                  </div>
                  <p className="text-[10px] text-slate-600 mt-2 leading-relaxed">
                    {operatorWeight === 1 && 'Unsure — the flow is recorded but training weights it no more than an auto-generated sample.'}
                    {operatorWeight === 2 && 'Probably — gives the label a small lift so the model notices it, without overriding the dataset.'}
                    {operatorWeight === 3 && 'Confident — a typical analyst review. The model treats it as a solid labeled sample.'}
                    {operatorWeight === 4 && 'Very sure — strong emphasis. Useful when you have external validation (PCAP, ticket, log).'}
                    {operatorWeight === 5 && 'Definitely — "known good" or "known bad". The model will strongly prefer learning this pattern.'}
                  </p>
                </div>

                <div>
                  <label className="block text-xs text-slate-500 mb-1">Analyst Notes (optional)</label>
                  <textarea
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    rows={3}
                    placeholder="Describe why this flow is classified this way, context, indicators…"
                    className="w-full px-3 py-2 text-xs bg-slate-800 border border-slate-700 rounded-lg text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 resize-none"
                  />
                </div>

                <button
                  onClick={handleSubmitTraining}
                  disabled={submitting || !form.src_ip}
                  className="w-full flex items-center justify-center gap-2 px-4 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-700 disabled:text-slate-500 rounded-lg text-sm font-semibold text-white transition-colors"
                >
                  {submitting ? (
                    <RefreshCw className="w-4 h-4 animate-spin" />
                  ) : (
                    <BookOpen className="w-4 h-4" />
                  )}
                  {submitting ? 'Submitting…' : `Add to Training Data as ${label}`}
                </button>

                {submitResult && (
                  <div
                    className={`flex items-center gap-2 p-3 rounded-lg text-xs ${
                      submitResult.startsWith('Error')
                        ? 'bg-red-500/10 border border-red-500/20 text-red-400'
                        : 'bg-emerald-500/10 border border-emerald-500/20 text-emerald-400'
                    }`}
                  >
                    {submitResult.startsWith('Error') ? (
                      <AlertTriangle className="w-4 h-4 flex-shrink-0" />
                    ) : (
                      <CheckCircle className="w-4 h-4 flex-shrink-0" />
                    )}
                    {submitResult}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* ── Column 3: Technical Detail Panel ───────────────────────────── */}
        <div
          className={`flex-shrink-0 bg-slate-900 border border-slate-800 rounded-xl flex flex-col transition-all duration-300 overflow-hidden ${
            panelOpen ? 'w-[360px]' : 'w-0 border-0'
          }`}
        >
          {panelOpen && selected && (
            <>
              {/* Panel header + tabs */}
              <div className="p-3 border-b border-slate-800">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-slate-300">Technical Breakdown</span>
                  <button
                    onClick={() => setPanelOpen(false)}
                    className="p-1 rounded hover:bg-slate-800 text-slate-500 hover:text-slate-300 transition-colors"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
                <div className="flex gap-1">
                  {(['flow', 'score', 'otx'] as PanelTab[]).map((t) => (
                    <button
                      key={t}
                      onClick={() => setPanelTab(t)}
                      className={`flex-1 text-[10px] font-medium py-1.5 rounded-lg capitalize transition-colors ${
                        panelTab === t
                          ? 'bg-cyan-500/20 text-cyan-400'
                          : 'text-slate-500 hover:text-slate-300 hover:bg-slate-800'
                      }`}
                    >
                      {t === 'flow' ? 'Flow Details' : t === 'score' ? 'Score Results' : 'OTX Intel'}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex-1 overflow-y-auto p-3 space-y-4">
                {/* ── Flow Details Tab ───────────────────────────────── */}
                {panelTab === 'flow' && (
                  <>
                    {/* Connection */}
                    <Section title="Connection">
                      <DetailRow label="Flow Key" value={<span className="font-mono text-[10px]">{selected.flow_key}</span>} />
                      <DetailRow label="State" value={selected.state} />
                      <DetailRow label="TCP Flags" value={selected.tcp_flags || '—'} />
                      <DetailRow label="App Protocol" value={selected.app_protocol || '—'} />
                      <DetailRow label="Duration" value={`${selected.duration_seconds.toFixed(2)} s`} />
                      <DetailRow label="First Seen" value={new Date(selected.first_seen).toLocaleTimeString()} />
                      <DetailRow label="Last Seen" value={new Date(selected.last_seen).toLocaleTimeString()} />
                    </Section>

                    {/* Traffic */}
                    <Section title="Traffic">
                      <DetailRow label="Pkts Sent" value={fmtNum(selected.packets_sent)} />
                      <DetailRow label="Pkts Received" value={fmtNum(selected.packets_received)} />
                      <DetailRow label="Bytes Sent" value={fmtBytes(selected.bytes_sent)} />
                      <DetailRow label="Bytes Recv" value={fmtBytes(selected.bytes_received)} />
                      <DetailRow label="Packet Rate" value={`${selected.packet_rate?.toFixed(0) ?? '—'}/s`} />
                      <DetailRow label="Byte Rate" value={`${fmtBytes(selected.byte_rate ?? 0)}/s`} />
                      <DetailRow label="Avg Pkt (fwd)" value={`${selected.avg_pkt_size_fwd?.toFixed(0) ?? '—'} B`} />
                      <DetailRow label="Avg Pkt (rev)" value={`${selected.avg_pkt_size_rev?.toFixed(0) ?? '—'} B`} />
                    </Section>

                    {/* Src Intel */}
                    <Section title="Source Intelligence">
                      <DetailRow label="IP" value={<span className="font-mono">{selected.src_intel.ip}</span>} />
                      <DetailRow label="Class" value={selected.src_intel.ip_class} />
                      <DetailRow label="Private" value={selected.src_intel.is_private ? 'Yes' : 'No'} />
                      <DetailRow label="Geo" value={selected.src_intel.geo_hint || '—'} />
                      <DetailRow label="rDNS" value={selected.src_intel.reverse_dns || '—'} />
                      <DetailRow label="Service" value={selected.src_service?.service || '—'} />
                      <DetailRow label="Svc Risk" value={
                        <span className={
                          selected.src_service?.risk === 'critical' ? 'text-red-400' :
                          selected.src_service?.risk === 'high' ? 'text-orange-400' :
                          selected.src_service?.risk === 'medium' ? 'text-amber-400' : 'text-slate-400'
                        }>
                          {selected.src_service?.risk || '—'}
                        </span>
                      } />
                    </Section>

                    {/* Dst Intel */}
                    <Section title="Destination Intelligence">
                      <DetailRow label="IP" value={<span className="font-mono">{selected.dst_intel.ip}</span>} />
                      <DetailRow label="Class" value={selected.dst_intel.ip_class} />
                      <DetailRow label="Private" value={selected.dst_intel.is_private ? 'Yes' : 'No'} />
                      <DetailRow label="Geo" value={selected.dst_intel.geo_hint || '—'} />
                      <DetailRow label="rDNS" value={selected.dst_intel.reverse_dns || '—'} />
                      <DetailRow label="Service" value={selected.dst_service?.service || '—'} />
                      <DetailRow label="Svc Desc" value={
                        <span className="text-[10px]">{selected.dst_service?.description || '—'}</span>
                      } />
                    </Section>

                    {/* OS Fingerprint */}
                    {(selected.src_os.os_family !== 'Unknown' || selected.dst_os.os_family !== 'Unknown') && (
                      <Section title="OS Fingerprint">
                        <DetailRow label="Src OS" value={selected.src_os.os_family} />
                        <DetailRow label="Src Conf" value={`${(selected.src_os.confidence * 100).toFixed(0)}%`} />
                        <DetailRow label="Dst OS" value={selected.dst_os.os_family} />
                        <DetailRow label="Dst Conf" value={`${(selected.dst_os.confidence * 100).toFixed(0)}%`} />
                      </Section>
                    )}

                    {/* Category detail */}
                    {selected.category_detail && (
                      <Section title="Category Analysis">
                        <div className="space-y-2">
                          <p className="text-xs text-slate-300">{selected.category_detail.summary}</p>
                          <p className="text-xs text-slate-500 leading-relaxed">{selected.category_detail.detail}</p>
                          {selected.category_detail.indicators.length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-1">
                              {selected.category_detail.indicators.map((ind) => (
                                <span key={ind} className="text-[10px] bg-slate-800 text-slate-400 px-1.5 py-0.5 rounded">
                                  {ind}
                                </span>
                              ))}
                            </div>
                          )}
                          {selected.category_detail.mitre_tactics.length > 0 && (
                            <div>
                              <p className="text-[10px] text-slate-500 mb-1">MITRE ATT&amp;CK</p>
                              <div className="flex flex-wrap gap-1">
                                {selected.category_detail.mitre_tactics.map((t) => (
                                  <span key={t} className="text-[10px] bg-red-500/10 text-red-400 border border-red-500/20 px-1.5 py-0.5 rounded">
                                    {t}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      </Section>
                    )}
                  </>
                )}

                {/* ── Score Results Tab ──────────────────────────────── */}
                {panelTab === 'score' && (
                  <>
                    {!scoreResult ? (
                      <div className="flex flex-col items-center justify-center h-40 gap-2 text-slate-600 text-xs">
                        <Cpu className="w-8 h-8" />
                        <p>Score the flow first using the button on the left.</p>
                      </div>
                    ) : (
                      <>
                        <Section title="Decision">
                          <div className="flex items-center justify-between py-2">
                            <span className="text-xs text-slate-400">Recommended Action</span>
                            <span
                              className={`text-sm font-bold px-3 py-1 rounded-lg border ${
                                ACTION_COLORS[scoreResult.recommended_action] || 'text-slate-300 bg-slate-800 border-slate-700'
                              }`}
                            >
                              {scoreResult.recommended_action}
                            </span>
                          </div>
                          <DetailRow label="Inference Time" value={`${scoreResult.inference_time_ms.toFixed(1)} ms`} />
                          <DetailRow label="Scored At" value={new Date(scoreResult.timestamp).toLocaleTimeString()} />
                        </Section>

                        <Section title="Threat Scores">
                          <div className="space-y-3 py-1">
                            {scoreBar(scoreResult.ensemble_threat_score, 'Ensemble Threat Score', scoreColor(scoreResult.ensemble_threat_score))}
                            {scoreBar(scoreResult.anomaly_score, 'Anomaly Score', scoreColor(scoreResult.anomaly_score ?? 0))}
                            {scoreBar(scoreResult.payload_risk, 'Payload Risk', scoreColor(scoreResult.payload_risk ?? 0))}
                            {scoreBar(scoreResult.behavioral_risk, 'Behavioral Risk', scoreColor(scoreResult.behavioral_risk ?? 0))}
                          </div>
                        </Section>

                        {scoreResult.classification && (
                          <Section title="Classification">
                            <DetailRow
                              label="Predicted Class"
                              value={
                                <span className={`font-medium ${CLASS_COLORS[scoreResult.classification.predicted_class] || 'text-slate-300'}`}>
                                  {scoreResult.classification.predicted_class}
                                </span>
                              }
                            />
                            <DetailRow
                              label="Confidence"
                              value={`${(scoreResult.classification.confidence * 100).toFixed(1)}%`}
                            />
                          </Section>
                        )}
                      </>
                    )}
                  </>
                )}

                {/* ── OTX Intel Tab ──────────────────────────────────── */}
                {panelTab === 'otx' && (
                  <>
                    {!selected.otx || !selected.otx.enabled ? (
                      <div className="flex flex-col items-center justify-center h-40 gap-2 text-slate-600 text-xs">
                        <Globe className="w-8 h-8" />
                        <p className="text-center">
                          OTX enrichment is disabled or unavailable.
                          <br />Configure <code className="bg-slate-800 px-1 rounded">OTX_API_KEY</code> to enable.
                        </p>
                      </div>
                    ) : (
                      <>
                        <Section title="Source IP Reputation">
                          <DetailRow label="Reputation" value={selected.otx.src_reputation.toFixed(2)} />
                          <DetailRow label="Pulse Count" value={selected.otx.src_pulse_count} />
                          <DetailRow label="Country" value={selected.otx.src_country || '—'} />
                          <DetailRow label="ASN" value={selected.otx.src_as_name || '—'} />
                          <DetailRow label="Known Attacker" value={selected.otx.src_is_known_attacker ? '⚠ Yes' : 'No'} />
                          <DetailRow label="Known Scanner" value={selected.otx.src_is_known_scanner ? '⚠ Yes' : 'No'} />
                          <DetailRow label="Tor Exit" value={selected.otx.src_is_tor_exit ? '⚠ Yes' : 'No'} />
                          {selected.otx.src_threat_types.length > 0 && (
                            <DetailRow
                              label="Threat Types"
                              value={selected.otx.src_threat_types.join(', ')}
                            />
                          )}
                        </Section>

                        <Section title="Destination IP Reputation">
                          <DetailRow label="Reputation" value={selected.otx.dst_reputation.toFixed(2)} />
                          <DetailRow label="Pulse Count" value={selected.otx.dst_pulse_count} />
                          <DetailRow label="Country" value={selected.otx.dst_country || '—'} />
                          <DetailRow label="ASN" value={selected.otx.dst_as_name || '—'} />
                          <DetailRow label="Known Attacker" value={selected.otx.dst_is_known_attacker ? '⚠ Yes' : 'No'} />
                          <DetailRow label="Known Scanner" value={selected.otx.dst_is_known_scanner ? '⚠ Yes' : 'No'} />
                        </Section>

                        <Section title="Score Adjustment">
                          <DetailRow label="Adjustment" value={selected.otx.score_adjustment.toFixed(3)} />
                          {selected.otx.adjustment_reasons.length > 0 && (
                            <div className="space-y-1 mt-1">
                              {selected.otx.adjustment_reasons.map((r, i) => (
                                <p key={i} className="text-[10px] text-slate-500 pl-2 border-l border-slate-700">{r}</p>
                              ))}
                            </div>
                          )}
                          {selected.otx.reclassification_hint && (
                            <DetailRow label="Reclassify →" value={
                              <span className="text-amber-400">{selected.otx.reclassification_hint}</span>
                            } />
                          )}
                        </Section>
                      </>
                    )}
                  </>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};

// ── Section wrapper ───────────────────────────────────────────────────────────
const Section: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <div className="bg-slate-800/50 border border-slate-700/50 rounded-lg p-3">
    <h4 className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider mb-2">{title}</h4>
    {children}
  </div>
);

export default FlowScoringPage;
