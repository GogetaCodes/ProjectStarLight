import React, { useState, useEffect, useCallback } from 'react';
import { Filter, Pause, Play, ArrowUpDown } from 'lucide-react';
import { fetchCaptureStats, fetchFlows, CaptureStats, FlowAnalysis } from '../api/client';

interface FlowEntry {
  id: string;
  src_ip: string;
  src_port: number;
  src_host: string | null;
  dst_ip: string;
  dst_port: number;
  dst_host: string | null;
  protocol: string;
  packets: number;
  bytes: number;
  score: number;
  classification: string;
  timestamp: string;
}

const toFlowEntry = (f: FlowAnalysis): FlowEntry => ({
  id: f.flow_id,
  src_ip: f.src_ip,
  src_port: f.src_port,
  src_host: f.src_intel?.reverse_dns ?? null,
  dst_ip: f.dst_ip,
  dst_port: f.dst_port,
  dst_host: f.dst_intel?.reverse_dns ?? null,
  protocol: f.protocol,
  packets: f.packets_sent + f.packets_received,
  bytes: f.bytes_sent + f.bytes_received,
  score: f.threat_score,
  classification: f.classification,
  timestamp: f.last_seen || f.timestamp,
});

const TrafficPage: React.FC = () => {
  const [flows, setFlows] = useState<FlowEntry[]>([]);
  const [paused, setPaused] = useState(false);
  const [capture, setCapture] = useState<CaptureStats | null>(null);
  const [filter, setFilter] = useState('');
  const [debouncedFilter, setDebouncedFilter] = useState('');
  const [sortCol, setSortCol] = useState<keyof FlowEntry>('timestamp');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(50);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  // Debounce the filter box so typing does not hammer the backend.
  useEffect(() => {
    const t = setTimeout(() => setDebouncedFilter(filter.trim()), 300);
    return () => clearTimeout(t);
  }, [filter]);

  // Reset to page 1 whenever the active filter changes.
  useEffect(() => { setPage(1); }, [debouncedFilter]);

  const poll = useCallback(() => {
    if (paused) return;
    setLoading(true);

    // Route the user filter to the backend so pagination + search work
    // across the full capture stream, not just the current page in memory.
    // If the filter parses as an IP substring we treat it as src_ip;
    // otherwise we forward it as a classification hint.
    const params: Record<string, unknown> = { page, page_size: pageSize };
    if (debouncedFilter) {
      if (/^[\d.:]+$/.test(debouncedFilter)) {
        params.src_ip = debouncedFilter;
      } else {
        params.classification = debouncedFilter;
      }
    }

    fetchFlows(params)
      .then((r) => {
        setFlows(r.data.flows.map(toFlowEntry));
        setTotal(r.data.total || 0);
        setError('');
      })
      .catch((e) => setError(e?.response?.data?.detail || 'Failed to fetch flows'))
      .finally(() => setLoading(false));
    fetchCaptureStats().then((r) => setCapture(r.data)).catch(() => {});
  }, [paused, page, pageSize, debouncedFilter]);

  useEffect(() => {
    poll();
    // 5s poll is plenty for a flow monitor and avoids request overlap
    // when the backend is enriching a deep page.
    const id = setInterval(poll, 5000);
    return () => clearInterval(id);
  }, [poll]);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const scoreColor = (s: number) =>
    s < 0.3 ? 'text-emerald-400' : s < 0.6 ? 'text-amber-400' : s < 0.8 ? 'text-orange-400' : 'text-red-400';

  const classBadge = (cls: string) => {
    const colors: Record<string, string> = {
      BENIGN: 'bg-emerald-500/20 text-emerald-400',
      DDoS: 'bg-red-500/20 text-red-400',
      PortScan: 'bg-orange-500/20 text-orange-400',
      'FTP-Patator': 'bg-purple-500/20 text-purple-400',
      'SSH-Patator': 'bg-purple-500/20 text-purple-400',
      Infiltration: 'bg-red-500/20 text-red-400',
      Bot: 'bg-red-500/20 text-red-400',
      DoS: 'bg-red-500/20 text-red-400',
    };
    return colors[cls] || 'bg-slate-500/20 text-slate-400';
  };

  const handleSort = (col: keyof FlowEntry) => {
    if (sortCol === col) setSortAsc(!sortAsc);
    else { setSortCol(col); setSortAsc(true); }
  };

  const filtered = flows
    // Backend already applied src_ip / classification filters; the local
    // pass is kept only for instant-feel substring matches on the current
    // page (e.g. refining by dst_ip or protocol before the debounce fires).
    .filter((f) => {
      if (!filter) return true;
      const q = filter.toLowerCase();
      return (
        f.src_ip.includes(q) ||
        f.dst_ip.includes(q) ||
        f.protocol.toLowerCase().includes(q) ||
        f.classification.toLowerCase().includes(q)
      );
    })
    .sort((a, b) => {
      const av = a[sortCol], bv = b[sortCol];
      if (typeof av === 'number' && typeof bv === 'number') return sortAsc ? av - bv : bv - av;
      return sortAsc ? String(av).localeCompare(String(bv)) : String(bv).localeCompare(String(av));
    });

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Traffic Monitor</h1>
          <p className="text-sm text-slate-500">Live network flow analysis</p>
        </div>
        <div className="flex items-center gap-3">
          {capture && (
            <span className="text-xs text-slate-500">
              {capture.total_packets.toLocaleString()} pkts / {capture.active_flows} active
            </span>
          )}
          <button
            onClick={() => setPaused(!paused)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border ${
              paused
                ? 'border-emerald-500/30 text-emerald-400 bg-emerald-500/10'
                : 'border-amber-500/30 text-amber-400 bg-amber-500/10'
            }`}
          >
            {paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            {paused ? 'Resume' : 'Pause'}
          </button>
        </div>
      </div>

      {/* Filter */}
      <div className="flex items-center gap-3">
        <div className="relative flex-1 max-w-md">
          <Filter className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
          <input
            type="text"
            placeholder="Filter by IP, protocol, or classification…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            className="w-full pl-10 pr-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50"
          />
        </div>
        <span className="text-xs text-slate-600">{filtered.length} flows shown / {total.toLocaleString()} matched</span>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 rounded-lg px-4 py-3 text-sm text-red-400">
          {error}
        </div>
      )}

      {/* Pagination */}
      <div className="flex items-center gap-2 flex-wrap">
        <button
          onClick={() => setPage((p) => Math.max(1, p - 1))}
          disabled={page <= 1 || loading}
          className="px-3 py-1.5 text-xs bg-slate-800 text-slate-300 rounded-lg disabled:opacity-40"
        >
          Prev
        </button>
        <span className="text-xs text-slate-500">
          Page {page} of {totalPages}
          {total > 0 && <span className="text-slate-600"> · {total.toLocaleString()} matched</span>}
          {loading && <span className="ml-2 text-cyan-400">loading…</span>}
        </span>
        <button
          onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
          disabled={page >= totalPages || loading}
          className="px-3 py-1.5 text-xs bg-slate-800 text-slate-300 rounded-lg disabled:opacity-40"
        >
          Next
        </button>
        <div className="flex items-center gap-1 ml-2">
          {[1, Math.max(1, totalPages), totalPages].filter((v, i, a) => a.indexOf(v) === i && v !== page).slice(0, 2).map((p) => (
            <button
              key={p}
              onClick={() => setPage(p)}
              disabled={loading}
              className="px-2 py-1 text-xs text-slate-500 hover:text-slate-300 disabled:opacity-40"
            >
              {p === totalPages ? `Last (${p})` : p === 1 ? 'First' : p}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 text-xs uppercase tracking-wider">
                {[
                  { key: 'timestamp', label: 'Time' },
                  { key: 'src_ip', label: 'Source' },
                  { key: 'dst_ip', label: 'Destination' },
                  { key: 'protocol', label: 'Proto' },
                  { key: 'packets', label: 'Packets' },
                  { key: 'bytes', label: 'Bytes' },
                  { key: 'score', label: 'Score' },
                  { key: 'classification', label: 'Class' },
                ].map(({ key, label }) => (
                  <th
                    key={key}
                    onClick={() => handleSort(key as keyof FlowEntry)}
                    className="px-4 py-3 text-left cursor-pointer hover:text-slate-300 select-none"
                  >
                    <span className="flex items-center gap-1">
                      {label}
                      {sortCol === key && <ArrowUpDown className="w-3 h-3" />}
                    </span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.map((f) => (
                <tr
                  key={f.id}
                  className="border-b border-slate-800/50 hover:bg-slate-800/40 transition-colors"
                >
                  <td className="px-4 py-2.5 font-mono text-slate-400 text-xs">{f.timestamp}</td>
                  <td className="px-4 py-2.5 font-mono text-xs">
                    {f.src_ip}
                    <span className="text-slate-600">:{f.src_port}</span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs">
                    {f.dst_ip}
                    <span className="text-slate-600">:{f.dst_port}</span>
                  </td>
                  <td className="px-4 py-2.5 text-xs text-slate-400">{f.protocol}</td>
                  <td className="px-4 py-2.5 text-xs text-slate-300">{f.packets.toLocaleString()}</td>
                  <td className="px-4 py-2.5 text-xs text-slate-300">{f.bytes.toLocaleString()}</td>
                  <td className={`px-4 py-2.5 text-xs font-medium ${scoreColor(f.score)}`}>
                    {(f.score * 100).toFixed(0)}%
                  </td>
                  <td className="px-4 py-2.5">
                    <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${classBadge(f.classification)}`}>
                      {f.classification}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default TrafficPage;
