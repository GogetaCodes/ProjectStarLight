import React, { useState, useEffect, useCallback } from 'react';
import { Filter, Pause, Play, ArrowUpDown, X, Shield, Globe, Cpu, Activity, AlertTriangle } from 'lucide-react';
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
  const [rawFlows, setRawFlows] = useState<Record<string, FlowAnalysis>>({});
  const [selected, setSelected] = useState<FlowAnalysis | null>(null);
  const [paused, setPaused] = useState(false);
  const [capture, setCapture] = useState<CaptureStats | null>(null);
  const [filter, setFilter] = useState('');
  const [debouncedFilter, setDebouncedFilter] = useState('');
  const [sortCol, setSortCol] = useState<keyof FlowEntry>('timestamp');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(100);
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
        const map: Record<string, FlowAnalysis> = {};
        r.data.flows.forEach((f) => { map[f.flow_id] = f; });
        setRawFlows(map);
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
        (f.src_host ?? '').toLowerCase().includes(q.toLowerCase()) ||
        (f.dst_host ?? '').toLowerCase().includes(q.toLowerCase()) ||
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
                  onClick={() => { const r = rawFlows[f.id]; if (r) setSelected(r); }}
                  className="border-b border-slate-800/50 hover:bg-slate-800/40 transition-colors cursor-pointer"
                >
                  <td className="px-4 py-2.5 font-mono text-slate-400 text-xs">{f.timestamp}</td>
                  <td className="px-4 py-2.5 font-mono text-xs">
                    {f.src_host ? (
                      <>
                        <span className="text-slate-200" title={f.src_ip}>{f.src_host}</span>
                        <span className="text-slate-600">:{f.src_port}</span>
                        <div className="text-[10px] text-slate-500">{f.src_ip}</div>
                      </>
                    ) : (
                      <>
                        {f.src_ip}
                        <span className="text-slate-600">:{f.src_port}</span>
                      </>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs">
                    {f.dst_host ? (
                      <>
                        <span className="text-slate-200" title={f.dst_ip}>{f.dst_host}</span>
                        <span className="text-slate-600">:{f.dst_port}</span>
                        <div className="text-[10px] text-slate-500">{f.dst_ip}</div>
                      </>
                    ) : (
                      <>
                        {f.dst_ip}
                        <span className="text-slate-600">:{f.dst_port}</span>
                      </>
                    )}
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

      {selected && <FlowDetailDrawer flow={selected} onClose={() => setSelected(null)} />}
    </div>
  );
};

// ── Drill-down drawer ─────────────────────────────────────────────────

const scoreRowColor = (s: number) =>
  s < 0.3 ? 'text-emerald-400' : s < 0.6 ? 'text-amber-400' : s < 0.8 ? 'text-orange-400' : 'text-red-400';

const riskBadge = (risk: string) => {
  const map: Record<string, string> = {
    none: 'bg-slate-500/20 text-slate-400',
    info: 'bg-sky-500/20 text-sky-400',
    low: 'bg-emerald-500/20 text-emerald-400',
    medium: 'bg-amber-500/20 text-amber-400',
    high: 'bg-orange-500/20 text-orange-400',
    critical: 'bg-red-500/20 text-red-400',
  };
  return map[risk?.toLowerCase?.()] || map.none;
};

const Kv: React.FC<{ label: string; children: React.ReactNode; mono?: boolean }> = ({ label, children, mono }) => (
  <div className="flex justify-between gap-3 py-1.5 border-b border-slate-800/60 last:border-0">
    <span className="text-xs text-slate-500">{label}</span>
    <span className={`text-xs text-slate-200 text-right ${mono ? 'font-mono' : ''}`}>{children}</span>
  </div>
);

const Section: React.FC<{ title: string; icon: React.ReactNode; children: React.ReactNode }> = ({ title, icon, children }) => (
  <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
    <div className="flex items-center gap-2 mb-3">
      {icon}
      <h3 className="text-sm font-semibold text-white">{title}</h3>
    </div>
    {children}
  </div>
);

const FlowDetailDrawer: React.FC<{ flow: FlowAnalysis; onClose: () => void }> = ({ flow, onClose }) => {
  const totalPkts = flow.packets_sent + flow.packets_received;
  const totalBytes = flow.bytes_sent + flow.bytes_received;
  const fwdPct = totalBytes ? (flow.bytes_sent / totalBytes) * 100 : 0;

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true">
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={onClose} />
      <div className="relative w-full max-w-2xl h-full bg-slate-950 border-l border-slate-800 overflow-y-auto shadow-2xl">
        {/* Header */}
        <div className="sticky top-0 z-10 bg-slate-950/95 backdrop-blur border-b border-slate-800 px-5 py-4 flex items-start justify-between">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-slate-500">Flow Forensics</div>
            <div className="font-mono text-sm text-white mt-0.5">{flow.flow_key}</div>
            <div className="flex items-center gap-2 mt-2">
              <span className={`px-2 py-0.5 rounded-full text-xs font-medium bg-slate-800 ${scoreRowColor(flow.threat_score)}`}>
                {flow.classification} · {(flow.threat_score * 100).toFixed(0)}%
              </span>
              <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${riskBadge(flow.category_detail?.risk_level)}`}>
                risk: {flow.category_detail?.risk_level || 'none'}
              </span>
            </div>
          </div>
          <button onClick={onClose} className="p-1 text-slate-400 hover:text-white rounded">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {/* Overview */}
          <Section title="Overview" icon={<Activity className="w-4 h-4 text-cyan-400" />}>
            <Kv label="Flow ID" mono>{flow.flow_id}</Kv>
            <Kv label="Protocol">{flow.protocol}{flow.app_protocol ? ` · ${flow.app_protocol}` : ''}</Kv>
            <Kv label="State">{flow.state}</Kv>
            <Kv label="TCP Flags" mono>{flow.tcp_flags || '—'}</Kv>
            <Kv label="First seen" mono>{flow.first_seen}</Kv>
            <Kv label="Last seen" mono>{flow.last_seen}</Kv>
            <Kv label="Duration">{flow.duration_seconds.toFixed(2)}s</Kv>
            <Kv label="Packets">{totalPkts.toLocaleString()} ({flow.packets_sent.toLocaleString()} ↑ / {flow.packets_received.toLocaleString()} ↓)</Kv>
            <Kv label="Bytes">{totalBytes.toLocaleString()} ({flow.bytes_sent.toLocaleString()} ↑ / {flow.bytes_received.toLocaleString()} ↓)</Kv>
            <Kv label="Packet rate">{flow.packet_rate?.toFixed(1) ?? '—'} pps</Kv>
            <Kv label="Byte rate">{flow.byte_rate ? (flow.byte_rate / 1024).toFixed(1) + ' KB/s' : '—'}</Kv>
            <Kv label="Avg pkt size">fwd {flow.avg_pkt_size_fwd?.toFixed(0) ?? '—'} / rev {flow.avg_pkt_size_rev?.toFixed(0) ?? '—'} B</Kv>
            <div className="pt-2">
              <div className="flex justify-between text-[11px] text-slate-500 mb-1">
                <span>fwd {fwdPct.toFixed(0)}%</span>
                <span>rev {(100 - fwdPct).toFixed(0)}%</span>
              </div>
              <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden flex">
                <div className="h-full bg-cyan-400" style={{ width: `${fwdPct}%` }} />
                <div className="h-full bg-violet-400" style={{ width: `${100 - fwdPct}%` }} />
              </div>
            </div>
          </Section>

          {/* Endpoints */}
          <div className="grid grid-cols-2 gap-4">
            <Section title="Source" icon={<Globe className="w-4 h-4 text-cyan-400" />}>
              <Kv label="IP" mono>{flow.src_ip}</Kv>
              <Kv label="Port" mono>{flow.src_port}</Kv>
              {flow.src_intel?.reverse_dns && <Kv label="Hostname" mono>{flow.src_intel.reverse_dns}</Kv>}
              <Kv label="Class">{flow.src_intel?.ip_class || '—'}</Kv>
              {flow.src_intel?.geo_hint && <Kv label="Geo">{flow.src_intel.geo_hint}</Kv>}
              {flow.src_service && (
                <>
                  <Kv label="Service">{flow.src_service.service}</Kv>
                  <Kv label="Port risk"><span className={`px-1.5 py-0.5 rounded text-[10px] ${riskBadge(flow.src_service.risk)}`}>{flow.src_service.risk}</span></Kv>
                </>
              )}
              {flow.src_os?.os_family && flow.src_os.os_family !== 'Unknown' && (
                <>
                  <Kv label="OS">{flow.src_os.os_family}</Kv>
                  <Kv label="OS confidence">{(flow.src_os.confidence * 100).toFixed(0)}%</Kv>
                  {flow.src_os.raw_ttl != null && <Kv label="TTL">{flow.src_os.raw_ttl}</Kv>}
                </>
              )}
            </Section>

            <Section title="Destination" icon={<Globe className="w-4 h-4 text-violet-400" />}>
              <Kv label="IP" mono>{flow.dst_ip}</Kv>
              <Kv label="Port" mono>{flow.dst_port}</Kv>
              {flow.dst_intel?.reverse_dns && <Kv label="Hostname" mono>{flow.dst_intel.reverse_dns}</Kv>}
              <Kv label="Class">{flow.dst_intel?.ip_class || '—'}</Kv>
              {flow.dst_intel?.geo_hint && <Kv label="Geo">{flow.dst_intel.geo_hint}</Kv>}
              {flow.dst_service && (
                <>
                  <Kv label="Service">{flow.dst_service.service}</Kv>
                  <Kv label="Port risk"><span className={`px-1.5 py-0.5 rounded text-[10px] ${riskBadge(flow.dst_service.risk)}`}>{flow.dst_service.risk}</span></Kv>
                  <Kv label="Description">{flow.dst_service.description}</Kv>
                </>
              )}
              {flow.dst_os?.os_family && flow.dst_os.os_family !== 'Unknown' && (
                <>
                  <Kv label="OS">{flow.dst_os.os_family}</Kv>
                  <Kv label="OS confidence">{(flow.dst_os.confidence * 100).toFixed(0)}%</Kv>
                  {flow.dst_os.raw_ttl != null && <Kv label="TTL">{flow.dst_os.raw_ttl}</Kv>}
                </>
              )}
            </Section>
          </div>

          {/* Classification detail */}
          {flow.category_detail && (
            <Section title="Classification" icon={<Shield className="w-4 h-4 text-amber-400" />}>
              <p className="text-xs text-slate-300 leading-relaxed mb-2">{flow.category_detail.summary}</p>
              <p className="text-xs text-slate-400 leading-relaxed mb-3">{flow.category_detail.detail}</p>
              {flow.category_detail.indicators?.length > 0 && (
                <div className="mb-3">
                  <div className="text-[11px] uppercase tracking-wider text-slate-500 mb-1.5">Indicators</div>
                  <ul className="space-y-1">
                    {flow.category_detail.indicators.map((i, idx) => (
                      <li key={idx} className="text-xs text-slate-300 flex gap-2">
                        <span className="text-cyan-400">›</span>{i}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {flow.category_detail.mitre_tactics?.length > 0 && (
                <div>
                  <div className="text-[11px] uppercase tracking-wider text-slate-500 mb-1.5">MITRE ATT&amp;CK</div>
                  <div className="flex flex-wrap gap-1">
                    {flow.category_detail.mitre_tactics.map((t) => (
                      <span key={t} className="px-2 py-0.5 text-[10px] rounded bg-red-500/10 text-red-300 border border-red-500/30 font-mono">
                        {t}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </Section>
          )}

          {/* OTX Threat Intel */}
          {flow.otx?.enabled && (
            <Section title="Threat Intelligence (OTX)" icon={<AlertTriangle className="w-4 h-4 text-red-400" />}>
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <div className="text-slate-500 mb-1">Source ({flow.src_ip})</div>
                  <div>Reputation: <span className="text-slate-200">{flow.otx.src_reputation}</span></div>
                  <div>Pulses: <span className="text-slate-200">{flow.otx.src_pulse_count}</span></div>
                  {flow.otx.src_country && <div>Country: <span className="text-slate-200">{flow.otx.src_country}</span></div>}
                  {flow.otx.src_as_name && <div>ASN: <span className="text-slate-200">{flow.otx.src_as_name}</span></div>}
                  {flow.otx.src_is_known_attacker && <div className="text-red-400">⚠ Known attacker</div>}
                  {flow.otx.src_is_known_scanner && <div className="text-orange-400">⚠ Known scanner</div>}
                  {flow.otx.src_is_tor_exit && <div className="text-amber-400">⚠ Tor exit</div>}
                </div>
                <div>
                  <div className="text-slate-500 mb-1">Destination ({flow.dst_ip})</div>
                  <div>Reputation: <span className="text-slate-200">{flow.otx.dst_reputation}</span></div>
                  <div>Pulses: <span className="text-slate-200">{flow.otx.dst_pulse_count}</span></div>
                  {flow.otx.dst_country && <div>Country: <span className="text-slate-200">{flow.otx.dst_country}</span></div>}
                  {flow.otx.dst_as_name && <div>ASN: <span className="text-slate-200">{flow.otx.dst_as_name}</span></div>}
                  {flow.otx.dst_is_known_attacker && <div className="text-red-400">⚠ Known attacker</div>}
                  {flow.otx.dst_is_known_scanner && <div className="text-orange-400">⚠ Known scanner</div>}
                  {flow.otx.dst_is_tor_exit && <div className="text-amber-400">⚠ Tor exit</div>}
                </div>
              </div>
              {flow.otx.adjustment_reasons?.length > 0 && (
                <div className="mt-3 pt-3 border-t border-slate-800">
                  <div className="text-[11px] uppercase tracking-wider text-slate-500 mb-1">Score adjustment: {flow.otx.score_adjustment > 0 ? '+' : ''}{flow.otx.score_adjustment.toFixed(2)}</div>
                  <ul className="text-xs text-slate-400 space-y-0.5">
                    {flow.otx.adjustment_reasons.map((r, i) => <li key={i}>• {r}</li>)}
                  </ul>
                </div>
              )}
            </Section>
          )}

          {/* Raw JSON */}
          <details className="bg-slate-900 border border-slate-800 rounded-xl">
            <summary className="px-4 py-3 cursor-pointer text-sm text-slate-300 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-slate-500" />
              Raw flow JSON
            </summary>
            <pre className="px-4 pb-4 text-[10px] text-slate-400 overflow-x-auto font-mono">
{JSON.stringify(flow, null, 2)}
            </pre>
          </details>
        </div>
      </div>
    </div>
  );
};

export default TrafficPage;
