import React, { useState, useEffect, useCallback } from 'react';
import { RefreshCw, Filter, Pause, Play, ArrowUpDown } from 'lucide-react';
import { fetchCaptureStats, CaptureStats } from '../api/client';

interface FlowEntry {
  id: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  packets: number;
  bytes: number;
  score: number;
  classification: string;
  timestamp: string;
}

// Generate mock flows for demo purposes until real flow API is wired
let flowCounter = 0;
const protocols = ['TCP', 'UDP', 'ICMP', 'TCP', 'TCP', 'UDP'];
const classes = ['BENIGN', 'BENIGN', 'BENIGN', 'PortScan', 'DDoS', 'BENIGN', 'FTP-Patator', 'BENIGN'];
const randomIP = () => `${10 + Math.floor(Math.random() * 240)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;

const generateFlow = (): FlowEntry => {
  flowCounter++;
  const cls = classes[Math.floor(Math.random() * classes.length)];
  return {
    id: `flow-${flowCounter}`,
    src_ip: randomIP(),
    src_port: 1024 + Math.floor(Math.random() * 64000),
    dst_ip: randomIP(),
    dst_port: [80, 443, 22, 53, 8080, 3306][Math.floor(Math.random() * 6)],
    protocol: protocols[Math.floor(Math.random() * protocols.length)],
    packets: Math.floor(Math.random() * 500) + 1,
    bytes: Math.floor(Math.random() * 100000),
    score: cls === 'BENIGN' ? Math.random() * 0.3 : 0.5 + Math.random() * 0.5,
    classification: cls,
    timestamp: new Date().toLocaleTimeString('en-US', { hour12: false }),
  };
};

const TrafficPage: React.FC = () => {
  const [flows, setFlows] = useState<FlowEntry[]>([]);
  const [paused, setPaused] = useState(false);
  const [capture, setCapture] = useState<CaptureStats | null>(null);
  const [filter, setFilter] = useState('');
  const [sortCol, setSortCol] = useState<keyof FlowEntry>('timestamp');
  const [sortAsc, setSortAsc] = useState(false);

  const poll = useCallback(() => {
    if (paused) return;
    // Add a batch of new flows
    setFlows((prev) => {
      const batch = Array.from({ length: 2 + Math.floor(Math.random() * 3) }, generateFlow);
      return [...batch, ...prev].slice(0, 200);
    });
    fetchCaptureStats().then((r) => setCapture(r.data)).catch(() => {});
  }, [paused]);

  useEffect(() => {
    poll();
    const id = setInterval(poll, 2000);
    return () => clearInterval(id);
  }, [poll]);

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
        <span className="text-xs text-slate-600">{filtered.length} flows</span>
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
              {filtered.slice(0, 100).map((f) => (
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
