import React, { useState, useEffect, useCallback } from 'react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
  LineChart, Line, PieChart, Pie, Cell,
} from 'recharts';
import {
  Globe, Shield, AlertTriangle, Activity, RefreshCw, Search,
  CheckCircle, XCircle, Clock, Database, Zap, ChevronRight, Info,
} from 'lucide-react';
import {
  fetchThreatIntelSummary, fetchIOCTrends, fetchFeedHealth,
  lookupIPReputation, bulkLookupIPs,
  ThreatIntelSummary, FeedHealth, IPReputationResponse,
} from '../api/client';
import HostDrilldown from '../components/HostDrilldown';

// ── Color maps ────────────────────────────────────────────────────────────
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
};

const PIE_COLORS = Object.values(CLASS_COLORS);

function StatCard({
  label, value, sub, icon: Icon, trend,
}: { label: string; value: string | number; sub?: string; icon: React.ElementType; trend?: 'up' | 'down' | 'neutral' }) {
  return (
    <div className="bg-slate-800 rounded-xl p-4 space-y-2">
      <div className="flex items-center justify-between">
        <span className="text-xs text-slate-400 uppercase tracking-wider">{label}</span>
        <Icon className="w-4 h-4 text-slate-500" />
      </div>
      <p className="text-2xl font-bold text-white">{value}</p>
      {sub && <p className="text-xs text-slate-500">{sub}</p>}
    </div>
  );
}

function FeedStatusBadge({ status }: { status: string }) {
  const active = status === 'active';
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium px-2 py-0.5 rounded-full ${
      active ? 'bg-emerald-500/20 text-emerald-400' : 'bg-slate-700 text-slate-400'
    }`}>
      <span className={`w-1.5 h-1.5 rounded-full ${active ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'}`} />
      {active ? 'Active' : status}
    </span>
  );
}

// ── IP Lookup Panel ────────────────────────────────────────────────────────
function IPLookupPanel() {
  const [query, setQuery] = useState('');
  const [result, setResult] = useState<IPReputationResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [inspectHost, setInspectHost] = useState<string | null>(null);

  const lookup = async () => {
    const ip = query.trim();
    if (!ip) return;
    // Basic IP format validation
    const ipv4Pattern = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (!ipv4Pattern.test(ip) || ip.split('.').some((n) => parseInt(n) > 255)) {
      setError('Enter a valid IPv4 address');
      return;
    }
    setLoading(true);
    setError('');
    setResult(null);
    try {
      const res = await lookupIPReputation(ip);
      setResult(res.data);
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Lookup failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="bg-slate-800 rounded-xl p-5 space-y-4">
      <h3 className="text-sm font-semibold text-white flex items-center gap-2">
        <Search className="w-4 h-4 text-cyan-400" />
        IP Reputation Lookup
      </h3>

      <div className="flex gap-2">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && lookup()}
          placeholder="e.g. 198.51.100.42"
          className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
        />
        <button
          onClick={lookup}
          disabled={loading}
          className="px-4 py-2 bg-cyan-500/20 border border-cyan-500/30 text-cyan-400 text-sm rounded-lg hover:bg-cyan-500/30 transition-colors disabled:opacity-50 font-medium"
        >
          {loading ? '…' : 'Lookup'}
        </button>
      </div>

      {error && <p className="text-xs text-red-400">{error}</p>}

      {result && (
        <div className="space-y-3 text-xs">
          {result.error ? (
            <p className="text-red-400">{result.error}</p>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2">
                {[
                  ['IP', result.ip],
                  ['Country', `${result.country_name}${result.city ? ` · ${result.city}` : ''}`],
                  ['ASN', result.as_name || `AS${result.asn}`],
                  ['OTX Rep Score', result.reputation_score],
                  ['Pulse Count', result.pulse_count],
                  ['Threat Score', `${(result.threat_score_normalized * 100).toFixed(0)}%`],
                ].map(([k, v]) => (
                  <div key={k} className="bg-slate-900 rounded p-2">
                    <p className="text-slate-500 text-[10px] uppercase">{k}</p>
                    <p className="text-slate-200 font-medium">{String(v)}</p>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap gap-1">
                {result.is_known_attacker && <span className="bg-red-500/20 text-red-400 px-2 py-0.5 rounded">Known Attacker</span>}
                {result.is_known_scanner && <span className="bg-orange-500/20 text-orange-400 px-2 py-0.5 rounded">Scanner</span>}
                {result.is_tor_exit && <span className="bg-purple-500/20 text-purple-400 px-2 py-0.5 rounded">Tor Exit</span>}
                {result.is_proxy && <span className="bg-sky-500/20 text-sky-400 px-2 py-0.5 rounded">Proxy</span>}
                {result.cached && <span className="bg-slate-700 text-slate-400 px-2 py-0.5 rounded">Cached</span>}
              </div>

              {result.threat_types.length > 0 && (
                <p className="text-slate-400">Types: {result.threat_types.slice(0, 3).join(', ')}</p>
              )}

              {result.related_pulses.slice(0, 2).map((p) => (
                <div key={p.id} className="bg-slate-900 rounded p-2">
                  <p className="text-slate-300 truncate">{p.name}</p>
                  <p className="text-slate-500">{new Date(p.created).toLocaleDateString()}</p>
                </div>
              ))}

              <button
                onClick={() => setInspectHost(result.ip)}
                className="flex items-center gap-1.5 text-cyan-400 hover:text-cyan-300 transition-colors"
              >
                <Activity className="w-3.5 h-3.5" />
                View host profile
                <ChevronRight className="w-3 h-3" />
              </button>
            </>
          )}
        </div>
      )}

      {inspectHost && (
        <HostDrilldown ip={inspectHost} onClose={() => setInspectHost(null)} />
      )}
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────
const ThreatIntelPage: React.FC = () => {
  const [summary, setSummary] = useState<ThreatIntelSummary | null>(null);
  const [feedHealth, setFeedHealth] = useState<FeedHealth | null>(null);
  const [trends, setTrends] = useState<{ hour: string; [k: string]: string | number }[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [trendHours, setTrendHours] = useState(24);
  const [inspectHost, setInspectHost] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [sumRes, feedRes, trendRes] = await Promise.all([
        fetchThreatIntelSummary(),
        fetchFeedHealth(),
        fetchIOCTrends(trendHours),
      ]);
      setSummary(sumRes.data);
      setFeedHealth(feedRes.data);
      setTrends(trendRes.data.trend);
    } catch (e: any) {
      setError(e?.response?.data?.detail || 'Failed to load threat intelligence data');
    } finally {
      setLoading(false);
    }
  }, [trendHours]);

  useEffect(() => { loadAll(); }, [trendHours]);

  // Threat class pie data
  const classDist = summary?.threat_class_distribution ?? {};
  const pieData = Object.entries(classDist)
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) => b.value - a.value);

  // Geo distribution bar
  const geoData = Object.entries(summary?.geo_distribution ?? {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([country, count]) => ({ country, count }));

  // IOC trend line keys (all threat classes that appeared)
  const trendKeys = Array.from(
    new Set(trends.flatMap((t) => Object.keys(t).filter((k) => k !== 'hour'))),
  );

  const totalFlows = summary?.total_flows_analyzed ?? 0;
  const cacheHitRate = summary?.cache?.hit_rate ?? 0;
  const totalErrors = summary?.total_errors ?? 0;
  const totalQueries = summary?.total_queries ?? 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-3">
            <Globe className="w-7 h-7 text-cyan-400" />
            Threat Intelligence
          </h1>
          <p className="text-slate-400 text-sm mt-1">
            OTX feed status, IOC trends, geo distribution, and IP reputation drilldowns.
          </p>
        </div>
        <button
          onClick={loadAll}
          disabled={loading}
          className="flex items-center gap-2 px-3 py-2 rounded-lg text-sm bg-slate-800 text-slate-300 hover:text-white hover:bg-slate-700 transition-colors disabled:opacity-50"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 rounded-lg px-4 py-3 flex items-center gap-2 text-sm text-red-400">
          <AlertTriangle className="w-4 h-4 flex-shrink-0" />
          {error}
        </div>
      )}

      {/* Feed Health */}
      {feedHealth && (
        <div className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-300 uppercase tracking-wider">
            Feed Status
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {feedHealth.feeds.map((feed) => (
              <div
                key={feed.name}
                className="bg-slate-800 rounded-xl p-5 space-y-3"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Shield className="w-5 h-5 text-cyan-400" />
                    <h3 className="text-sm font-semibold text-white">{feed.name}</h3>
                  </div>
                  <FeedStatusBadge status={feed.status} />
                </div>
                <div className="grid grid-cols-3 gap-2 text-xs">
                  <div className="bg-slate-900 rounded p-2">
                    <p className="text-slate-500">Cache Size</p>
                    <p className="text-white font-bold">{feed.cache_size.toLocaleString()}</p>
                  </div>
                  <div className="bg-slate-900 rounded p-2">
                    <p className="text-slate-500">Hit Rate</p>
                    <p className="text-white font-bold">{(feed.hit_rate * 100).toFixed(0)}%</p>
                  </div>
                  <div className="bg-slate-900 rounded p-2">
                    <p className="text-slate-500">Error Rate</p>
                    <p className={`font-bold ${feed.error_rate > 0.05 ? 'text-red-400' : 'text-white'}`}>
                      {(feed.error_rate * 100).toFixed(1)}%
                    </p>
                  </div>
                  <div className="bg-slate-900 rounded p-2">
                    <p className="text-slate-500">Queries</p>
                    <p className="text-white font-bold">{feed.total_queries.toLocaleString()}</p>
                  </div>
                  <div className="bg-slate-900 rounded p-2">
                    <p className="text-slate-500">TTL</p>
                    <p className="text-white font-bold">{Math.round(feed.ttl_seconds / 60)}m</p>
                  </div>
                  <div className="bg-slate-900 rounded p-2">
                    <p className="text-slate-500">Errors</p>
                    <p className={`font-bold ${feed.total_errors > 10 ? 'text-amber-400' : 'text-white'}`}>
                      {feed.total_errors}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2 text-xs text-slate-500">
                  <Database className="w-3 h-3" />
                  {feed.server}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Summary Stats */}
      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <StatCard
            label="Flows Analyzed"
            value={totalFlows.toLocaleString()}
            sub="lifetime total"
            icon={Activity}
          />
          <StatCard
            label="OTX Cache Hit Rate"
            value={`${(cacheHitRate * 100).toFixed(0)}%`}
            sub={`${summary.cache?.size ?? 0} cached entries`}
            icon={Database}
          />
          <StatCard
            label="Total OTX Queries"
            value={totalQueries.toLocaleString()}
            icon={Zap}
          />
          <StatCard
            label="Total Errors"
            value={totalErrors}
            sub={`${totalQueries > 0 ? ((totalErrors / totalQueries) * 100).toFixed(1) : 0}% error rate`}
            icon={AlertTriangle}
          />
        </div>
      )}

      {/* IOC Trends */}
      <div className="bg-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">IOC Trend (Threat Classes Over Time)</h2>
          <div className="flex items-center gap-1">
            {[6, 24, 48, 168].map((h) => (
              <button
                key={h}
                onClick={() => setTrendHours(h)}
                className={`px-2 py-1 text-xs rounded-lg transition-colors ${
                  trendHours === h
                    ? 'bg-cyan-500/20 text-cyan-400'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {h < 24 ? `${h}h` : h === 24 ? '1d' : h === 48 ? '2d' : '1w'}
              </button>
            ))}
          </div>
        </div>

        {trends.length > 0 ? (
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trends}>
                <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                <XAxis
                  dataKey="hour"
                  tick={{ fontSize: 9, fill: '#64748b' }}
                  tickFormatter={(v) => new Date(v).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  interval="preserveStartEnd"
                />
                <YAxis tick={{ fontSize: 9, fill: '#64748b' }} />
                <Tooltip
                  contentStyle={{ background: '#1e293b', border: '1px solid #334155', fontSize: 11 }}
                />
                {trendKeys.slice(0, 6).map((key, i) => (
                  <Line
                    key={key}
                    type="monotone"
                    dataKey={key}
                    stroke={CLASS_COLORS[key] || PIE_COLORS[i % PIE_COLORS.length]}
                    dot={false}
                    strokeWidth={2}
                  />
                ))}
              </LineChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="h-60 flex items-center justify-center text-slate-500 text-sm">
            {loading ? (
              <span className="animate-pulse">Loading trend data…</span>
            ) : (
              'No trend data yet — flows must be scored first.'
            )}
          </div>
        )}
      </div>

      {/* Two column: Threat Class Pie + Geo Distribution */}
      {summary && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* Threat Class Distribution */}
          <div className="bg-slate-800 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Threat Class Distribution</h2>
            {pieData.length > 0 ? (
              <div className="flex items-center gap-4">
                <div className="w-40 h-40 flex-shrink-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={pieData} dataKey="value" cx="50%" cy="50%" outerRadius={60}>
                        {pieData.map((_, i) => (
                          <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{ background: '#1e293b', border: '1px solid #334155', fontSize: 11 }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="flex-1 space-y-1 max-h-48 overflow-y-auto">
                  {pieData.map(({ name, value }, i) => (
                    <div key={name} className="flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2">
                        <span
                          className="w-2 h-2 rounded-full flex-shrink-0"
                          style={{ backgroundColor: PIE_COLORS[i % PIE_COLORS.length] }}
                        />
                        <span className="text-slate-300 truncate max-w-[120px]">{name}</span>
                      </div>
                      <span className="text-slate-400 font-mono">{value}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <p className="text-slate-500 text-sm py-8 text-center">No classification data yet</p>
            )}
          </div>

          {/* Geo Distribution */}
          <div className="bg-slate-800 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Geo Distribution (Top 10)</h2>
            {geoData.length > 0 ? (
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={geoData} layout="vertical">
                    <XAxis type="number" tick={{ fontSize: 9, fill: '#64748b' }} hide />
                    <YAxis
                      dataKey="country" type="category" width={32}
                      tick={{ fontSize: 10, fill: '#94a3b8' }}
                    />
                    <Tooltip
                      contentStyle={{ background: '#1e293b', border: '1px solid #334155', fontSize: 11 }}
                    />
                    <Bar dataKey="count" fill="#06b6d4" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <p className="text-slate-500 text-sm py-8 text-center">
                OTX must be enabled and flows scored to populate geo data
              </p>
            )}
          </div>
        </div>
      )}

      {/* High-Risk IPs Table */}
      {summary && summary.high_risk_ips.length > 0 && (
        <div className="bg-slate-800 rounded-xl p-5 space-y-3">
          <h2 className="text-sm font-semibold text-white">High-Risk IPs (Seen in Flows)</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-slate-500 uppercase tracking-wider text-left border-b border-slate-700">
                  <th className="pb-2 pr-4">IP</th>
                  <th className="pb-2 pr-4">Country</th>
                  <th className="pb-2 pr-4">Pulses</th>
                  <th className="pb-2 pr-4">Threat Score</th>
                  <th className="pb-2 pr-4">Flags</th>
                  <th className="pb-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-700/50">
                {summary.high_risk_ips.map((host) => (
                  <tr key={host.ip} className="hover:bg-slate-700/30 transition-colors">
                    <td className="py-2 pr-4 font-mono text-cyan-400">{host.ip}</td>
                    <td className="py-2 pr-4 text-slate-300">{host.country || '—'}</td>
                    <td className="py-2 pr-4 text-slate-300">{host.pulse_count}</td>
                    <td className="py-2 pr-4">
                      <div className="flex items-center gap-2">
                        <div className="flex-1 h-1.5 bg-slate-700 rounded-full max-w-[60px]">
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${host.threat_score * 100}%`,
                              backgroundColor:
                                host.threat_score > 0.7 ? '#ef4444' :
                                host.threat_score > 0.4 ? '#f59e0b' : '#10b981',
                            }}
                          />
                        </div>
                        <span className="text-slate-300">{(host.threat_score * 100).toFixed(0)}%</span>
                      </div>
                    </td>
                    <td className="py-2 pr-4">
                      <div className="flex gap-1">
                        {host.is_known_attacker && (
                          <span className="bg-red-500/20 text-red-400 px-1.5 py-0.5 rounded text-[10px]">
                            Attacker
                          </span>
                        )}
                        {host.threat_types.slice(0, 2).map((t) => (
                          <span key={t} className="bg-amber-500/10 text-amber-400 px-1.5 py-0.5 rounded text-[10px]">
                            {t.substring(0, 12)}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-2">
                      <button
                        onClick={() => setInspectHost(host.ip)}
                        className="flex items-center gap-1 text-cyan-400 hover:text-cyan-300 transition-colors"
                      >
                        Profile <ChevronRight className="w-3 h-3" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* IP Lookup Panel */}
      <IPLookupPanel />

      {/* OTX Disabled Notice */}
      {summary && !summary.otx_enabled && (
        <div className="bg-slate-800/50 border border-slate-700 rounded-xl p-4 flex items-start gap-3 text-sm">
          <Info className="w-5 h-5 text-slate-500 flex-shrink-0 mt-0.5" />
          <div className="text-slate-400">
            <p className="font-medium text-slate-300">OTX integration is disabled</p>
            <p className="mt-1">
              Set <code className="bg-slate-700 px-1 rounded text-cyan-400">OTX_API_KEY</code> and{' '}
              <code className="bg-slate-700 px-1 rounded text-cyan-400">OTX_ENABLED=true</code>{' '}
              in your environment to enable live threat intelligence enrichment. Get a free API key
              at{' '}
              <a
                href="https://otx.alienvault.com"
                target="_blank"
                rel="noopener noreferrer"
                className="text-cyan-400 hover:underline"
              >
                otx.alienvault.com
              </a>
              .
            </p>
          </div>
        </div>
      )}

      {/* Host Drilldown Modal */}
      {inspectHost && (
        <HostDrilldown ip={inspectHost} onClose={() => setInspectHost(null)} />
      )}
    </div>
  );
};

export default ThreatIntelPage;
