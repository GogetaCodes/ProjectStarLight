import React, { useState, useEffect } from 'react';
import {
  FileText,
  Shield,
  Search,
  ToggleLeft,
  ToggleRight,
  Upload,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-react';
import {
  fetchSignatureRules,
  fetchSignatureStatus,
  fetchSignatureHits,
  enableRule,
  disableRule,
  SignatureRule,
  SignatureStatus,
} from '../api/client';

const SignaturesPage: React.FC = () => {
  const [rules, setRules] = useState<SignatureRule[]>([]);
  const [stats, setStats] = useState<SignatureStatus | null>(null);
  const [hits, setHits] = useState<any[]>([]);
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState<'rules' | 'hits'>('rules');

  const loadData = async () => {
    setLoading(true);
    try {
      const [rulesRes, statusRes, hitsRes] = await Promise.allSettled([
        fetchSignatureRules({ search: search || undefined, severity: sevFilter || undefined }),
        fetchSignatureStatus(),
        fetchSignatureHits({ limit: 50 }),
      ]);
      if (rulesRes.status === 'fulfilled') setRules(rulesRes.value.data);
      if (statusRes.status === 'fulfilled') setStats(statusRes.value.data);
      if (hitsRes.status === 'fulfilled') {
        const d = hitsRes.value.data;
        setHits(Array.isArray(d) ? d : d.hits || []);
      }
    } catch { /* silent */ }
    setLoading(false);
  };

  useEffect(() => { loadData(); }, []);

  const toggleRule = async (rule: SignatureRule) => {
    try {
      if (rule.enabled) {
        await disableRule(rule.rule_id);
      } else {
        await enableRule(rule.rule_id);
      }
      setRules((prev) =>
        prev.map((r) => (r.rule_id === rule.rule_id ? { ...r, enabled: !r.enabled } : r))
      );
    } catch { /* silent */ }
  };

  const sevBadge = (sev: string) => {
    const map: Record<string, string> = {
      critical: 'bg-red-500/20 text-red-400 border-red-500/20',
      high: 'bg-orange-500/20 text-orange-400 border-orange-500/20',
      medium: 'bg-amber-500/20 text-amber-400 border-amber-500/20',
      low: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/20',
    };
    return map[sev.toLowerCase()] || 'bg-slate-500/20 text-slate-400 border-slate-500/20';
  };

  // Demo rules if API returns empty
  const displayRules = rules.length > 0 ? rules : [
    { rule_id: 'snort-2001', rule_text: 'alert tcp any any -> $HOME_NET 22 (msg:"SSH Brute Force Attempt"; flow:to_server,established; threshold:type both,track by_src,count 5,seconds 60; sid:2001; rev:1;)', enabled: true, severity: 'high', source: 'snort', description: 'Detects SSH brute force attacks' },
    { rule_id: 'snort-2002', rule_text: 'alert tcp any any -> $HOME_NET 80 (msg:"SQL Injection Attempt"; content:"UNION SELECT"; nocase; sid:2002; rev:1;)', enabled: true, severity: 'critical', source: 'snort', description: 'Detects SQL injection in HTTP traffic' },
    { rule_id: 'snort-2003', rule_text: 'alert icmp any any -> $HOME_NET any (msg:"ICMP Flood Detected"; threshold:type both,track by_src,count 100,seconds 10; sid:2003; rev:1;)', enabled: true, severity: 'medium', source: 'snort', description: 'Detects ICMP flood attacks' },
    { rule_id: 'yara-001', rule_text: 'rule detect_shellcode { strings: $nop = { 90 90 90 90 90 } condition: $nop }', enabled: false, severity: 'high', source: 'yara', description: 'Detects NOP sled shellcode patterns' },
    { rule_id: 'snort-2004', rule_text: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 443 (msg:"TLS Anomaly"; ssl_state:client_hello; content:"|16 03|"; depth:2; sid:2004; rev:1;)', enabled: true, severity: 'low', source: 'snort', description: 'Flags anomalous TLS handshakes' },
    { rule_id: 'yara-002', rule_text: 'rule detect_base64_payload { strings: $b64 = /[A-Za-z0-9+\\/]{50,}={0,2}/ condition: $b64 }', enabled: true, severity: 'medium', source: 'yara', description: 'Detects large base64-encoded payloads' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Signatures & Rules</h1>
          <p className="text-sm text-slate-500">Snort/Suricata and YARA rule management</p>
        </div>
        <button
          onClick={loadData}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-700 text-slate-400 hover:text-slate-200 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center gap-3">
          <Shield className="w-5 h-5 text-cyan-400" />
          <div>
            <p className="text-lg font-bold text-white">{stats?.snort_rules_loaded ?? displayRules.filter(r => r.source === 'snort').length}</p>
            <p className="text-xs text-slate-500">Snort Rules</p>
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center gap-3">
          <FileText className="w-5 h-5 text-purple-400" />
          <div>
            <p className="text-lg font-bold text-white">{stats?.yara_rules_loaded ?? displayRules.filter(r => r.source === 'yara').length}</p>
            <p className="text-xs text-slate-500">YARA Rules</p>
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400" />
          <div>
            <p className="text-lg font-bold text-white">{stats?.total_matches ?? 0}</p>
            <p className="text-xs text-slate-500">Total Matches</p>
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center gap-3">
          <CheckCircle2 className="w-5 h-5 text-emerald-400" />
          <div>
            <p className="text-lg font-bold text-white">{stats?.engine_status ?? 'Active'}</p>
            <p className="text-xs text-slate-500">Engine Status</p>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-6 border-b border-slate-800">
        {(['rules', 'hits'] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`pb-3 text-sm font-medium border-b-2 transition-colors ${
              tab === t
                ? 'border-cyan-500 text-cyan-400'
                : 'border-transparent text-slate-500 hover:text-slate-300'
            }`}
          >
            {t === 'rules' ? 'Rules' : 'Match History'}
          </button>
        ))}
      </div>

      {tab === 'rules' && (
        <>
          {/* Search & filter */}
          <div className="flex items-center gap-3 flex-wrap">
            <div className="relative flex-1 max-w-md">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
              <input
                type="text"
                placeholder="Search rules…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="w-full pl-10 pr-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50"
              />
            </div>
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm text-slate-300 focus:outline-none"
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          {/* Rules list */}
          <div className="space-y-3">
            {displayRules
              .filter((r) => {
                if (search) {
                  const q = search.toLowerCase();
                  return (
                    r.rule_id.toLowerCase().includes(q) ||
                    r.rule_text.toLowerCase().includes(q) ||
                    (r.description || '').toLowerCase().includes(q)
                  );
                }
                return true;
              })
              .filter((r) => !sevFilter || r.severity.toLowerCase() === sevFilter)
              .map((rule) => (
                <div
                  key={rule.rule_id}
                  className="bg-slate-900 border border-slate-800 rounded-xl p-4 hover:border-slate-700 transition-colors"
                >
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-sm font-semibold text-white">{rule.rule_id}</span>
                        <span className={`px-2 py-0.5 rounded text-[10px] font-medium uppercase border ${sevBadge(rule.severity)}`}>
                          {rule.severity}
                        </span>
                        <span className={`px-2 py-0.5 rounded text-[10px] font-medium ${
                          rule.source === 'yara' ? 'bg-purple-500/10 text-purple-400' : 'bg-cyan-500/10 text-cyan-400'
                        }`}>
                          {rule.source.toUpperCase()}
                        </span>
                      </div>
                      {rule.description && (
                        <p className="text-xs text-slate-400 mt-1">{rule.description}</p>
                      )}
                      <pre className="text-[11px] text-slate-500 mt-2 font-mono bg-slate-950 p-2 rounded overflow-x-auto max-h-16">
                        {rule.rule_text}
                      </pre>
                    </div>
                    <button
                      onClick={() => toggleRule(rule)}
                      className="flex-shrink-0 mt-1"
                      title={rule.enabled ? 'Disable rule' : 'Enable rule'}
                    >
                      {rule.enabled ? (
                        <ToggleRight className="w-8 h-8 text-emerald-400" />
                      ) : (
                        <ToggleLeft className="w-8 h-8 text-slate-600" />
                      )}
                    </button>
                  </div>
                </div>
              ))}
          </div>
        </>
      )}

      {tab === 'hits' && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          {hits.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-slate-600">
              <Shield className="w-10 h-10 mb-3 opacity-30" />
              <p className="text-sm">No signature matches recorded yet</p>
              <p className="text-xs text-slate-700 mt-1">
                Matches will appear here when rules trigger on live traffic
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              {hits.map((hit, i) => (
                <div key={i} className="flex items-center justify-between px-4 py-3 bg-slate-800/50 rounded-lg">
                  <div>
                    <p className="text-sm font-medium text-white">{hit.rule_id}</p>
                    <p className="text-xs text-slate-500">{hit.flow_key || hit.details}</p>
                  </div>
                  <span className="text-xs text-slate-500">{hit.timestamp}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default SignaturesPage;
