import React, { useState, useEffect } from 'react';
import { Search, Brain, Activity, Layers, RefreshCw } from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts';
import { ExplainabilityPanel } from '../components/ExplainabilityPanel';
import { fetchFeatureImportance, fetchExplainHealth } from '../api/client';

const ExplainPage: React.FC = () => {
  const [healthStatus, setHealthStatus] = useState<any>(null);
  const [featureImportance, setFeatureImportance] = useState<Array<{ feature: string; importance: number }>>([]);
  const [selectedFlow, setSelectedFlow] = useState<string>('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetchExplainHealth().then((r) => setHealthStatus(r.data)).catch(() => {});
    fetchFeatureImportance()
      .then((r) => {
        const data = r.data;
        if (data && typeof data === 'object') {
          // Normalize to array format
          const arr = Array.isArray(data)
            ? data
            : Object.entries(data.feature_importance || data).map(([feature, importance]) => ({
                feature,
                importance: Number(importance),
              }));
          setFeatureImportance(arr.slice(0, 15));
        }
      })
      .catch(() => {
        // Use demo data
        setFeatureImportance([
          { feature: 'Flow Duration', importance: 0.18 },
          { feature: 'Total Fwd Packets', importance: 0.15 },
          { feature: 'Total Bwd Packets', importance: 0.12 },
          { feature: 'Flow Bytes/s', importance: 0.11 },
          { feature: 'Flow Packets/s', importance: 0.09 },
          { feature: 'Fwd Packet Length Mean', importance: 0.08 },
          { feature: 'Bwd Packet Length Mean', importance: 0.07 },
          { feature: 'Flow IAT Mean', importance: 0.06 },
          { feature: 'Fwd IAT Total', importance: 0.05 },
          { feature: 'SYN Flag Count', importance: 0.04 },
        ]);
      });
  }, []);

  const barColors = featureImportance.map((_, i) => {
    const t = i / Math.max(featureImportance.length - 1, 1);
    return `hsl(${180 + t * 40}, 70%, ${55 - t * 15}%)`;
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Explainability</h1>
        <p className="text-sm text-slate-500">Understand why the AI made each decision — SHAP values, attention maps, and behavioral factors</p>
      </div>

      {/* Engine status */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex items-center gap-4">
          <div className="p-3 rounded-lg bg-cyan-500/10">
            <Brain className="w-6 h-6 text-cyan-400" />
          </div>
          <div>
            <p className="text-sm font-semibold text-white">SHAP Engine</p>
            <p className="text-xs text-slate-500">
              {healthStatus?.shap_available ? 'Available' : 'Demo Mode'}
            </p>
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex items-center gap-4">
          <div className="p-3 rounded-lg bg-purple-500/10">
            <Layers className="w-6 h-6 text-purple-400" />
          </div>
          <div>
            <p className="text-sm font-semibold text-white">Attention Maps</p>
            <p className="text-xs text-slate-500">Payload byte-level analysis</p>
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex items-center gap-4">
          <div className="p-3 rounded-lg bg-emerald-500/10">
            <Activity className="w-6 h-6 text-emerald-400" />
          </div>
          <div>
            <p className="text-sm font-semibold text-white">Behavioral</p>
            <p className="text-xs text-slate-500">Risk factor decomposition</p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Global feature importance */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-300 mb-4">Global Feature Importance</h2>
          {featureImportance.length > 0 ? (
            <ResponsiveContainer width="100%" height={340}>
              <BarChart data={featureImportance} layout="vertical" margin={{ left: 10 }}>
                <XAxis type="number" tick={{ fill: '#64748b', fontSize: 10 }} domain={[0, 'auto']} />
                <YAxis
                  type="category"
                  dataKey="feature"
                  tick={{ fill: '#94a3b8', fontSize: 10 }}
                  width={140}
                />
                <Tooltip
                  contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '8px' }}
                  labelStyle={{ color: '#94a3b8' }}
                  formatter={(v: number) => [(v * 100).toFixed(1) + '%', 'Importance']}
                />
                <Bar dataKey="importance" radius={[0, 4, 4, 0]}>
                  {featureImportance.map((_, i) => (
                    <Cell key={i} fill={barColors[i]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-80 flex items-center justify-center text-slate-600 text-sm">
              Loading feature importance…
            </div>
          )}
        </div>

        {/* Flow explanation panel */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-300 mb-4">Flow Explanation</h2>
          <div className="mb-4">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
              <input
                type="text"
                placeholder="Enter flow key to explain…"
                value={selectedFlow}
                onChange={(e) => setSelectedFlow(e.target.value)}
                className="w-full pl-10 pr-4 py-2 bg-slate-800 border border-slate-700 rounded-lg text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500/50"
              />
            </div>
          </div>
          {selectedFlow ? (
            <ExplainabilityPanel flowKey={selectedFlow} />
          ) : (
            <div className="flex flex-col items-center justify-center h-64 text-slate-600">
              <Search className="w-10 h-10 mb-3 opacity-30" />
              <p className="text-sm">Enter a flow key to view its explanation</p>
              <p className="text-xs text-slate-700 mt-1">
                Or select a flow from the Traffic page
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default ExplainPage;
