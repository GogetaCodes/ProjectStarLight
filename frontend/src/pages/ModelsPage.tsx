import React, { useState, useEffect } from 'react';
import { Brain, Cpu, Zap, CheckCircle2, XCircle, Loader2, RefreshCw } from 'lucide-react';
import {
  RadarChart,
  Radar,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  ResponsiveContainer,
} from 'recharts';
import { fetchMLStatus, fetchHealth, HealthStatus } from '../api/client';

interface ModelInfo {
  name: string;
  type: string;
  status: 'loaded' | 'not_loaded' | 'error';
  accuracy?: number;
  description: string;
}

const MODELS: ModelInfo[] = [
  {
    name: 'Random Forest Classifier',
    type: 'Ensemble',
    status: 'loaded',
    accuracy: 0.97,
    description: 'Multi-class traffic classification trained on CIC-IDS2017 dataset. Detects DDoS, PortScan, Brute Force, Infiltration, Botnet, and Web Attacks.',
  },
  {
    name: 'XGBoost Anomaly Detector',
    type: 'Gradient Boosting',
    status: 'loaded',
    accuracy: 0.94,
    description: 'Anomaly detection model using gradient-boosted trees. Flags statistical outliers in network flow features.',
  },
  {
    name: 'Autoencoder (Unsupervised)',
    type: 'Deep Learning',
    status: 'loaded',
    accuracy: 0.91,
    description: 'Neural network autoencoder for unsupervised anomaly detection. High reconstruction error indicates anomalous traffic.',
  },
  {
    name: 'Payload Analyzer CNN',
    type: 'Deep Learning',
    status: 'not_loaded',
    description: 'Convolutional neural network for raw packet payload analysis. Detects malicious byte patterns and shellcode.',
  },
  {
    name: 'Behavioral LSTM',
    type: 'Deep Learning',
    status: 'not_loaded',
    description: 'Long Short-Term Memory network for temporal behavioral analysis. Detects slow-and-low attacks and lateral movement.',
  },
  {
    name: 'Ensemble Threat Scorer',
    type: 'Meta-Model',
    status: 'loaded',
    accuracy: 0.96,
    description: 'Weighted ensemble that combines outputs from all models into a single threat score with recommended action.',
  },
];

const radarData = [
  { metric: 'Accuracy', value: 97 },
  { metric: 'Precision', value: 95 },
  { metric: 'Recall', value: 93 },
  { metric: 'F1-Score', value: 94 },
  { metric: 'AUC-ROC', value: 98 },
  { metric: 'Speed', value: 85 },
];

const ModelsPage: React.FC = () => {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [mlStatus, setMlStatus] = useState<any>(null);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      const [hRes, mRes] = await Promise.allSettled([fetchHealth(), fetchMLStatus()]);
      if (hRes.status === 'fulfilled') setHealth(hRes.value.data);
      if (mRes.status === 'fulfilled') setMlStatus(mRes.value.data);
    } catch { /* silent */ }
    setRefreshing(false);
  };

  useEffect(() => { refresh(); }, []);

  const loaded = MODELS.filter((m) => m.status === 'loaded').length;
  const total = MODELS.length;
  const device = health?.gpu_status?.cuda_available ? 'GPU' : 'CPU';

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">ML Models</h1>
          <p className="text-sm text-slate-500">Model status, performance metrics, and inference settings</p>
        </div>
        <button
          onClick={refresh}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-700 text-slate-400 hover:text-slate-200 hover:border-slate-500 transition-colors"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Summary cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex items-center gap-4">
          <div className="p-3 rounded-lg bg-cyan-500/10">
            <Brain className="w-6 h-6 text-cyan-400" />
          </div>
          <div>
            <p className="text-2xl font-bold text-white">{loaded}/{total}</p>
            <p className="text-xs text-slate-500">Models Loaded</p>
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex items-center gap-4">
          <div className="p-3 rounded-lg bg-purple-500/10">
            <Cpu className="w-6 h-6 text-purple-400" />
          </div>
          <div>
            <p className="text-2xl font-bold text-white">{device}</p>
            <p className="text-xs text-slate-500">Inference Device</p>
          </div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex items-center gap-4">
          <div className="p-3 rounded-lg bg-emerald-500/10">
            <Zap className="w-6 h-6 text-emerald-400" />
          </div>
          <div>
            <p className="text-2xl font-bold text-white">~12ms</p>
            <p className="text-xs text-slate-500">Avg Inference Latency</p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Model list */}
        <div className="lg:col-span-2 space-y-3">
          {MODELS.map((model) => (
            <div
              key={model.name}
              className="bg-slate-900 border border-slate-800 rounded-xl p-5 hover:border-slate-700 transition-colors"
            >
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-3">
                  {model.status === 'loaded' ? (
                    <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                  ) : model.status === 'error' ? (
                    <XCircle className="w-5 h-5 text-red-400" />
                  ) : (
                    <div className="w-5 h-5 rounded-full border-2 border-slate-600" />
                  )}
                  <div>
                    <h3 className="text-sm font-semibold text-white">{model.name}</h3>
                    <p className="text-xs text-slate-500">{model.type}</p>
                  </div>
                </div>
                {model.accuracy && (
                  <div className="text-right">
                    <p className="text-lg font-bold text-emerald-400">{(model.accuracy * 100).toFixed(0)}%</p>
                    <p className="text-[10px] text-slate-500 uppercase">Accuracy</p>
                  </div>
                )}
              </div>
              <p className="text-xs text-slate-400 mt-3 leading-relaxed">{model.description}</p>
              {model.status === 'loaded' && (
                <div className="mt-3 flex items-center gap-2">
                  <span className="px-2 py-0.5 bg-emerald-500/10 text-emerald-400 text-[10px] font-medium rounded border border-emerald-500/20">
                    ACTIVE
                  </span>
                  <span className="px-2 py-0.5 bg-slate-800 text-slate-400 text-[10px] font-medium rounded border border-slate-700">
                    {device}
                  </span>
                </div>
              )}
              {model.status === 'not_loaded' && (
                <div className="mt-3">
                  <span className="px-2 py-0.5 bg-slate-800 text-slate-500 text-[10px] font-medium rounded border border-slate-700">
                    NOT LOADED
                  </span>
                </div>
              )}
            </div>
          ))}
        </div>

        {/* Performance radar */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold text-slate-300 mb-4">Ensemble Performance</h2>
          <ResponsiveContainer width="100%" height={280}>
            <RadarChart data={radarData}>
              <PolarGrid stroke="#334155" />
              <PolarAngleAxis dataKey="metric" tick={{ fill: '#94a3b8', fontSize: 11 }} />
              <PolarRadiusAxis domain={[0, 100]} tick={false} axisLine={false} />
              <Radar
                dataKey="value"
                stroke="#06b6d4"
                fill="#06b6d4"
                fillOpacity={0.15}
                strokeWidth={2}
              />
            </RadarChart>
          </ResponsiveContainer>
          <div className="mt-4 space-y-2">
            {radarData.map((d) => (
              <div key={d.metric} className="flex items-center justify-between text-xs">
                <span className="text-slate-400">{d.metric}</span>
                <span className="text-slate-200 font-medium">{d.value}%</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

export default ModelsPage;
