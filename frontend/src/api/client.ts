import axios from 'axios';

const API_BASE = process.env.REACT_APP_API_URL || 'http://localhost:8000';

const api = axios.create({
  baseURL: API_BASE,
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
});

api.interceptors.request.use((config) => {
  const key = localStorage.getItem('apiKey');
  if (key) config.headers['X-API-Key'] = key;
  return config;
});

// ── Types ──────────────────────────────────────────────────────────────

export interface HealthStatus {
  status: string;
  version: string;
  timestamp: string;
  gpu_status: {
    cuda_available: boolean;
    device_count: number;
    fallback_to_cpu: boolean;
    devices: string[];
    gpu_info: Record<string, any>;
    current_device: string;
  };
}

export interface CaptureStats {
  packet_count: number;
  flow_count: number;
  active_flows: number;
  total_bytes: number;
  total_packets: number;
  timestamp: string;
}

export interface GPUStatus {
  cuda_available: boolean;
  device_count: number;
  devices: string[];
  current_device: string;
  gpu_info: Record<number, any>;
  gpu_metrics?: Record<string, any>;
}

export interface SystemVersion {
  version: string;
  component: string;
  python: string;
  pytorch: string;
  gpu_support: string;
}

export interface MLScoreRequest {
  flow_features: number[];
  payloads?: string[];
  flow_metadata?: Record<string, any>;
}

export interface MLScoreResponse {
  anomaly_score: number;
  classification: { predicted_class: string; confidence: number };
  payload_risk: number;
  behavioral_risk: number;
  ensemble_threat_score: number;
  recommended_action: string;
}

export interface SignatureRule {
  rule_id: string;
  rule_text: string;
  enabled: boolean;
  severity: string;
  source: string;
  description?: string;
}

export interface SignatureStatus {
  snort_rules_loaded: number;
  yara_rules_loaded: number;
  total_matches: number;
  engine_status: string;
}

export interface ExplainRequest {
  flows: Array<{
    flow_key: string;
    flow_features: number[];
    threat_result: Record<string, any>;
  }>;
}

export interface ThreatExplanation {
  flow_key: string;
  ensemble_threat_score: number;
  recommended_action: string;
  explainability: {
    classifier?: any;
    payload?: any;
    behavioral?: any;
  };
  explanation_summary: string;
  timestamp: string;
}

// ── API Functions ──────────────────────────────────────────────────────

export const fetchHealth = () => api.get<HealthStatus>('/health');

export const fetchCaptureStats = () => api.get<CaptureStats>('/api/v1/capture/stats');

export const fetchGPUStatus = () => api.get<GPUStatus>('/api/v1/status/gpu');

export const fetchSystemVersion = () => api.get<SystemVersion>('/api/v1/system/version');

export const fetchConfig = () => api.get<Record<string, any>>('/api/v1/config');

// ML
export const scoreFlow = (data: MLScoreRequest) =>
  api.post<MLScoreResponse>('/api/v1/ml/score-flow', data);

export const fetchMLStatus = () => api.get('/api/v1/ml/status');

// Signatures
export const fetchSignatureRules = (params?: {
  enabled?: boolean;
  severity?: string;
  search?: string;
}) => api.get<SignatureRule[]>('/api/v1/signatures/rules', { params });

export const fetchSignatureStatus = () =>
  api.get<SignatureStatus>('/api/v1/signatures/status');

export const enableRule = (id: string) =>
  api.post(`/api/v1/signatures/rules/${id}/enable`);

export const disableRule = (id: string) =>
  api.post(`/api/v1/signatures/rules/${id}/disable`);

export const fetchSignatureHits = (params?: { limit?: number }) =>
  api.get('/api/v1/signatures/hits', { params });

// Explainability
export const fetchExplanations = (data: ExplainRequest) =>
  api.post<{ explanations: ThreatExplanation[] }>('/api/v1/explain/batch', data);

export const fetchFeatureImportance = () =>
  api.get('/api/v1/explain/feature-importance');

export const fetchExplainHealth = () => api.get('/api/v1/explain/health');

export default api;
