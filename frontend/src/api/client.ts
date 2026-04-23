import axios from 'axios';
import { runtimeConfig } from '../runtimeConfig';

// BF8: API base URL comes from /config.json at runtime (runtimeConfig()).
// No REACT_APP_* / VITE_* secret strings are compiled into the bundle.
// Gate 18: the production bundle is grep-clean for REACT_APP_.
const api = axios.create({
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
});

api.interceptors.request.use((config) => {
  config.baseURL = runtimeConfig().api_base;
  // BF2 / PF-4: no compile-time API key fallback. The operator provides
  // the key via the Settings UI, which writes it to localStorage. If no
  // key is present the request goes out unauthenticated and the backend
  // will reject it with 401 — surfacing the misconfiguration loudly.
  const key = localStorage.getItem('apiKey') || '';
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
  otx_enrichment?: {
    adjustment: number;
    reasons: string[];
    reclassification_hint: string | null;
  };
  otx_features?: Record<string, number>;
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

// Backend liveness is exposed via the nginx same-origin proxy at /backend/healthz
// (see frontend/nginx.conf). Upstream is FastAPI's /healthz.
export const fetchHealth = () => api.get<HealthStatus>('/backend/healthz');

export const fetchCaptureStats = () => api.get<CaptureStats>('/api/v1/capture/stats');

export const fetchGPUStatus = () => api.get<GPUStatus>('/api/v1/status/gpu');

export const fetchSystemVersion = () => api.get<SystemVersion>('/api/v1/system/version');

export const fetchConfig = () => api.get<Record<string, any>>('/api/v1/config');

// ML
export const scoreFlow = (data: MLScoreRequest) =>
  api.post<MLScoreResponse>('/api/v1/ml/score-flow', data);

export interface MLStatus {
  timestamp: string;
  models: Record<string, boolean>;
  inference_latencies_ms: Record<string, number>;
  gpu_device: string;
  gpu_status: {
    cuda_available: boolean;
    device_count: number;
    fallback_to_cpu: boolean;
    devices: unknown[];
    gpu_info: Record<string, unknown>;
    current_device: string;
  };
  training_manifest?: {
    trained_at_utc?: string;
    duration_seconds?: number;
    rows_used?: number;
    source_csvs?: string[];
    artifacts?: string[];
  };
  artifacts?: Array<{
    name: string;
    kind: 'file' | 'directory';
    size_bytes: number | null;
    modified_utc: string;
  }>;
  models_dir?: string;
}

export const fetchMLStatus = () => api.get<MLStatus>('/api/v1/ml/status');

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

// ── Flow Analysis ─────────────────────────────────────────────────────

export interface OSFingerprint {
  os_family: string;
  os_versions: string[];
  confidence: number;
  detection_method: string;
  raw_ttl: number | null;
}

export interface IPIntelligence {
  ip: string;
  ip_class: string;
  is_private: boolean;
  is_loopback: boolean;
  is_multicast: boolean;
  reverse_dns: string | null;
  geo_hint: string | null;
}

export interface ServiceInfo {
  port: number;
  service: string;
  risk: string;
  description: string;
}

export interface CategoryDetail {
  category: string;
  summary: string;
  detail: string;
  indicators: string[];
  mitre_tactics: string[];
  risk_level: string;
}

export interface FlowAnalysis {
  flow_id: string;
  flow_key: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  app_protocol: string | null;
  packets_sent: number;
  packets_received: number;
  bytes_sent: number;
  bytes_received: number;
  duration_seconds: number;
  first_seen: string;
  last_seen: string;
  state: string;
  tcp_flags: string;
  src_os: OSFingerprint;
  dst_os: OSFingerprint;
  src_intel: IPIntelligence;
  dst_intel: IPIntelligence;
  src_service: ServiceInfo | null;
  dst_service: ServiceInfo | null;
  classification: string;
  threat_score: number;
  category_detail: CategoryDetail;
  otx?: OTXEnrichment | null;
  packet_rate: number;
  byte_rate: number;
  avg_pkt_size_fwd: number;
  avg_pkt_size_rev: number;
  bytes_ratio: number;
  timestamp: string;
}

export interface FlowListResponse {
  flows: FlowAnalysis[];
  total: number;
  page: number;
  page_size: number;
}

export const fetchFlows = (params?: {
  page?: number;
  page_size?: number;
  src_ip?: string;
  dst_ip?: string;
  classification?: string;
  min_score?: number;
  protocol?: string;
}) => api.get<FlowListResponse>('/api/v1/flows', { params });

export const fetchFlowCategories = () =>
  api.get<Record<string, CategoryDetail>>('/api/v1/flows/categories');

// ── Threat Intelligence (OTX) ─────────────────────────────────────────

export interface OTXEnrichment {
  enabled: boolean;
  src_reputation: number;
  src_pulse_count: number;
  src_country: string;
  src_as_name: string;
  src_is_known_attacker: boolean;
  src_is_known_scanner: boolean;
  src_is_tor_exit: boolean;
  src_threat_types: string[];
  src_malware_families: string[];
  dst_reputation: number;
  dst_pulse_count: number;
  dst_country: string;
  dst_as_name: string;
  dst_is_known_attacker: boolean;
  dst_is_known_scanner: boolean;
  dst_is_tor_exit: boolean;
  dst_threat_types: string[];
  dst_malware_families: string[];
  score_adjustment: number;
  adjustment_reasons: string[];
  reclassification_hint: string | null;
}

export interface IPReputationResponse {
  ip: string;
  reputation_score: number;
  pulse_count: number;
  threat_types: string[];
  malware_families: string[];
  country_code: string;
  country_name: string;
  city: string;
  asn: number;
  as_name: string;
  is_known_attacker: boolean;
  is_known_scanner: boolean;
  is_tor_exit: boolean;
  is_proxy: boolean;
  related_pulses: Array<{ id: string; name: string; created: string; tags: string[] }>;
  categories: string[];
  threat_score_normalized: number;
  cached: boolean;
  query_timestamp: string;
  error: string | null;
}

export interface ThreatIntelStatus {
  enabled: boolean;
  server: string;
  has_api_key: boolean;
  total_queries: number;
  total_errors: number;
  cache: { size: number; hits: number; misses: number; hit_rate: number };
}

export const fetchThreatIntelStatus = () =>
  api.get<ThreatIntelStatus>('/api/v1/threat-intel/status');

export const lookupIPReputation = (ip: string) =>
  api.get<IPReputationResponse>(`/api/v1/threat-intel/ip/${ip}`);

export const fetchMLEnrichment = (src_ip: string, dst_ip: string) =>
  api.get<{ features: Record<string, number>; src_ip: string; dst_ip: string; timestamp: string }>(
    '/api/v1/threat-intel/enrich',
    { params: { src_ip, dst_ip } },
  );

// ── Embedding Projector ───────────────────────────────────────────────

export interface EmbeddingPoint {
  id: string;
  x: number;
  y: number;
  z: number;
  anomaly_score: number;
  threat_class: string;
  confidence: number;
  src_ip: string;
  dst_ip: string;
  timestamp: string;
}

export interface EmbeddingProjectorData {
  points: EmbeddingPoint[];
  explained_variance: number[];
  total_points: number;
  timestamp: string;
}

export interface EmbeddingMetadata {
  total_points: number;
  class_distribution: Record<string, number>;
  avg_anomaly_score: number;
  threat_classes: string[];
  timestamp: string;
}

export const fetchEmbeddings = (params?: {
  limit?: number;
  threat_class?: string;
  min_anomaly_score?: number;
}) => api.get<EmbeddingProjectorData>('/api/v1/ml/embeddings', { params });

export const fetchEmbeddingMetadata = () =>
  api.get<EmbeddingMetadata>('/api/v1/ml/embeddings/metadata');

// ── Threat Intel Dashboard ────────────────────────────────────────────

export interface ThreatIntelSummary {
  otx_enabled: boolean;
  otx_server: string;
  feed_status: string;
  cache: { size: number; hits: number; misses: number; hit_rate: number };
  total_queries: number;
  total_errors: number;
  threat_class_distribution: Record<string, number>;
  geo_distribution: Record<string, number>;
  high_risk_ips: Array<{
    ip: string;
    country: string;
    pulse_count: number;
    threat_score: number;
    is_known_attacker: boolean;
    threat_types: string[];
  }>;
  total_flows_analyzed: number;
  timestamp: string;
}

export interface IOCTrend {
  hour: string;
  [key: string]: string | number;
}

export interface FeedHealth {
  feeds: Array<{
    name: string;
    enabled: boolean;
    status: string;
    cache_size: number;
    hit_rate: number;
    total_queries: number;
    total_errors: number;
    error_rate: number;
    ttl_seconds: number;
    server: string;
  }>;
  timestamp: string;
}

export const fetchThreatIntelSummary = () =>
  api.get<ThreatIntelSummary>('/api/v1/threat-intel/dashboard/summary');

export const fetchIOCTrends = (hours?: number) =>
  api.get<{ hours: number; trend: IOCTrend[]; timestamp: string }>(
    '/api/v1/threat-intel/dashboard/ioc-trends',
    { params: hours ? { hours } : undefined },
  );

export const bulkLookupIPs = (ips: string[]) =>
  api.post<{ results: IPReputationResponse[]; timestamp: string }>(
    '/api/v1/threat-intel/bulk-lookup',
    ips,
  );

export const fetchFeedHealth = () =>
  api.get<FeedHealth>('/api/v1/threat-intel/feed-health');

// ── Flow Scoring (direct-field form, mirrors FlowAnalysisRequest) ─────

export interface FlowScoreRequest {
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  duration: number;
  packets: number;
  total_bytes: number;
  tcp_flags?: string;
}

export interface FlowScoreDetailedResponse {
  flow_key: string;
  timestamp: string;
  anomaly_score: number | null;
  classification: { predicted_class: string; confidence: number } | null;
  payload_risk: number | null;
  behavioral_risk: number | null;
  ensemble_threat_score: number;
  recommended_action: string;
  inference_time_ms: number;
}

export const scoreFlowDirect = (data: FlowScoreRequest) =>
  api.post<FlowScoreDetailedResponse>('/api/v1/ml/score-flow', data);

// ── Training Data ─────────────────────────────────────────────────────

export interface TrainingDataSubmission {
  flow: FlowScoreRequest;
  operator_label: string;
  confidence: number;
  /**
   * Trust tier, 1-5:
   *   1 = Unsure
   *   2 = Probably
   *   3 = Confident (default)
   *   4 = Very sure
   *   5 = Definitely (known good / known bad)
   * Feeds a per-sample weight multiplier at training time.
   */
  operator_weight?: number;
  notes?: string;
  score_result?: Record<string, unknown>;
  feature_vector?: number[];
}

export interface TrainingDataResponse {
  status: string;
  labeled_flow_count: number;
  timestamp: string;
}

export interface TrainingDataStats {
  total: number;
  label_distribution: Record<string, number>;
  timestamp: string;
}

export const submitTrainingData = (data: TrainingDataSubmission) =>
  api.post<TrainingDataResponse>('/api/v1/ml/training-data', data);

export const fetchTrainingDataStats = () =>
  api.get<TrainingDataStats>('/api/v1/ml/training-data/stats');

// ── LLM-assisted Classification Suggestion ────────────────────────────

export interface ClassifySuggestResponse {
  flow_key: string;
  suggested_label: string;
  alternative_labels: { class: string; probability: number }[];
  suggested_action: string;
  suggested_rule: {
    action: string;
    protocol: string;
    src_ip: string;
    dst_ip: string;
    dst_port: number;
    iptables: string;
    suricata: string;
    summary: string;
  };
  explanation: string;
  severity: string;
  confidence: number;
  mitre_techniques: string[];
  ml_scores: Record<string, unknown>;
  backend: string;
  latency_ms: number;
  timestamp: string;
}

export const classifySuggest = (data: FlowScoreRequest) =>
  api.post<ClassifySuggestResponse>('/api/v1/ml/classify-suggest', data);

export default api;
