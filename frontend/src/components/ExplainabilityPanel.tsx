import React, { useState, useEffect } from 'react';
import { AlertCircle, TrendingUp, Activity, Brain, Search } from 'lucide-react';

interface FeatureContribution {
  feature: string;
  feature_value: number;
  shap_value: number;
  direction: 'increased' | 'decreased';
}

interface ClassifierExplanation {
  predicted_class: string;
  confidence: number;
  top_contributing_features: FeatureContribution[];
  explanation_text?: string;
}

interface PayloadExplanation {
  malicious_probability: number;
  confidence: number;
  top_triggering_bytes: Array<{
    offset: number;
    byte_value: number;
    attention_weight: number;
  }>;
}

interface BehavioralExplanation {
  overall_risk_score: number;
  detected_alerts: Array<{
    type: string;
    risk_score: number;
  }>;
  risk_factor_breakdown: Record<string, number>;
}

interface ThreatExplanation {
  flow_key: string;
  ensemble_threat_score: number;
  recommended_action: string;
  explainability: {
    classifier?: ClassifierExplanation;
    payload?: PayloadExplanation;
    behavioral?: BehavioralExplanation;
  };
  explanation_summary: string;
  timestamp: string;
}

interface ExplainabilityPanelProps {
  threatData?: any;
  flowKey?: string;
}

export const ExplainabilityPanel: React.FC<ExplainabilityPanelProps> = ({
  threatData,
  flowKey
}) => {
  const [explanation, setExplanation] = useState<ThreatExplanation | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<'classifier' | 'payload' | 'behavioral'>('classifier');
  const [error, setError] = useState<string | null>(null);

  // Fetch explanation when threatData updates
  useEffect(() => {
    if (threatData && flowKey) {
      fetchExplanation();
    }
  }, [threatData, flowKey]);

  const fetchExplanation = async () => {
    if (!threatData || !flowKey) return;

    setLoading(true);
    setError(null);

    try {
      const response = await fetch('/api/v1/explain/batch', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key': localStorage.getItem('apiKey') || '',
        },
        body: JSON.stringify({
          flows: [
            {
              flow_key: flowKey,
              flow_features: threatData.features || [], // 50-dim feature vector
              threat_result: threatData.threat_result || {},
            },
          ],
        }),
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      if (data.explanations && data.explanations.length > 0) {
        setExplanation(data.explanations[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch explanation');
      // Fallback: use threatData as explanation
      if (threatData.threat_result) {
        setExplanation({
          flow_key: flowKey,
          ensemble_threat_score: threatData.threat_result.ensemble_threat_score || 0,
          recommended_action: threatData.threat_result.recommended_action || 'UNKNOWN',
          explainability: {},
          explanation_summary: 'Explanation data unavailable',
          timestamp: new Date().toISOString(),
        });
      }
    } finally {
      setLoading(false);
    }
  };

  if (!explanation) {
    return (
      <div className="p-4 bg-gray-50 rounded-lg border border-gray-200">
        <p className="text-gray-600">No explanation data available</p>
      </div>
    );
  }

  const threatScore = explanation.ensemble_threat_score;
  const threatColor =
    threatScore < 0.3
      ? 'text-green-600'
      : threatScore < 0.6
      ? 'text-yellow-600'
      : threatScore < 0.8
      ? 'text-orange-600'
      : 'text-red-600';

  const actionBgColor =
    explanation.recommended_action === 'ALLOW'
      ? 'bg-green-50'
      : explanation.recommended_action === 'MONITOR'
      ? 'bg-yellow-50'
      : explanation.recommended_action === 'ALERT'
      ? 'bg-orange-50'
      : 'bg-red-50';

  return (
    <div className="space-y-4">
      {/* Summary Card */}
      <div className={`p-4 rounded-lg border ${actionBgColor}`}>
        <div className="flex items-start justify-between mb-3">
          <div>
            <h3 className="font-semibold text-gray-900">Threat Analysis</h3>
            <p className="text-sm text-gray-600 mt-1">{explanation.explanation_summary}</p>
          </div>
          <AlertCircle className={`w-5 h-5 ${threatColor}`} />
        </div>

        <div className="grid grid-cols-3 gap-3 mt-4">
          <div>
            <p className="text-xs text-gray-600">Threat Score</p>
            <p className={`text-lg font-bold ${threatColor}`}>
              {(threatScore * 100).toFixed(0)}%
            </p>
          </div>
          <div>
            <p className="text-xs text-gray-600">Action</p>
            <p className="text-lg font-bold text-gray-900">{explanation.recommended_action}</p>
          </div>
          <div>
            <p className="text-xs text-gray-600">Flow</p>
            <p className="text-xs font-mono text-gray-700 truncate">{explanation.flow_key}</p>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="border-b border-gray-200">
        <div className="flex space-x-1">
          {(['classifier', 'payload', 'behavioral'] as const).map((tab) => (
            <button
              key={tab}
              onClick={() => setActiveTab(tab)}
              className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
                activeTab === tab
                  ? 'border-blue-500 text-blue-600'
                  : 'border-transparent text-gray-600 hover:text-gray-900'
              }`}
            >
              {tab.charAt(0).toUpperCase() + tab.slice(1)}
            </button>
          ))}
        </div>
      </div>

      {/* Tab Content */}
      <div>
        {activeTab === 'classifier' && (
          <ClassifierExplanationTab
            explanation={explanation.explainability.classifier}
          />
        )}
        {activeTab === 'payload' && (
          <PayloadExplanationTab explanation={explanation.explainability.payload} />
        )}
        {activeTab === 'behavioral' && (
          <BehavioralExplanationTab
            explanation={explanation.explainability.behavioral}
          />
        )}
      </div>

      {error && (
        <div className="p-3 bg-yellow-50 border border-yellow-200 rounded text-sm text-yellow-800">
          {error}
        </div>
      )}
    </div>
  );
};

const ClassifierExplanationTab: React.FC<{ explanation?: ClassifierExplanation }> = ({
  explanation,
}) => {
  if (!explanation) {
    return <p className="text-gray-600">No classifier explanation available</p>;
  }

  return (
    <div className="space-y-4">
      <div className="p-3 bg-blue-50 border border-blue-200 rounded">
        <p className="text-sm font-medium text-gray-900">
          Classification: <span className="text-blue-600">{explanation.predicted_class}</span>
        </p>
        <p className="text-xs text-gray-600 mt-1">
          Confidence: {(explanation.confidence * 100).toFixed(1)}%
        </p>
      </div>

      <div>
        <h4 className="text-sm font-semibold text-gray-900 mb-2">Top Contributing Features</h4>
        <div className="space-y-2">
          {explanation.top_contributing_features.map((feature, idx) => (
            <FeatureBar key={idx} feature={feature} />
          ))}
        </div>
      </div>

      {explanation.explanation_text && (
        <div className="p-3 bg-gray-50 rounded border border-gray-200">
          <p className="text-sm text-gray-700">{explanation.explanation_text}</p>
        </div>
      )}
    </div>
  );
};

const FeatureBar: React.FC<{ feature: FeatureContribution }> = ({ feature }) => {
  const absShap = Math.abs(feature.shap_value);
  const maxShap = 0.5; // Normalize for visualization
  const percentage = Math.min((absShap / maxShap) * 100, 100);
  const isPositive = feature.direction === 'increased';

  return (
    <div key={feature.feature} className="space-y-1">
      <div className="flex justify-between items-center">
        <span className="text-xs font-medium text-gray-700 truncate">{feature.feature}</span>
        <span className="text-xs text-gray-500">
          {feature.shap_value > 0 ? '+' : ''}
          {feature.shap_value.toFixed(3)}
        </span>
      </div>
      <div className="h-2 bg-gray-200 rounded overflow-hidden">
        <div
          className={`h-full transition-all ${isPositive ? 'bg-red-500' : 'bg-green-500'}`}
          style={{ width: `${percentage}%` }}
        />
      </div>
    </div>
  );
};

const PayloadExplanationTab: React.FC<{ explanation?: PayloadExplanation }> = ({
  explanation,
}) => {
  if (!explanation) {
    return <p className="text-gray-600">No payload explanation available</p>;
  }

  return (
    <div className="space-y-4">
      <div className="p-3 bg-purple-50 border border-purple-200 rounded">
        <p className="text-sm font-medium text-gray-900">
          Malicious Probability:{' '}
          <span className="text-purple-600">{(explanation.malicious_probability * 100).toFixed(1)}%</span>
        </p>
        <p className="text-xs text-gray-600 mt-1">
          Confidence: {(explanation.confidence * 100).toFixed(1)}%
        </p>
      </div>

      <div>
        <h4 className="text-sm font-semibold text-gray-900 mb-2 flex items-center">
          <Search className="w-4 h-4 mr-2" />
          Top Triggering Bytes (Attention Heatmap)
        </h4>
        <div className="space-y-2">
          {explanation.top_triggering_bytes.map((byte, idx) => (
            <div key={idx} className="flex items-center space-x-2">
              <span className="text-xs font-mono text-gray-600 w-16">
                Offset {byte.offset}
              </span>
              <div className="flex-1 h-6 bg-gray-100 rounded relative overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-yellow-400 to-red-500"
                  style={{ width: `${byte.attention_weight * 100}%` }}
                />
              </div>
              <span className="text-xs text-gray-600 w-12 text-right">
                {byte.byte_value.toString(16).padStart(2, '0')}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

const BehavioralExplanationTab: React.FC<{ explanation?: BehavioralExplanation }> = ({
  explanation,
}) => {
  if (!explanation) {
    return <p className="text-gray-600">No behavioral explanation available</p>;
  }

  return (
    <div className="space-y-4">
      <div className="p-3 bg-orange-50 border border-orange-200 rounded">
        <p className="text-sm font-medium text-gray-900">
          Overall Risk Score:{' '}
          <span className="text-orange-600">{(explanation.overall_risk_score * 100).toFixed(0)}%</span>
        </p>
      </div>

      {explanation.detected_alerts.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-gray-900 mb-2 flex items-center">
            <Activity className="w-4 h-4 mr-2" />
            Detected Behavioral Alerts
          </h4>
          <div className="space-y-2">
            {explanation.detected_alerts.map((alert, idx) => (
              <div key={idx} className="p-2 bg-red-50 border border-red-200 rounded">
                <p className="text-sm font-medium text-red-900">{alert.type}</p>
                <p className="text-xs text-red-700">
                  Risk Score: {(alert.risk_score * 100).toFixed(0)}%
                </p>
              </div>
            ))}
          </div>
        </div>
      )}

      <div>
        <h4 className="text-sm font-semibold text-gray-900 mb-2 flex items-center">
          <Brain className="w-4 h-4 mr-2" />
          Risk Factor Breakdown
        </h4>
        <div className="grid grid-cols-2 gap-2">
          {Object.entries(explanation.risk_factor_breakdown || {}).map(([factor, score]) => (
            <div key={factor} className="p-2 bg-gray-50 rounded border border-gray-200">
              <p className="text-xs text-gray-600 capitalize">
                {factor.replace(/_/g, ' ')}
              </p>
              <p className="text-sm font-semibold text-gray-900">
                {(Number(score) * 100).toFixed(0)}%
              </p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default ExplainabilityPanel;
