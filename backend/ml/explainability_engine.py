"""
Explainability Engine - Orchestrates explanations from all four ML threat detection models.
Combines SHAP values, attention heatmaps, behavioral factors into comprehensive threat narratives.
"""
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import numpy as np

logger = logging.getLogger(__name__)


class ExplainabilityEngine:
    """
    Unified explainability orchestrator for all threat detection models.
    Aggregates outputs from classifier, payload, behavioral, and anomaly models.
    """

    def __init__(self):
        self.threat_classifier = None
        self.payload_analyzer = None
        self.behavioral_analyzer = None
        self.anomaly_detector = None

    def set_models(self, classifier, payload, behavioral, anomaly):
        """Register model instances for explainability."""
        self.threat_classifier = classifier
        self.payload_analyzer = payload
        self.behavioral_analyzer = behavioral
        self.anomaly_detector = anomaly
        logger.info("Explainability engine initialized with all 4 models")

    def explain_flow_threat(self, flow_features: np.ndarray,
                           threat_score_result: Dict,
                           flow_key: str = None) -> Dict:
        """
        Generate comprehensive explainability for a flow's threat classification.

        Args:
            flow_features: 50-dimensional feature vector
            threat_score_result: Output from model_manager.score_flow()
            flow_key: Optional flow identifier for logging

        Returns:
            {
                'flow_key': str,
                'ensemble_threat_score': float,
                'recommended_action': str,
                'explainability': {
                    'classifier': {...},
                    'payload': {...},
                    'behavioral': {...},
                    'anomaly': {...}
                },
                'explanation_summary': str,
                'timestamp': str
            }
        """
        explanation = {
            'flow_key': flow_key or 'unknown',
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'ensemble_threat_score': threat_score_result.get('ensemble_threat_score', 0),
            'recommended_action': threat_score_result.get('recommended_action', 'UNKNOWN'),
            'explainability': {}
        }

        # Get explanations from each model if available
        try:
            if self.threat_classifier and threat_score_result.get('scores', {}).get('classification'):
                explanation['explainability']['classifier'] = self._explain_classifier(
                    flow_features,
                    threat_score_result['scores']['classification']
                )
        except Exception as e:
            logger.warning(f"Classifier explainability failed: {e}")
            explanation['explainability']['classifier'] = {'error': str(e)}

        try:
            if self.payload_analyzer and threat_score_result.get('scores', {}).get('payload'):
                explanation['explainability']['payload'] = self._explain_payload(
                    threat_score_result['scores']['payload']
                )
        except Exception as e:
            logger.warning(f"Payload explainability failed: {e}")
            explanation['explainability']['payload'] = {'error': str(e)}

        try:
            if self.behavioral_analyzer and threat_score_result.get('scores', {}).get('behavioral'):
                explanation['explainability']['behavioral'] = self._explain_behavioral(
                    threat_score_result['scores']['behavioral']
                )
        except Exception as e:
            logger.warning(f"Behavioral explainability failed: {e}")
            explanation['explainability']['behavioral'] = {'error': str(e)}

        try:
            if self.anomaly_detector and threat_score_result.get('scores', {}).get('anomaly'):
                explanation['explainability']['anomaly'] = self._explain_anomaly(
                    threat_score_result['scores']['anomaly']
                )
        except Exception as e:
            logger.warning(f"Anomaly explainability failed: {e}")
            explanation['explainability']['anomaly'] = {'error': str(e)}

        # Generate summary explanation
        explanation['explanation_summary'] = self._generate_summary(explanation)

        return explanation

    def _explain_classifier(self, flow_features: np.ndarray, classifier_result: Dict) -> Dict:
        """Extract explainability from threat classifier (SHAP values)."""
        try:
            # Request SHAP explanation from classifier
            shap_explanation = self.threat_classifier.explain_prediction(
                flow_features.reshape(1, -1) if flow_features.ndim == 1 else flow_features
            )

            return {
                'predicted_class': classifier_result.get('predicted_class', 'UNKNOWN'),
                'confidence': classifier_result.get('confidence', 0),
                'explanation_method': 'SHAP TreeExplainer',
                'top_contributing_features': shap_explanation.get('top_contributing_features', []),
                'explanation_text': shap_explanation.get('explanation_text', ''),
                'shap_base_value': shap_explanation.get('base_value'),
            }
        except Exception as e:
            logger.error(f"SHAP explanation failed: {e}")
            # Fallback to simple feature importance
            return {
                'predicted_class': classifier_result.get('predicted_class', 'UNKNOWN'),
                'confidence': classifier_result.get('confidence', 0),
                'explanation_method': 'feature_importance_fallback',
                'top_features': classifier_result.get('top_features', [])[:5],
            }

    def _explain_payload(self, payload_result: Dict) -> Dict:
        """Extract explainability from payload analyzer (attention heatmap)."""
        return {
            'malicious_probability': payload_result.get('malicious_probability', 0),
            'confidence': payload_result.get('confidence', 0),
            'explanation_method': 'CNN+BiLSTM Attention',
            'top_triggering_bytes': payload_result.get('top_triggering_bytes', [])[:5],
            'attention_heatmap_summary': {
                'mean_attention': float(np.mean([b.get('attention_weight', 0)
                                                 for b in payload_result.get('top_triggering_bytes', [])])),
                'max_attention': max([b.get('attention_weight', 0)
                                     for b in payload_result.get('top_triggering_bytes', [])], default=0)
            }
        }

    def _explain_behavioral(self, behavioral_result: Dict) -> Dict:
        """Extract explainability from behavioral analyzer (risk factors)."""
        alerts = behavioral_result.get('alerts', [])
        network_stats = behavioral_result.get('network_stats', {})

        # Summarize risk factors
        risk_breakdown = {
            'lateral_movement': 0,
            'beaconing': 0,
            'data_staging': 0,
            'port_scanning': 0,
            'exfiltration': 0
        }

        for alert in alerts:
            alert_type = alert.get('type', '').lower()
            risk_score = alert.get('risk_score', 0)
            if alert_type in risk_breakdown:
                risk_breakdown[alert_type] = risk_score

        return {
            'overall_risk_score': behavioral_result.get('overall_risk_score', 0),
            'explanation_method': 'NetworkX Graph Analysis',
            'detected_alerts': alerts[:3],  # Top 3 alerts
            'risk_factor_breakdown': risk_breakdown,
            'network_context': {
                'total_hosts': network_stats.get('total_hosts', 0),
                'external_hosts': network_stats.get('external_hosts', 0),
                'total_connections': network_stats.get('total_connections', 0)
            }
        }

    def _explain_anomaly(self, anomaly_result: Dict) -> Dict:
        """Extract explainability from anomaly detector."""
        return {
            'ensemble_score': anomaly_result.get('ensemble_score', 0),
            'is_anomalous': anomaly_result.get('is_anomalous', False),
            'confidence': anomaly_result.get('confidence', 0),
            'explanation_method': 'Isolation Forest + Autoencoder Ensemble'
        }

    def _generate_summary(self, explanation: Dict) -> str:
        """Generate human-readable threat explanation summary."""
        threat_score = explanation['ensemble_threat_score']
        action = explanation['recommended_action']

        # Start with action recommendation
        action_text = {
            'ALLOW': 'No threat detected',
            'MONITOR': 'Suspicious activity detected; recommend monitoring',
            'ALERT': 'High threat confidence; immediate investigation recommended',
            'BLOCK': 'Critical threat detected; recommend immediate blocking'
        }.get(action, f'Action: {action}')

        summary_parts = [action_text]

        # Add classifier insight
        classifier_exp = explanation['explainability'].get('classifier', {})
        if classifier_exp and 'predicted_class' in classifier_exp:
            threat_type = classifier_exp['predicted_class']
            confidence = classifier_exp.get('confidence', 0)
            summary_parts.append(f"Classification: {threat_type} (confidence: {confidence:.0%})")

        # Add behavioral insight
        behavioral_exp = explanation['explainability'].get('behavioral', {})
        if behavioral_exp and 'detected_alerts' in behavioral_exp:
            alerts = behavioral_exp['detected_alerts']
            if alerts:
                alert_types = [a.get('type', 'unknown') for a in alerts[:2]]
                summary_parts.append(f"Behavioral anomalies: {', '.join(alert_types)}")

        # Add payload insight
        payload_exp = explanation['explainability'].get('payload', {})
        if payload_exp and payload_exp.get('malicious_probability', 0) > 0.7:
            summary_parts.append("Payload analysis suggests potential malicious content")

        return " ".join(summary_parts)

    def generate_feature_importance_report(self, classifier_result: Dict) -> Dict:
        """
        Generate global feature importance report for classifier.
        Shows which features most influence threat detection overall.
        """
        try:
            if self.threat_classifier and self.threat_classifier.explainer:
                # Get global feature importance (mean absolute SHAP)
                feature_importance = []

                # Fallback to tree importance if SHAP unavailable
                if hasattr(self.threat_classifier, '_get_feature_importance'):
                    top_features = self.threat_classifier._get_feature_importance()[:20]
                    feature_importance = [
                        {
                            'feature': fname,
                            'importance': float(score),
                            'rank': i + 1
                        }
                        for i, (fname, score) in enumerate(top_features)
                    ]

                return {
                    'method': 'XGBoost Tree Importance',
                    'feature_importances': feature_importance,
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }
        except Exception as e:
            logger.error(f"Feature importance generation failed: {e}")

        return {'error': 'Unable to generate feature importance', 'method': 'unavailable'}

    def format_explainability_for_json(self, explanation: Dict) -> Dict:
        """
        Format explainability data for JSON serialization.
        Converts numpy arrays and handles non-serializable types.
        """
        def convert_types(obj):
            if isinstance(obj, np.ndarray):
                return obj.tolist()
            elif isinstance(obj, (np.integer, np.floating)):
                return obj.item()
            elif isinstance(obj, dict):
                return {k: convert_types(v) for k, v in obj.items()}
            elif isinstance(obj, list):
                return [convert_types(item) for item in obj]
            return obj

        return convert_types(explanation)
