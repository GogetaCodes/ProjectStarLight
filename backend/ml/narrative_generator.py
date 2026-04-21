"""
Deprecated shim (BF7).

The canonical threat-narrative generator now lives in
:mod:`backend.llm.narrative_generator`. This module re-exports the
public surface so any external caller that still imports
``ml.narrative_generator`` keeps working.

New code MUST import from ``llm.narrative_generator`` directly.
"""
from __future__ import annotations

import warnings

from llm.narrative_generator import NarrativeGenerator

warnings.warn(
    "ml.narrative_generator is a BF7 compatibility shim; "
    "import from llm.narrative_generator instead.",
    DeprecationWarning,
    stacklevel=2,
)

__all__ = ["NarrativeGenerator"]
"""
Narrative Generator - Local LLM integration for threat narrative generation.
Currently scaffolded for Ollama integration (Phase 3.5+).
Generates human-readable threat summaries from explainability data.
"""
import logging
from typing import Optional, Dict
from datetime import datetime, timezone
import json

logger = logging.getLogger(__name__)


class NarrativeGenerator:
    """
    Generates human-readable threat narratives using open-source LLM.
    Currently supports Ollama backend. Can be extended for other LLMs.
    """

    def __init__(self, ollama_url: str = None, model_name: str = None):
        """
        Initialize narrative generator.

        Args:
            ollama_url: URL to Ollama server (e.g., http://localhost:11434)
            model_name: Model name to use (e.g., 'llama2', 'mistral', 'neural-chat')

        Phase 3.5: Requires Ollama server running locally or remotely
        """
        self.ollama_url = ollama_url or "http://localhost:11434"
        self.model_name = model_name or "llama2"
        self.available = False
        self.client = None

        # Phase 3.5: Uncomment when Ollama support is added
        # try:
        #     import ollama
        #     self.client = ollama.Client(host=self.ollama_url)
        #     self._test_connection()
        # except ImportError:
        #     logger.info("Ollama not installed; narrative generation unavailable")
        # except Exception as e:
        #     logger.warning(f"Failed to connect to Ollama: {e}")

        logger.info(f"NarrativeGenerator initialized (Ollama: {not self.available})")

    def _test_connection(self):
        """Test connection to Ollama server."""
        try:
            # Phase 3.5: Implement Ollama test
            self.available = True
            logger.info(f"Connected to Ollama at {self.ollama_url}, using model: {self.model_name}")
        except Exception as e:
            logger.warning(f"Ollama connection test failed: {e}")
            self.available = False

    def generate_threat_narrative(self, explainability_data: Dict) -> str:
        """
        Generate human-readable threat narrative from explainability.

        Args:
            explainability_data: Output from ExplainabilityEngine.explain_flow_threat()

        Returns:
            Human-readable threat summary (2-3 sentences)

        Example output:
            "High-risk reconnaissance activity detected targeting port 443. Threat classifier
             identified RECONNAISSANCE with 92% confidence. Behavioral analysis detected
             port scanning attempting 47 unique ports in 15 seconds."
        """
        if not self.available:
            logger.debug("Ollama unavailable; using template-based narrative")
            return self._template_based_narrative(explainability_data)

        try:
            return self._ollama_narrative(explainability_data)
        except Exception as e:
            logger.warning(f"LLM narrative generation failed: {e}; falling back to template")
            return self._template_based_narrative(explainability_data)

    def _template_based_narrative(self, explainability_data: Dict) -> str:
        """Fallback template-based narrative generation."""
        threat_score = explainability_data.get('ensemble_threat_score', 0)
        action = explainability_data.get('recommended_action', 'UNKNOWN')

        # Build narrative from components
        narrative_parts = []

        # Classifier insight
        classifier = explainability_data.get('explainability', {}).get('classifier', {})
        if classifier:
            threat_type = classifier.get('predicted_class', 'unknown')
            confidence = classifier.get('confidence', 0)
            top_features = classifier.get('top_contributing_features', [])[:2]

            if top_features:
                feature_names = ', '.join([f['feature'] for f in top_features])
                narrative_parts.append(
                    f"{threat_type} threat detected ({confidence:.0%} confidence). "
                    f"Key indicators: {feature_names}."
                )
            else:
                narrative_parts.append(f"{threat_type} threat detected ({confidence:.0%} confidence).")

        # Behavioral insight
        behavioral = explainability_data.get('explainability', {}).get('behavioral', {})
        if behavioral:
            alerts = behavioral.get('detected_alerts', [])
            if alerts:
                alert_types = [a.get('type', 'unknown') for a in alerts[:2]]
                narrative_parts.append(
                    f"Behavioral anomalies: {', '.join(alert_types)}."
                )

        # Payload insight
        payload = explainability_data.get('explainability', {}).get('payload', {})
        if payload:
            mal_prob = payload.get('malicious_probability', 0)
            if mal_prob > 0.7:
                narrative_parts.append(f"Payload analysis indicates potential malicious content ({mal_prob:.0%}).")

        # Action recommendation
        action_text = {
            'ALLOW': 'No action required.',
            'MONITOR': 'Recommend continuous monitoring.',
            'ALERT': 'Recommend immediate investigation.',
            'BLOCK': 'Recommend immediate blocking and isolation.'
        }.get(action, f'Recommended action: {action}.')
        narrative_parts.append(action_text)

        return " ".join(narrative_parts)

    def _ollama_narrative(self, explainability_data: Dict) -> str:
        """Generate narrative using Ollama LLM (Phase 3.5)."""
        # Phase 3.5: Implement Ollama API call
        # Construct prompt from explainability data
        prompt = self._construct_prompt(explainability_data)

        # Call Ollama API
        # response = self.client.generate(
        #     model=self.model_name,
        #     prompt=prompt,
        #     stream=False,
        #     options={
        #         'num_predict': 100,  # Max 100 tokens
        #         'temperature': 0.2,   # Deterministic output
        #     }
        # )
        # return response['response'].strip()

        # Temporary: return template-based until Ollama integrated
        return self._template_based_narrative(explainability_data)

    def _construct_prompt(self, explainability_data: Dict) -> str:
        """Construct LLM prompt from explainability data."""
        # Format explainability data as structured text for LLM
        threat_type = explainability_data.get('explainability', {}).get('classifier', {}).get('predicted_class', 'unknown')
        confidence = explainability_data.get('explainability', {}).get('classifier', {}).get('confidence', 0)
        threat_score = explainability_data.get('ensemble_threat_score', 0)
        action = explainability_data.get('recommended_action', 'UNKNOWN')

        classifier_features = explainability_data.get('explainability', {}).get(
            'classifier', {}).get('top_contributing_features', [])[:3]

        behavioral_alerts = explainability_data.get('explainability', {}).get(
            'behavioral', {}).get('detected_alerts', [])[:2]

        prompt = f"""Generate a concise 2-3 sentence cybersecurity threat summary:

Threat Type: {threat_type}
Confidence: {confidence:.0%}
Overall Threat Score: {threat_score:.1f}/1.0
Recommended Action: {action}

Key Features: {', '.join([f['feature'] for f in classifier_features]) if classifier_features else 'N/A'}
Behavioral Alerts: {', '.join([a.get('type', 'unknown') for a in behavioral_alerts]) if behavioral_alerts else 'None detected'}

Summary (2-3 sentences):"""

        return prompt

    def batch_generate_narratives(self, explainability_list: list) -> list:
        """Generate narratives for multiple flows efficiently."""
        narratives = []
        for explanation_data in explainability_list:
            try:
                narrative = self.generate_threat_narrative(explanation_data)
                narratives.append({
                    'flow_key': explanation_data.get('flow_key', 'unknown'),
                    'narrative': narrative,
                    'timestamp': datetime.now(timezone.utc).isoformat()
                })
            except Exception as e:
                logger.error(f"Failed to generate narrative: {e}")
                narratives.append({
                    'flow_key': explanation_data.get('flow_key', 'unknown'),
                    'error': str(e),
                    'timestamp': datetime.now(timezone.utc).isoformat()
                })

        return narratives

    def get_model_info(self) -> Dict:
        """Get current LLM model information."""
        return {
            'model_name': self.model_name,
            'available': self.available,
            'backend': 'ollama',
            'status': 'ready' if self.available else 'unavailable'
        }
