"""
Payload Analysis Engine - CNN + LSTM for malicious payload detection.
Detects shellcode, obfuscated commands, polymorphic malware signatures.
GPU-accelerated inference with attention-based explainability.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset

logger = logging.getLogger(__name__)


class PayloadAnalyzerModel(nn.Module):
    """
    CNN + BiLSTM + Attention for malicious payload detection.
    Input: Raw packet bytes (1024 bytes) → Embedding → CNN features → BiLSTM → Attention → Classification
    """

    def __init__(self, payload_size: int = 1024, embedding_dim: int = 128,
                 conv_filters: int = 64, lstm_hidden: int = 256, device: str = 'cpu'):
        super().__init__()

        self.payload_size = payload_size
        self.embedding_dim = embedding_dim
        self.device = device

        # 1. Embedding layer: convert bytes (0-255) to dense vectors
        self.embedding = nn.Embedding(256, embedding_dim, padding_idx=0)

        # 2. CNN feature extraction (capture local byte patterns)
        self.conv_layers = nn.Sequential(
            nn.Conv1d(embedding_dim, conv_filters, kernel_size=3, padding=1),
            nn.ReLU(),
            nn.BatchNorm1d(conv_filters),
            nn.Dropout(0.3),

            nn.Conv1d(conv_filters, conv_filters * 2, kernel_size=5, padding=2),
            nn.ReLU(),
            nn.BatchNorm1d(conv_filters * 2),
            nn.MaxPool1d(kernel_size=2),
            nn.Dropout(0.3),

            nn.Conv1d(conv_filters * 2, conv_filters * 4, kernel_size=7, padding=3),
            nn.ReLU(),
            nn.BatchNorm1d(conv_filters * 4),
            nn.MaxPool1d(kernel_size=2),
            nn.Dropout(0.3)
        )

        # Calculate CNN output size
        # After 2 maxpools with kernel=2: payload_size // 4
        self.cnn_output_size = payload_size // 4

        # 3. BiLSTM (capture sequential dependencies)
        self.lstm = nn.LSTM(
            input_size=conv_filters * 4,
            hidden_size=lstm_hidden,
            num_layers=2,
            batch_first=True,
            bidirectional=True,
            dropout=0.3
        )
        lstm_output_dim = lstm_hidden * 2  # bidirectional

        # 4. Attention mechanism (which bytes matter most?)
        self.attention = nn.Sequential(
            nn.Linear(lstm_output_dim, 128),
            nn.Tanh(),
            nn.Linear(128, 1)
        )

        # 5. Classification head
        self.classifier = nn.Sequential(
            nn.Linear(lstm_output_dim, 256),
            nn.ReLU(),
            nn.Dropout(0.5),
            nn.Linear(256, 128),
            nn.ReLU(),
            nn.Dropout(0.5),
            nn.Linear(128, 1),
            nn.Sigmoid()  # Binary: benign (0) vs malicious (1)
        )

    def forward(self, payload_bytes: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        """
        Args:
            payload_bytes: (batch_size, payload_size) of uint8 values

        Returns:
            malicious_score: (batch_size, 1) probability [0, 1]
            attention_weights: (batch_size, seq_len, 1) attention heatmap
        """
        batch_size = payload_bytes.shape[0]

        # Embed bytes
        x = self.embedding(payload_bytes)  # (batch, payload_size, embedding_dim)
        x = x.transpose(1, 2)  # (batch, embedding_dim, payload_size)

        # CNN feature extraction
        x = self.conv_layers(x)  # (batch, 256, payload_size//4)
        x = x.transpose(1, 2)  # (batch, payload_size//4, 256)

        # BiLSTM
        lstm_out, (h_n, c_n) = self.lstm(x)  # (batch, seq_len, 512)

        # Attention: compute weights for each timestep
        attention_scores = self.attention(lstm_out)  # (batch, seq_len, 1)
        attention_weights = torch.softmax(attention_scores, dim=1)  # Normalize

        # Weighted sum of LSTM outputs
        attended_output = (lstm_out * attention_weights).sum(dim=1)  # (batch, 512)

        # Classification
        malicious_score = self.classifier(attended_output)  # (batch, 1)

        return malicious_score, attention_weights

    def save(self, filepath: str):
        """Save model weights."""
        torch.save(self.state_dict(), filepath)
        logger.info(f"Payload analyzer saved to {filepath}")

    @classmethod
    def load(cls, filepath: str, device: str = 'cpu') -> 'PayloadAnalyzerModel':
        """Load model weights (weights_only=True prevents arbitrary code execution)."""
        model = cls(device=device).to(device)
        model.load_state_dict(
            torch.load(filepath, map_location=device, weights_only=True)
        )
        model.eval()
        logger.info(f"Payload analyzer loaded from {filepath}")
        return model


class PayloadAnalysisEngine:
    """
    End-to-end payload analysis with training and inference.
    """

    def __init__(self, payload_size: int = 1024, device: str = 'cpu'):
        self.payload_size = payload_size
        self.device = device
        self.model: Optional[PayloadAnalyzerModel] = None
        self.threshold = 0.5  # Classification threshold

    def train(self, X_train: np.ndarray, y_train: np.ndarray,
              X_val: Optional[np.ndarray] = None,
              y_val: Optional[np.ndarray] = None,
              epochs: int = 30, batch_size: int = 64,
              learning_rate: float = 0.001):
        """
        Train payload analyzer on benign and malicious samples.

        Args:
            X_train: Training payloads (n_samples, payload_size)
            y_train: Labels 0=benign, 1=malicious
            X_val: Validation payloads (optional)
            y_val: Validation labels (optional)
            epochs: Training epochs
            batch_size: Batch size
            learning_rate: Adam learning rate
        """
        logger.info(f"Training payload analyzer on {len(X_train)} samples")
        logger.info(f"Using device: {self.device}")

        # Create model
        self.model = PayloadAnalyzerModel(
            payload_size=self.payload_size,
            device=self.device
        ).to(self.device)

        # Optimizer and loss
        optimizer = optim.Adam(self.model.parameters(), lr=learning_rate)
        criterion = nn.BCELoss()

        # Data loaders
        X_train_tensor = torch.LongTensor(X_train)
        y_train_tensor = torch.FloatTensor(y_train)
        train_dataset = TensorDataset(X_train_tensor, y_train_tensor)
        train_loader = DataLoader(
            train_dataset, batch_size=batch_size, shuffle=True, pin_memory=True
        )

        if X_val is not None and y_val is not None:
            X_val_tensor = torch.LongTensor(X_val)
            y_val_tensor = torch.FloatTensor(y_val)
            val_dataset = TensorDataset(X_val_tensor, y_val_tensor)
            val_loader = DataLoader(val_dataset, batch_size=batch_size, pin_memory=True)

        # Training loop
        best_val_loss = float('inf')
        patience = 5
        patience_counter = 0

        for epoch in range(epochs):
            # Training
            self.model.train()
            train_loss = 0
            train_correct = 0

            for X_batch, y_batch in train_loader:
                X_batch = X_batch.to(self.device)
                y_batch = y_batch.to(self.device)

                # Forward pass
                scores, attention = self.model(X_batch)
                loss = criterion(scores, y_batch.unsqueeze(1))

                # Backward pass
                optimizer.zero_grad()
                loss.backward()
                optimizer.step()

                train_loss += loss.item()
                predictions = (scores > 0.5).float().squeeze()
                train_correct += (predictions == y_batch).sum().item()

            train_loss /= len(train_loader)
            train_acc = train_correct / len(y_train)

            # Validation
            val_info = ""
            if X_val is not None:
                self.model.eval()
                val_loss = 0
                val_correct = 0

                with torch.no_grad():
                    for X_batch, y_batch in val_loader:
                        X_batch = X_batch.to(self.device)
                        y_batch = y_batch.to(self.device)

                        scores, _ = self.model(X_batch)
                        loss = criterion(scores, y_batch.unsqueeze(1))
                        val_loss += loss.item()

                        predictions = (scores > 0.5).float().squeeze()
                        val_correct += (predictions == y_batch).sum().item()

                val_loss /= len(val_loader)
                val_acc = val_correct / len(y_val)
                val_info = f", Val Loss: {val_loss:.4f}, Val Acc: {val_acc:.4f}"

                # Early stopping
                if val_loss < best_val_loss:
                    best_val_loss = val_loss
                    patience_counter = 0
                else:
                    patience_counter += 1
                    if patience_counter >= patience:
                        logger.info(f"Early stopping at epoch {epoch}")
                        break

            if (epoch + 1) % 5 == 0:
                logger.info(f"Epoch {epoch + 1}/{epochs}: Loss: {train_loss:.4f}, Acc: {train_acc:.4f}{val_info}")

    def predict(self, payload_bytes: bytes) -> Dict:
        """
        Analyze single payload for malicious indicators.

        Args:
            payload_bytes: Raw packet payload

        Returns:
            {
                'malicious_probability': 0.87,
                'is_malicious': True,
                'confidence': 0.95,
                'attention_weights': [...],  # Heatmap of which bytes triggered detection
                'top_triggering_bytes': [
                    {'offset': 256, 'byte_value': 255, 'attention_weight': 0.92},
                    ...
                ],
                'inference_time_ms': 2.5
            }
        """
        if self.model is None:
            raise RuntimeError("Model not trained. Call train() first.")

        import time
        start = time.time()

        # Pad/truncate to payload_size
        payload_input = np.zeros(self.payload_size, dtype=np.uint8)
        payload_len = min(len(payload_bytes), self.payload_size)
        payload_input[:payload_len] = np.frombuffer(payload_bytes[:payload_len], dtype=np.uint8)

        # Convert to tensor and run inference
        self.model.eval()
        payload_tensor = torch.LongTensor([payload_input]).to(self.device)

        with torch.no_grad():
            malicious_score, attention_weights = self.model(payload_tensor)

        malicious_prob = float(malicious_score[0][0].cpu())
        attention_map = attention_weights[0, :, 0].cpu().numpy()  # (seq_len,)

        # Find top bytes by attention weight
        top_indices = np.argsort(-attention_map)[:10]

        inference_time = (time.time() - start) * 1000

        return {
            'malicious_probability': malicious_prob,
            'is_malicious': malicious_prob > self.threshold,
            'confidence': max(malicious_prob, 1 - malicious_prob),
            'attention_heatmap': attention_map.tolist(),
            'top_triggering_bytes': [
                {
                    'offset': int(idx),
                    'byte_value': int(payload_input[idx]),
                    'attention_weight': float(attention_map[idx])
                }
                for idx in top_indices
            ],
            'inference_time_ms': inference_time,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }

    def predict_batch(self, payloads: np.ndarray) -> np.ndarray:
        """Fast batch payload analysis."""
        if self.model is None:
            raise RuntimeError("Model not trained")

        self.model.eval()
        payloads_tensor = torch.LongTensor(payloads).to(self.device)

        with torch.no_grad():
            scores, _ = self.model(payloads_tensor)

        return scores.cpu().numpy().squeeze()

    def save(self, model_path: str):
        """Save model to disk."""
        if self.model is None:
            raise RuntimeError("No model to save")

        self.model.save(model_path)

    @classmethod
    def load(cls, model_path: str, device: str = 'cpu') -> 'PayloadAnalysisEngine':
        """Load model from disk."""
        engine = cls(device=device)
        engine.model = PayloadAnalyzerModel.load(model_path, device=device)
        return engine
