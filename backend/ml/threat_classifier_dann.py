"""REM-016b -- Domain-Adversarial Threat Classifier (DANN).

Drop-in replacement for the XGBoost ``ThreatClassifier`` that adds a
domain-adversarial training objective (Ganin et al., 2015) to enforce
*distributional invariance* between CICIDS2017 and UNSW-NB15 in the
learned feature space. The XGBoost classifier remains the default at
inference time; this module is loaded only when the runtime config
points ``threat_classifier`` at ``threat_classifier_dann.pt``.

Why DANN here: REM-014's QuantileTransformer aligns per-feature CDFs
but cannot fix joint-distribution leakage. The REM-016 adversarial
re-run measured ROC-AUC = 1.0000 even after QT, with the top RF
importances concentrated on per-tool flow-extraction artifacts
(flow_duration / inter_arrival_* / payload_size_fwd / connection_*).
Pruning those features deletes legitimate threat signal (DoS detection
leans heavily on rate/duration), so the principled fix is to teach the
threat classifier to be invariant to those artifacts via gradient
reversal.

Architecture::

                +---- Shared feature extractor (Linear 42->128->64) ----+
                |                                                       |
                v                                                       v
        Threat head (Linear 64->10)                       GradReverse(lambda)
                                                                |
                                                                v
                                                Domain head (Linear 64->32->2)

  Total loss = L_threat + lambda(t) * L_domain_adversarial
  where L_domain_adversarial = -CE(domain_pred, domain_true)
        (the gradient reversal layer flips the sign during backprop)

  lambda(t) follows the original DANN schedule:
    lambda(p) = 2 / (1 + exp(-10 * p)) - 1
  with p = current_epoch / total_epochs in [0, 1]. Starts at 0 (so the
  shared trunk first learns to discriminate threats) and saturates at
  1 (so the trunk is then forced to be domain-invariant).

Outputs:
  - ``threat_classifier_dann.pt``       -- model state_dict + config
  - ``threat_classifier_dann_manifest.json`` -- training metrics + class
                                                 support (REM-006 format)
"""
from __future__ import annotations

import json
import logging
import os
from typing import Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset

try:
    from backend.ml.contracts import THREAT_CLASSES, FEATURE_NAMES, NUM_FEATURES
except ModuleNotFoundError:
    from ml.contracts import THREAT_CLASSES, FEATURE_NAMES, NUM_FEATURES  # type: ignore

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Gradient Reversal Layer (Ganin & Lempitsky, 2015)
# ---------------------------------------------------------------------------
class _GradReverse(torch.autograd.Function):
    """Identity in the forward pass; multiplies the gradient by -lambda
    on the backward pass. This is the load-bearing primitive of DANN:
    it lets us train the shared trunk and the domain head together with
    a single optimizer call while still pushing the trunk to *defeat*
    the domain head (rather than help it)."""

    @staticmethod
    def forward(ctx, x, lambda_):  # type: ignore[override]
        ctx.lambda_ = float(lambda_)
        return x.view_as(x)

    @staticmethod
    def backward(ctx, grad_output):  # type: ignore[override]
        return grad_output.neg() * ctx.lambda_, None


def grad_reverse(x: torch.Tensor, lambda_: float) -> torch.Tensor:
    return _GradReverse.apply(x, lambda_)


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------
class DANNClassifier(nn.Module):
    """Shared trunk + threat head + domain head."""

    def __init__(
        self,
        input_dim: int = NUM_FEATURES,
        n_threats: int = len(THREAT_CLASSES),
        n_domains: int = 2,
        hidden_trunk: Tuple[int, int] = (128, 64),
        hidden_domain: int = 32,
        dropout: float = 0.1,
    ) -> None:
        super().__init__()
        h1, h2 = hidden_trunk
        # Shared feature extractor.
        self.trunk = nn.Sequential(
            nn.Linear(input_dim, h1),
            nn.ReLU(inplace=True),
            nn.Dropout(dropout),
            nn.Linear(h1, h2),
            nn.ReLU(inplace=True),
            nn.Dropout(dropout),
        )
        # Threat classifier head.
        self.threat_head = nn.Linear(h2, n_threats)
        # Domain discriminator head.
        self.domain_head = nn.Sequential(
            nn.Linear(h2, hidden_domain),
            nn.ReLU(inplace=True),
            nn.Linear(hidden_domain, n_domains),
        )

    def forward(
        self, x: torch.Tensor, lambda_: float = 1.0
    ) -> Tuple[torch.Tensor, torch.Tensor]:
        feat = self.trunk(x)
        threat_logits = self.threat_head(feat)
        rev = grad_reverse(feat, lambda_)
        domain_logits = self.domain_head(rev)
        return threat_logits, domain_logits


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
class ThreatClassifierDANN:
    """Training/inference wrapper that mirrors ``ThreatClassifier`` API."""

    THREAT_CLASSES = THREAT_CLASSES
    FEATURE_NAMES = FEATURE_NAMES

    def __init__(self, device: Optional[str] = None) -> None:
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self.model: Optional[DANNClassifier] = None
        self.config: Dict = {}

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------
    def train(
        self,
        X_train: np.ndarray,
        y_threat: np.ndarray,
        y_domain: np.ndarray,
        X_val: Optional[np.ndarray] = None,
        y_val: Optional[np.ndarray] = None,
        epochs: int = 30,
        batch_size: int = 1024,
        lr: float = 1e-3,
        weight_decay: float = 1e-4,
        lambda_max: float = 1.0,
        sample_weight: Optional[np.ndarray] = None,
    ) -> Dict[str, List[float]]:
        """Train the DANN.

        Args:
            X_train: (N, NUM_FEATURES) float32, already QT-scaled.
            y_threat: (N,) int64 threat-class IDs.
            y_domain: (N,) int64 domain IDs (0=CIC, 1=UNSW).
            X_val / y_val: optional in-domain validation split.
            sample_weight: per-sample weights for the *threat* loss only
                (class-balancing). The domain loss is not reweighted --
                we want the discriminator to see the natural mix.
        """
        assert X_train.shape[1] == NUM_FEATURES, (
            f"DANN expects {NUM_FEATURES}-feature input, got {X_train.shape[1]}"
        )
        n_threats = len(THREAT_CLASSES)
        n_domains = int(y_domain.max() + 1)

        self.model = DANNClassifier(
            input_dim=NUM_FEATURES,
            n_threats=n_threats,
            n_domains=n_domains,
        ).to(self.device)

        Xt = torch.from_numpy(X_train.astype(np.float32))
        yt = torch.from_numpy(y_threat.astype(np.int64))
        yd = torch.from_numpy(y_domain.astype(np.int64))
        if sample_weight is None:
            sw = torch.ones(len(Xt), dtype=torch.float32)
        else:
            sw = torch.from_numpy(sample_weight.astype(np.float32))

        ds = TensorDataset(Xt, yt, yd, sw)
        loader = DataLoader(
            ds, batch_size=batch_size, shuffle=True,
            pin_memory=("cuda" in self.device),
            drop_last=False,
        )

        optimizer = torch.optim.Adam(
            self.model.parameters(), lr=lr, weight_decay=weight_decay
        )

        history: Dict[str, List[float]] = {
            "train_threat_loss": [],
            "train_domain_loss": [],
            "train_threat_acc": [],
            "train_domain_acc": [],
            "lambda": [],
        }
        if X_val is not None and y_val is not None:
            history["val_acc"] = []

        total_steps = max(1, epochs * len(loader))
        step = 0

        for epoch in range(1, epochs + 1):
            self.model.train()
            running = {"thr": 0.0, "dom": 0.0, "thr_n": 0, "thr_ok": 0, "dom_ok": 0, "n": 0}
            for X_b, y_b, d_b, w_b in loader:
                # DANN lambda schedule.
                p = step / total_steps
                lam = float(lambda_max * (2.0 / (1.0 + np.exp(-10.0 * p)) - 1.0))
                step += 1

                X_b = X_b.to(self.device, non_blocking=True)
                y_b = y_b.to(self.device, non_blocking=True)
                d_b = d_b.to(self.device, non_blocking=True)
                w_b = w_b.to(self.device, non_blocking=True)

                optimizer.zero_grad(set_to_none=True)
                threat_logits, domain_logits = self.model(X_b, lambda_=lam)

                ce_thr = F.cross_entropy(threat_logits, y_b, reduction="none")
                loss_thr = (ce_thr * w_b).mean()
                loss_dom = F.cross_entropy(domain_logits, d_b)

                loss = loss_thr + loss_dom
                loss.backward()
                optimizer.step()

                with torch.no_grad():
                    bs = X_b.size(0)
                    running["thr"] += loss_thr.item() * bs
                    running["dom"] += loss_dom.item() * bs
                    running["thr_ok"] += int((threat_logits.argmax(1) == y_b).sum().item())
                    running["dom_ok"] += int((domain_logits.argmax(1) == d_b).sum().item())
                    running["n"] += bs

            n = max(1, running["n"])
            history["train_threat_loss"].append(running["thr"] / n)
            history["train_domain_loss"].append(running["dom"] / n)
            history["train_threat_acc"].append(running["thr_ok"] / n)
            history["train_domain_acc"].append(running["dom_ok"] / n)
            history["lambda"].append(lam)

            msg = (
                f"epoch {epoch:>3}/{epochs}  lambda={lam:.3f}  "
                f"thr_loss={running['thr']/n:.4f} thr_acc={running['thr_ok']/n:.4f}  "
                f"dom_loss={running['dom']/n:.4f} dom_acc={running['dom_ok']/n:.4f}"
            )
            if X_val is not None and y_val is not None:
                val_acc = self._eval_threat_acc(X_val, y_val)
                history["val_acc"].append(val_acc)
                msg += f"  val_acc={val_acc:.4f}"
            logger.info(msg)

        # Domain-discriminator should converge to ~0.50 accuracy if the
        # trunk has been pushed toward invariance. Higher means residual
        # leakage (REM-016b acceptance gate measured separately by
        # scripts/_adversarial_validation.py).
        final_dom_acc = history["train_domain_acc"][-1]
        if final_dom_acc > 0.65:
            logger.warning(
                "DANN domain discriminator final acc=%.3f > 0.65 -- "
                "trunk is NOT yet invariant. Increase lambda_max or epochs.",
                final_dom_acc,
            )
        else:
            logger.info(
                "DANN domain discriminator final acc=%.3f (target <=0.65, "
                "ideal ~0.50)", final_dom_acc,
            )

        self.config = {
            "input_dim": NUM_FEATURES,
            "n_threats": n_threats,
            "n_domains": n_domains,
            "epochs": epochs,
            "batch_size": batch_size,
            "lr": lr,
            "weight_decay": weight_decay,
            "lambda_max": lambda_max,
            "final_domain_acc": final_dom_acc,
            "feature_names": list(FEATURE_NAMES),
        }
        return history

    @torch.no_grad()
    def _eval_threat_acc(self, X: np.ndarray, y: np.ndarray) -> float:
        assert self.model is not None
        self.model.eval()
        Xt = torch.from_numpy(X.astype(np.float32)).to(self.device)
        logits, _ = self.model(Xt, lambda_=0.0)
        pred = logits.argmax(1).cpu().numpy()
        return float((pred == y).mean())

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------
    @torch.no_grad()
    def predict(self, X: np.ndarray) -> np.ndarray:
        assert self.model is not None
        self.model.eval()
        Xt = torch.from_numpy(X.astype(np.float32)).to(self.device)
        logits, _ = self.model(Xt, lambda_=0.0)
        return logits.argmax(1).cpu().numpy()

    @torch.no_grad()
    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        assert self.model is not None
        self.model.eval()
        Xt = torch.from_numpy(X.astype(np.float32)).to(self.device)
        logits, _ = self.model(Xt, lambda_=0.0)
        return F.softmax(logits, dim=1).cpu().numpy()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def save(self, path: str) -> None:
        assert self.model is not None
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        torch.save(
            {"state_dict": self.model.state_dict(), "config": self.config},
            path,
        )
        logger.info("DANN classifier saved to %s", path)

    def load(self, path: str) -> None:
        ckpt = torch.load(path, map_location=self.device)
        self.config = ckpt["config"]
        self.model = DANNClassifier(
            input_dim=self.config["input_dim"],
            n_threats=self.config["n_threats"],
            n_domains=self.config["n_domains"],
        ).to(self.device)
        self.model.load_state_dict(ckpt["state_dict"])
        self.model.eval()
        logger.info("DANN classifier loaded from %s", path)
