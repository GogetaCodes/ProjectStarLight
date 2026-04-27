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

import logging
import os
from typing import Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset, WeightedRandomSampler

try:
    from backend.ml.contracts import (
        FEATURE_NAMES,
        NUM_FEATURES,
        SCHEMA_VERSION,
        THREAT_CLASSES,
    )
except ModuleNotFoundError:
    from ml.contracts import (  # type: ignore
        FEATURE_NAMES,
        NUM_FEATURES,
        SCHEMA_VERSION,
        THREAT_CLASSES,
    )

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
# Multi-kernel MMD (REM-016b v3)
# ---------------------------------------------------------------------------
def _multi_kernel_mmd2(
    x: torch.Tensor,
    y: torch.Tensor,
    sigmas: Tuple[float, ...] = (1.0, 2.0, 4.0, 8.0, 16.0),
) -> torch.Tensor:
    """Squared multi-kernel Gaussian MMD between two batches of features.

    A non-parametric two-sample distance: it is small iff the two
    samples share the same joint distribution. Unlike the in-loop
    discriminator, MMD does not depend on a learned adversary, so it
    cannot be defeated by an under-capacity discriminator -- it adds
    a direct gradient on the trunk that pushes p(z|CIC) toward
    p(z|UNSW). Bandwidth is a sum over multiple sigmas (Long et al.,
    DAN/MK-MMD style) so the term works without per-batch bandwidth
    tuning.
    """
    if x.numel() == 0 or y.numel() == 0:
        return x.new_zeros(())
    xx = torch.cdist(x, x).pow(2)
    yy = torch.cdist(y, y).pow(2)
    xy = torch.cdist(x, y).pow(2)
    mmd = x.new_zeros(())
    for s in sigmas:
        denom = 2.0 * float(s) * float(s)
        mmd = mmd + torch.exp(-xx / denom).mean() \
                  + torch.exp(-yy / denom).mean() \
                  - 2.0 * torch.exp(-xy / denom).mean()
    return mmd


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------
class DANNClassifier(nn.Module):
    """Shared trunk + threat head + domain head (REM-016b v3 capacity).

    v3 changes vs v2:
      * trunk widened 42 -> 256 -> 128 (was 42 -> 128 -> 64)
      * threat head deepened 128 -> 64 -> n_threats (was 64 -> n_threats)
      * discriminator deepened 128 -> 128 -> 64 -> 2 with dropout
        (was 64 -> 32 -> 2). Stronger adversary gives gradient
        reversal more useful signal -- v2's in-loop dom_acc=0.673
        looked near-random but a held-out RF probe still got AUC=1.0,
        i.e. the in-loop discriminator was simply too weak.
    """

    def __init__(
        self,
        input_dim: int = NUM_FEATURES,
        n_threats: int = len(THREAT_CLASSES),
        n_domains: int = 2,
        hidden_trunk: Tuple[int, int] = (256, 128),
        hidden_domain: Tuple[int, int] = (128, 64),
        hidden_threat: int = 64,
        dropout: float = 0.1,
        domain_dropout: float = 0.2,
    ) -> None:
        super().__init__()
        h1, h2 = hidden_trunk
        d1, d2 = hidden_domain
        # Shared feature extractor (wider).
        self.trunk = nn.Sequential(
            nn.Linear(input_dim, h1),
            nn.ReLU(inplace=True),
            nn.Dropout(dropout),
            nn.Linear(h1, h2),
            nn.ReLU(inplace=True),
            nn.Dropout(dropout),
        )
        # Threat head (deeper -- gives the threat path its own capacity
        # so the trunk doesn't have to do double duty).
        self.threat_head = nn.Sequential(
            nn.Linear(h2, hidden_threat),
            nn.ReLU(inplace=True),
            nn.Dropout(dropout),
            nn.Linear(hidden_threat, n_threats),
        )
        # Domain discriminator head (deeper, with dropout for regularisation).
        self.domain_head = nn.Sequential(
            nn.Linear(h2, d1),
            nn.ReLU(inplace=True),
            nn.Dropout(domain_dropout),
            nn.Linear(d1, d2),
            nn.ReLU(inplace=True),
            nn.Dropout(domain_dropout),
            nn.Linear(d2, n_domains),
        )

    # Split forward so the training loop can do GAN-style discriminator
    # updates on detached trunk features without going through GradReverse.
    def trunk_forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.trunk(x)

    def threat_forward(self, feat: torch.Tensor) -> torch.Tensor:
        return self.threat_head(feat)

    def domain_forward(self, feat: torch.Tensor) -> torch.Tensor:
        """Plain forward through the domain head (no gradient reversal).
        Used by the discriminator-only updates."""
        return self.domain_head(feat)

    def domain_forward_reversed(
        self, feat: torch.Tensor, lambda_: float
    ) -> torch.Tensor:
        """Forward through the domain head with gradient reversal,
        used by the trunk/threat (main) update."""
        return self.domain_head(grad_reverse(feat, lambda_))

    def forward(
        self, x: torch.Tensor, lambda_: float = 1.0
    ) -> Tuple[torch.Tensor, torch.Tensor]:
        feat = self.trunk(x)
        threat_logits = self.threat_head(feat)
        domain_logits = self.domain_head(grad_reverse(feat, lambda_))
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
        d_steps: int = 3,
        mmd_weight: float = 1.0,
        is_labeled: Optional[np.ndarray] = None,
    ) -> Dict[str, List[float]]:
        """Train the DANN.

        Args:
            X_train: (N, NUM_FEATURES) float32, already QT-scaled.
            y_threat: (N,) int64 threat-class IDs. For unlabeled domains
                (REM-016c MAWI/GOLD) the value is ignored at the loss
                level via ``is_labeled`` — pass any sentinel (e.g. 0).
            y_domain: (N,) int64 domain IDs. REM-016b: 0=CIC, 1=UNSW.
                REM-016c: 2=MAWI, 3=GOLD (unlabeled background traffic).
            X_val / y_val: optional in-domain validation split.
            sample_weight: per-sample weights for the *threat* loss only
                (class-balancing). The domain loss is not reweighted --
                we want the discriminator to see the natural mix.
            d_steps: GAN-style number of discriminator-only updates per
                main step. v2 used 1 (implicit, joint update); v3 uses
                3 so the discriminator can keep up with the trunk.
            mmd_weight: coefficient on the multi-kernel MMD penalty.
                REM-016b: pairwise CIC↔UNSW. REM-016c: sum of pairwise
                MMDs over all (n_domains choose 2) domain pairs, so
                MAWI/GOLD pull the trunk toward a 4-way invariant
                manifold rather than a 2-way one.
            is_labeled: optional (N,) bool mask. ``False`` rows have
                their threat CE loss masked out (their class label is
                meaningless / unknown). Domain CE + MK-MMD remain
                active on every row — unlabeled rows are still useful
                signal for the domain discriminator and the kernel
                two-sample test. Defaults to all-True (back-compat
                with REM-016b's two-domain labeled run).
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
        if is_labeled is None:
            il = torch.ones(len(Xt), dtype=torch.float32)
        else:
            il = torch.from_numpy(np.asarray(is_labeled, dtype=bool).astype(np.float32))

        ds = TensorDataset(Xt, yt, yd, sw, il)

        # REM-016b post-mortem fix: CIC dominates UNSW ~16:1, so a
        # discriminator that always predicts "CIC" already gets ~94%
        # accuracy by prior alone. Two complementary corrections:
        #   (1) WeightedRandomSampler -> roughly balanced 50/50
        #       CIC/UNSW per batch, so the discriminator can no longer
        #       win by guessing the majority and the threat head sees
        #       UNSW examples as often as CIC examples.
        #   (2) Inverse-frequency class weights on the domain CE loss
        #       so even residual imbalance does not let the discriminator
        #       "win for free".
        domain_counts = np.bincount(y_domain.astype(np.int64), minlength=n_domains).astype(np.float64)
        domain_counts = np.where(domain_counts == 0, 1.0, domain_counts)
        per_domain_w = (len(y_domain) / (n_domains * domain_counts)).astype(np.float32)
        per_sample_domain_w = per_domain_w[y_domain.astype(np.int64)]
        sampler = WeightedRandomSampler(
            weights=torch.from_numpy(per_sample_domain_w).double(),
            num_samples=len(y_domain),
            replacement=True,
        )
        domain_loss_weight = torch.from_numpy(per_domain_w).to(self.device)
        logger.info(
            "DANN domain-balanced sampling enabled. domain_counts=%s  "
            "per_domain_w=%s",
            domain_counts.astype(np.int64).tolist(),
            np.round(per_domain_w, 4).tolist(),
        )

        loader = DataLoader(
            ds, batch_size=batch_size, sampler=sampler,
            pin_memory=("cuda" in self.device),
            drop_last=False,
        )

        # Two optimizers (v3, GAN-style):
        #   * opt_dom updates only the domain head -- used for
        #     d_steps inner discriminator updates per outer step.
        #   * opt_main updates trunk + threat_head + domain_head
        #     jointly via gradient reversal -- the standard DANN step,
        #     plus an MMD penalty on the CIC vs UNSW trunk features.
        dom_params = list(self.model.domain_head.parameters())
        main_params = (
            list(self.model.trunk.parameters())
            + list(self.model.threat_head.parameters())
            + dom_params  # domain head also sees gradient-reversal pass
        )
        opt_dom = torch.optim.Adam(dom_params, lr=lr, weight_decay=weight_decay)
        opt_main = torch.optim.Adam(main_params, lr=lr, weight_decay=weight_decay)

        history: Dict[str, List[float]] = {
            "train_threat_loss": [],
            "train_domain_loss": [],
            "train_threat_acc": [],
            "train_domain_acc": [],
            "train_mmd": [],
            "lambda": [],
        }
        if X_val is not None and y_val is not None:
            history["val_acc"] = []

        total_steps = max(1, epochs * len(loader))
        step = 0
        logger.info(
            "DANN v3 training: epochs=%d batch_size=%d lambda_max=%.2f "
            "d_steps=%d mmd_weight=%.2f", epochs, batch_size,
            lambda_max, d_steps, mmd_weight,
        )

        for epoch in range(1, epochs + 1):
            self.model.train()
            running = {
                "thr": 0.0, "dom": 0.0, "mmd": 0.0,
                "thr_ok": 0, "dom_ok": 0, "n": 0, "thr_n": 0,
            }
            for X_b, y_b, d_b, w_b, il_b in loader:
                # DANN lambda schedule.
                p = step / total_steps
                lam = float(lambda_max * (2.0 / (1.0 + np.exp(-10.0 * p)) - 1.0))
                step += 1

                X_b = X_b.to(self.device, non_blocking=True)
                y_b = y_b.to(self.device, non_blocking=True)
                d_b = d_b.to(self.device, non_blocking=True)
                w_b = w_b.to(self.device, non_blocking=True)
                il_b = il_b.to(self.device, non_blocking=True)

                # ---- Discriminator-only updates (k = d_steps) ----------
                # Trunk frozen via .detach(); discriminator learns to
                # classify domains as well as it can on the *current*
                # trunk representation. Better discriminator -> stronger
                # gradient through reversal in the main step below.
                for _ in range(d_steps):
                    with torch.no_grad():
                        feat_det = self.model.trunk_forward(X_b)
                    dom_logits_d = self.model.domain_forward(feat_det)
                    loss_d = F.cross_entropy(
                        dom_logits_d, d_b, weight=domain_loss_weight
                    )
                    opt_dom.zero_grad(set_to_none=True)
                    loss_d.backward()
                    opt_dom.step()

                # ---- Main DANN update (trunk + threat + domain via reversal) ----
                opt_main.zero_grad(set_to_none=True)
                feat = self.model.trunk_forward(X_b)
                threat_logits = self.model.threat_forward(feat)
                domain_logits = self.model.domain_forward_reversed(feat, lam)

                ce_thr = F.cross_entropy(threat_logits, y_b, reduction="none")
                # REM-016c: mask threat loss on unlabeled rows (MAWI/GOLD).
                # Per-sample weight already incorporates class balancing;
                # multiply by labeled-mask and renormalise so the threat
                # gradient magnitude does not collapse when the batch is
                # mostly unlabeled.
                masked_w = w_b * il_b
                denom = masked_w.sum().clamp(min=1.0)
                loss_thr = (ce_thr * masked_w).sum() / denom
                loss_dom = F.cross_entropy(
                    domain_logits, d_b, weight=domain_loss_weight
                )

                # MK-MMD over all unordered pairs of domains (REM-016c).
                # REM-016b summed only the CIC↔UNSW pair; with 4 domains
                # we need every pair so the trunk is pulled toward a
                # joint invariant manifold, not a star pattern around CIC.
                loss_mmd = feat.new_zeros(())
                pair_count = 0
                for di in range(n_domains):
                    mi = d_b == di
                    if not mi.any():
                        continue
                    fi = feat[mi]
                    for dj in range(di + 1, n_domains):
                        mj = d_b == dj
                        if not mj.any():
                            continue
                        loss_mmd = loss_mmd + _multi_kernel_mmd2(fi, feat[mj])
                        pair_count += 1
                if pair_count > 0:
                    loss_mmd = loss_mmd / pair_count

                loss = loss_thr + loss_dom + mmd_weight * loss_mmd
                loss.backward()
                opt_main.step()

                with torch.no_grad():
                    bs = X_b.size(0)
                    running["thr"] += loss_thr.item() * bs
                    running["dom"] += loss_dom.item() * bs
                    running["mmd"] += float(loss_mmd.item()) * bs
                    # Threat-accuracy accounting only over labeled rows so
                    # MAWI/GOLD don't dilute the metric. Falls back to bs
                    # when there are no labeled rows in the batch (rare).
                    labeled_mask = il_b > 0.5
                    n_lab = int(labeled_mask.sum().item())
                    if n_lab > 0:
                        thr_pred = threat_logits.argmax(1)
                        running["thr_ok"] += int(
                            ((thr_pred == y_b) & labeled_mask).sum().item()
                        )
                        running["thr_n"] += n_lab
                    running["dom_ok"] += int((domain_logits.argmax(1) == d_b).sum().item())
                    running["n"] += bs

            n = max(1, running["n"])
            n_thr = max(1, running["thr_n"])
            history["train_threat_loss"].append(running["thr"] / n)
            history["train_domain_loss"].append(running["dom"] / n)
            history["train_threat_acc"].append(running["thr_ok"] / n_thr)
            history["train_domain_acc"].append(running["dom_ok"] / n)
            history["train_mmd"].append(running["mmd"] / n)
            history["lambda"].append(lam)

            msg = (
                f"epoch {epoch:>3}/{epochs}  lambda={lam:.3f}  "
                f"thr_loss={running['thr']/n:.4f} thr_acc={running['thr_ok']/n_thr:.4f}  "
                f"dom_loss={running['dom']/n:.4f} dom_acc={running['dom_ok']/n:.4f}  "
                f"mmd={running['mmd']/n:.4f}"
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

        # Persist v3 architecture so load() can rebuild even if defaults change.
        h1 = int(self.model.trunk[0].out_features)
        h2 = int(self.model.trunk[3].out_features)
        self.config = {
            "input_dim": NUM_FEATURES,
            "schema_version": SCHEMA_VERSION,
            "n_threats": n_threats,
            "n_domains": n_domains,
            "epochs": epochs,
            "batch_size": batch_size,
            "lr": lr,
            "weight_decay": weight_decay,
            "lambda_max": lambda_max,
            "d_steps": d_steps,
            "mmd_weight": mmd_weight,
            "hidden_trunk": [h1, h2],
            "final_domain_acc": final_dom_acc,
            "feature_names": list(FEATURE_NAMES),
            "has_unlabeled_domains": bool(
                is_labeled is not None
                and not bool(np.asarray(is_labeled, dtype=bool).all())
            ),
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
    def predict(self, X: np.ndarray) -> Dict:
        """Return an XGBoost-compatible prediction dict for a single sample.

        REM-016b accept-and-document: the runtime ``ModelManager`` expects
        ``threat_classifier.predict(X[1xD])`` to return a dict shaped like
        :meth:`backend.ml.threat_classifier.ThreatClassifier.predict` so
        the DANN can be a drop-in replacement on the production path.
        Use :meth:`predict_classes` for the bare ndarray of class IDs
        (e.g. for batch evaluation in scripts).
        """
        from datetime import datetime, timezone
        assert self.model is not None
        self.model.eval()
        Xt = torch.from_numpy(X.astype(np.float32)).to(self.device)
        logits, _ = self.model(Xt, lambda_=0.0)
        probs = F.softmax(logits, dim=1).cpu().numpy()

        predicted_class_id = int(probs[0].argmax())
        predicted_class_name = THREAT_CLASSES[predicted_class_id]
        confidence = float(probs[0, predicted_class_id])

        top_3_indices = np.argsort(-probs[0])[:3]
        top_3_classes = [
            {
                'class': THREAT_CLASSES[int(idx)],
                'probability': float(probs[0, int(idx)]),
            }
            for idx in top_3_indices
        ]
        class_probs = {
            THREAT_CLASSES[i]: float(probs[0, i])
            for i in range(len(THREAT_CLASSES))
        }
        return {
            'predicted_class': predicted_class_name,
            'class_id': predicted_class_id,
            'confidence': confidence,
            'class_probabilities': class_probs,
            'top_3_classes': top_3_classes,
            # DANN does not expose tree-style feature importances; the
            # explainability path (REM-009 / phase 3) handles attribution
            # via integrated gradients on the trunk separately.
            'top_features': [],
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'engine': 'dann',
        }

    @torch.no_grad()
    def predict_classes(self, X: np.ndarray) -> np.ndarray:
        """Batch class-id prediction (ndarray) for offline evaluation."""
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
        # weights_only=True (torch >=2.4): the checkpoint payload is just
        # a state_dict tensor map plus a small primitive-typed config dict,
        # so the safe-globals allowlist is sufficient. This also future-
        # proofs the load against torch 2.6 where weights_only=True becomes
        # the default and an unset call emits a UserWarning.
        ckpt = torch.load(path, map_location=self.device, weights_only=True)
        self.config = ckpt["config"]
        # Honour persisted architecture if present (v3+); otherwise
        # fall back to defaults (v1/v2 ckpts).
        kwargs = dict(
            input_dim=self.config["input_dim"],
            n_threats=self.config["n_threats"],
            n_domains=self.config["n_domains"],
        )
        if "hidden_trunk" in self.config and self.config["hidden_trunk"]:
            kwargs["hidden_trunk"] = tuple(self.config["hidden_trunk"])
        self.model = DANNClassifier(**kwargs).to(self.device)
        self.model.load_state_dict(ckpt["state_dict"])
        self.model.eval()
        logger.info("DANN classifier loaded from %s", path)
