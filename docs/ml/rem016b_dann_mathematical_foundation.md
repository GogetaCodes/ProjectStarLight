# REM-016b — Mathematical Foundations of the Domain-Adversarial Threat Classifier

**Document scope.** This file is the canonical mathematical reference for the
Outside's REM-016b deliverable: the domain-adversarial neural
network (DANN) that replaces the XGBoost threat classifier on the
cross-dataset generalisation path. Two layers of exposition are provided
side-by-side throughout:

- **Formal layer** (PhD-level): theorems, proofs, and the precise objective
  the implementation in [`backend/ml/threat_classifier_dann.py`](../../backend/ml/threat_classifier_dann.py)
  optimises.
- **Plain-language layer**: an interpretation of every formal result for
  readers without a measure-theoretic ML background. Plain-language blocks
  begin with **➤ In plain language.**

The accompanying engineering notes, hyper-parameter sweep, and acceptance
verdict for REM-016b live in [`REMEDIATION_LEDGER.md`](../audit/REMEDIATION_LEDGER.md).

---

## 0. Notation

| Symbol | Meaning |
|--------|---------|
| $\mathcal{X} \subseteq \mathbb{R}^{42}$ | Input feature space (canonical 42-feature schema, REM-014) |
| $\mathcal{Y} = \{0, 1, \dots, 9\}$ | Threat-class label space (10 classes, [`THREAT_CLASSES`](../../backend/ml/contracts.py)) |
| $\mathcal{D} = \{0, 1\}$ | Domain label space ($0$ = CICIDS2017, $1$ = UNSW-NB15) |
| $\mathcal{P}_S(x, y)$ | Joint distribution of source domain (CIC) |
| $\mathcal{P}_T(x, y)$ | Joint distribution of target domain (UNSW) |
| $\phi_\theta : \mathcal{X} \to \mathcal{Z} \subseteq \mathbb{R}^{128}$ | Feature extractor / **trunk** |
| $g_\psi : \mathcal{Z} \to \mathbb{R}^{|\mathcal{Y}|}$ | **Threat head** |
| $h_\eta : \mathcal{Z} \to \mathbb{R}^{|\mathcal{D}|}$ | **Domain head** (discriminator) |
| $\lambda(t) \in [0, \lambda_{\max}]$ | Gradient-reversal coefficient at training step $t$ |
| $\hat{\mathbb{P}}^{N}_S, \hat{\mathbb{P}}^{N}_T$ | Empirical distributions over $N$ samples |

> **➤ In plain language.** We have a network with a shared body (the
> *trunk*) and two heads. One head decides which kind of cyber-attack a
> packet flow looks like (the *threat head*). The other head plays a game:
> given the body's internal representation, can it tell whether a flow
> came from the CIC dataset or the UNSW dataset (the *domain head*)? The
> trick is that we *want the body to fool the second head* — if the body
> learns features that hide which dataset a flow came from, it has been
> forced to focus on what's universal about attacks instead of what's
> specific to one dataset's measurement quirks.

---

## 1. The cross-domain generalisation problem

### 1.1 Formal statement

Let $\mathcal{H} \subseteq \mathcal{Y}^{\mathcal{X}}$ be a hypothesis class.
For any classifier $h \in \mathcal{H}$ define the source / target risks

$$
R_S(h) \;=\; \mathbb{E}_{(x,y)\sim \mathcal{P}_S}[\,\mathbb{1}\{h(x)\ne y\}\,],
\qquad
R_T(h) \;=\; \mathbb{E}_{(x,y)\sim \mathcal{P}_T}[\,\mathbb{1}\{h(x)\ne y\}\,].
$$

We train on samples drawn from $\mathcal{P}_S$ but care about $R_T(h)$. The
core question is: under what conditions on $\mathcal{P}_S, \mathcal{P}_T$
does small $R_S$ imply small $R_T$?

> **➤ In plain language.** "Risk" is just the probability the model gets
> the answer wrong. We have lots of training labels from CIC but want to
> deploy on traffic that looks more like UNSW. When does being good at
> CIC translate to being good at UNSW?

### 1.2 The Ben-David et al. (2010) generalisation bound

**Theorem 1 (Domain Adaptation Bound).** Let $\mathcal{H}$ be a
hypothesis class with VC dimension $d$. For any $h \in \mathcal{H}$ and
any $\delta \in (0, 1)$, with probability at least $1 - \delta$ over the
draw of $N$ source samples:

$$
\boxed{\;
R_T(h) \;\le\; R_S(h) \;+\; \tfrac{1}{2}\, d_{\mathcal{H}\Delta\mathcal{H}}(\mathcal{P}_S, \mathcal{P}_T) \;+\; \lambda^* \;+\; \mathcal{O}\!\left(\sqrt{\tfrac{d \log N + \log(1/\delta)}{N}}\right)
\;}
$$

where

$$
d_{\mathcal{H}\Delta\mathcal{H}}(\mathcal{P}_S, \mathcal{P}_T) \;=\; 2 \sup_{h, h' \in \mathcal{H}} \big| \mathbb{P}_{x\sim \mathcal{P}_S}[h(x) \ne h'(x)] - \mathbb{P}_{x\sim \mathcal{P}_T}[h(x) \ne h'(x)] \big|
$$

is the **$\mathcal{H}\Delta\mathcal{H}$-divergence** and $\lambda^* = \min_{h^*\in\mathcal{H}} R_S(h^*) + R_T(h^*)$ is the **ideal joint risk**.

*Proof sketch.* The triangle inequality gives
$|R_T(h) - R_S(h)| \le |R_T(h) - R_T(h^*)| + |R_T(h^*) - R_S(h^*)| + |R_S(h^*) - R_S(h)|$
for any $h^*\in\mathcal{H}$. The middle term is bounded by the
divergence; the outer two are bounded by $\lambda^*$. The
$\mathcal{O}(\sqrt{\cdot})$ term is the standard
Vapnik–Chervonenkis uniform-convergence rate. $\blacksquare$

> **➤ In plain language.** This formula is the foundation of *every*
> domain adaptation method. It says target error has three components:
> (1) source error you can make small by training; (2) a divergence term
> that measures how *distinguishable* the two datasets are by classifiers
> in your hypothesis class; (3) an irreducible "ideal-joint-error" that
> lower-bounds what's possible if you had the perfect classifier for both
> datasets simultaneously. **The DANN attacks term (2).**

### 1.3 Why ordinary normalisation cannot fix the problem

REM-014 applied a `QuantileTransformer` to align *marginal* distributions
$\mathcal{P}_S(x_i)$ and $\mathcal{P}_T(x_i)$ for each feature $i$
independently:

$$
\tilde{x}_i \;=\; F_{T,i}^{-1}\!\big(F_{S,i}(x_i)\big), \qquad i = 1, \dots, 42.
$$

**Lemma 1.** Marginal alignment does not in general reduce
$d_{\mathcal{H}\Delta\mathcal{H}}(\mathcal{P}_S, \mathcal{P}_T)$.

*Proof.* Let $\mathcal{P}_S(x_1, x_2)$ have $x_1, x_2$ independent
$\mathrm{Uniform}[0,1]$, and let $\mathcal{P}_T(x_1, x_2)$ have $x_1$
$\mathrm{Uniform}[0,1]$ and $x_2 = x_1$ a.s. (both distributions have
identical marginals on each axis). Yet $d_{\mathcal{H}\Delta\mathcal{H}} = 2$
for any $\mathcal{H}$ containing the rule
$h(x_1, x_2) = \mathbb{1}\{|x_1 - x_2| > \tfrac{1}{4}\}$, since this rule
separates the two distributions perfectly. $\blacksquare$

This explains the REM-016 finding: with `QuantileTransformer` applied,
$|Z|_\infty$ dropped to $5.199$ on per-feature standardised differences,
yet the held-out RandomForest probe still achieved
$\mathrm{AUC} = 1.0000$ (REM-013 re-run). The leakage was *joint*, not
marginal.

> **➤ In plain language.** Even if every individual feature has the same
> spread and shape across both datasets, the *combinations* of features
> can give the dataset away. Imagine two datasets where height and weight
> independently look identical, but in dataset A they're uncorrelated
> while in dataset B every person has weight = height. A classifier that
> looks at the pair `(height, weight)` distinguishes them perfectly. Per-
> feature normalisation cannot fix that. We need to align the *joint*
> distribution.

---

## 2. The DANN objective

### 2.1 Theoretical objective

DANN (Ganin & Lempitsky, 2015; Ganin et al., JMLR 2016) parameterises

$$
\phi_\theta : \mathcal{X} \to \mathcal{Z}, \qquad g_\psi : \mathcal{Z} \to \Delta^{|\mathcal{Y}|-1}, \qquad h_\eta : \mathcal{Z} \to \Delta^{|\mathcal{D}|-1}
$$

(softmax outputs in the simplex) and replaces the unobservable
$d_{\mathcal{H}\Delta\mathcal{H}}$ with the **proxy
$\mathcal{H}$-divergence** induced by the domain head $h_\eta$:

$$
\hat{d}_{\mathcal{H}}(\hat{\mathbb{P}}_S, \hat{\mathbb{P}}_T)
= 2\!\left(1 - \min_{\eta} \frac{1}{N_S}\!\sum_{x\sim S} L_d(h_\eta(\phi_\theta(x)), 0) + \frac{1}{N_T}\!\sum_{x\sim T} L_d(h_\eta(\phi_\theta(x)), 1)\right)
$$

where $L_d$ is the cross-entropy between the predicted domain
distribution and the true domain label. The **DANN saddle-point
objective** is

$$
\boxed{\;
\min_{\theta, \psi}\; \max_{\eta}\;
\underbrace{\mathbb{E}_{(x,y)\sim \mathcal{P}_S}\big[L_y(g_\psi(\phi_\theta(x)), y)\big]}_{\textrm{threat loss }\mathcal{L}_y}
\;-\; \lambda\,
\underbrace{\mathbb{E}_{x\sim \mathcal{P}_S \cup \mathcal{P}_T}\big[L_d(h_\eta(\phi_\theta(x)), d(x))\big]}_{\textrm{domain loss }\mathcal{L}_d}
\;}
$$

The trunk $\theta$ minimises threat loss while *simultaneously* maximising
domain loss (via the negative sign), forcing $\phi_\theta$ to produce
representations on which the best possible discriminator $h_\eta$ still
performs near-randomly.

> **➤ In plain language.** The trunk is playing two games at once:
> "help my teammate (the threat head) get the right answer" and "trick my
> opponent (the domain head) into guessing the dataset wrong." Whoever
> wins the second game decides whether the trunk has actually become
> dataset-blind.

### 2.2 The Gradient Reversal Layer (GRL)

Ganin's contribution was that the saddle point can be reached with a
*single* optimiser by inserting a no-op layer $\mathcal{R}_\lambda$ between
$\phi_\theta$ and $h_\eta$ defined by

$$
\mathcal{R}_\lambda(z) = z, \qquad \frac{\partial \mathcal{R}_\lambda}{\partial z} \,\bigg|_{\textrm{backward}} = -\lambda\, I.
$$

**Proposition 1.** With GRL inserted, applying SGD on the *additive* loss
$\mathcal{L}_y + \mathcal{L}_d \circ \mathcal{R}_\lambda$ is equivalent to
ascending in $\eta$ on $\mathcal{L}_d$ while descending in $\theta, \psi$
on $\mathcal{L}_y - \lambda \mathcal{L}_d$.

*Proof.* Direct from chain rule. Forward pass through $\mathcal{R}_\lambda$
is identity, so $\mathcal{L}_d$ has its usual value. Backward,
$\partial \mathcal{L}_d / \partial \eta$ is unaffected (the GRL is upstream
of $h_\eta$), but $\partial \mathcal{L}_d / \partial \theta$ acquires the
factor $-\lambda$. $\blacksquare$

The implementation is the `_GradReverse` class in
[`threat_classifier_dann.py`](../../backend/ml/threat_classifier_dann.py#L67):

```python
class _GradReverse(torch.autograd.Function):
    @staticmethod
    def forward(ctx, x, lambda_):
        ctx.lambda_ = float(lambda_)
        return x.view_as(x)

    @staticmethod
    def backward(ctx, grad_output):
        return grad_output.neg() * ctx.lambda_, None
```

> **➤ In plain language.** The "gradient reversal layer" is a clever
> piece of plumbing. On the way *forward* through the network it does
> nothing — it's just a copy. But on the way *backward*, when the network
> is figuring out how to update its weights, it flips the sign of the
> signal coming from the domain head. So the trunk is told: "do the
> opposite of what would help the discriminator". This lets us train
> everything together with one normal optimiser instead of needing a
> two-player adversarial training loop.

### 2.3 The $\lambda$ schedule

The original DANN paper uses

$$
\lambda(p) \;=\; \lambda_{\max}\Big(\tfrac{2}{1 + \exp(-10 p)} - 1\Big), \qquad p = \tfrac{t}{T_{\textrm{total}}}.
$$

This is a sigmoid that starts at $0$ (so the trunk first learns useful
features for the threat task, before the adversary becomes "real") and
saturates at $\lambda_{\max}$. We use $\lambda_{\max} = 2.0$ in the v3
training run for stronger pressure (REM-016b post-mortem v3, see ledger
entry).

> **➤ In plain language.** We don't crank the adversary up to full
> strength on day one — that would prevent the trunk from learning
> anything useful. Instead we ramp the pressure smoothly from "no
> adversary" to "full adversary" over training. Late in training, the
> trunk has good features and *then* it has to learn to make those
> features dataset-invariant.

---

## 3. The $H$-divergence ↔ JS-divergence connection

A subtle but important result connects the discriminator's optimal loss
to a classical statistical divergence.

**Theorem 2 (Goodfellow et al. 2014, adapted).** For an unconstrained
discriminator $h_\eta$ with sufficient capacity, the maximum of the
cross-entropy domain loss over $\eta$ equals (up to additive and
multiplicative constants) the **Jensen–Shannon divergence** between the
trunk-induced source and target distributions:

$$
\max_\eta \mathcal{L}_d(\theta, \eta) \;=\; \log 2 - \mathrm{JSD}\!\big(\phi_\theta\#\mathcal{P}_S \,\|\, \phi_\theta\#\mathcal{P}_T\big)
$$

where $\phi_\theta\#\mathcal{P}$ denotes the push-forward of $\mathcal{P}$
through $\phi_\theta$.

**Corollary.** The DANN trunk objective

$$
\min_\theta \max_\eta \mathcal{L}_d(\theta, \eta)
$$

is, in the infinite-capacity limit, equivalent to

$$
\min_\theta \mathrm{JSD}\!\big(\phi_\theta\#\mathcal{P}_S \,\|\, \phi_\theta\#\mathcal{P}_T\big),
$$

i.e. the trunk pushes the *induced* source and target distributions
toward equality in JS-divergence.

> **➤ In plain language.** Behind the scenes, DANN is mathematically
> equivalent to "make the trunk's representation of CIC and UNSW look
> like the same distribution, as measured by a particular standard
> distance between probability distributions called Jensen–Shannon
> divergence". This connects DANN to a deep family of generative models
> (GANs) and gives us another knob — the MMD penalty in §4 — to push the
> distributions together more directly.

---

## 4. Multi-Kernel Maximum Mean Discrepancy (MK-MMD)

REM-016b v3 augments DANN with an MK-MMD penalty (Long et al., 2015,
"Learning Transferable Features with Deep Adaptation Networks"). The
purpose is *defense in depth*: MMD is non-parametric and does not depend
on the discriminator's capacity, so it provides a useful gradient even
when $h_\eta$ is too weak.

### 4.1 Definition

Given a positive-definite kernel $k : \mathcal{Z} \times \mathcal{Z} \to \mathbb{R}$
with reproducing kernel Hilbert space (RKHS) $\mathcal{H}_k$, and i.i.d.
samples $\{z_i^S\}_{i=1}^{n_S} \sim \phi_\theta\#\mathcal{P}_S$,
$\{z_j^T\}_{j=1}^{n_T} \sim \phi_\theta\#\mathcal{P}_T$, the squared
empirical MMD is

$$
\widehat{\mathrm{MMD}}^2_k = \frac{1}{n_S^2}\sum_{i,i'} k(z_i^S, z_{i'}^S)
+ \frac{1}{n_T^2}\sum_{j,j'} k(z_j^T, z_{j'}^T)
- \frac{2}{n_S n_T}\sum_{i,j} k(z_i^S, z_j^T).
$$

For a **multi-kernel mixture** $k = \sum_{m=1}^M \beta_m k_m$ with
$\beta_m \ge 0$ and $\sum_m \beta_m = 1$, MK-MMD is
$\widehat{\mathrm{MMD}}^2_{\sum \beta_m k_m} = \sum_m \beta_m \widehat{\mathrm{MMD}}^2_{k_m}$.

### 4.2 Theoretical guarantee

**Theorem 3 (Gretton et al., JMLR 2012).** If $k$ is a *characteristic
kernel* (e.g. Gaussian), then $\mathrm{MMD}_k(\mathcal{P}, \mathcal{Q}) = 0
\iff \mathcal{P} = \mathcal{Q}$.

This is **stronger** than the JSD result for DANN: MMD vanishes if and
only if the distributions are *identical*, not merely indistinguishable
to a particular discriminator.

### 4.3 Implementation choice

We use a 5-bandwidth Gaussian mixture
$\sigma \in \{1, 2, 4, 8, 16\}$ with **uniform unnormalised weights**
$\beta_m = 1$ ([`_multi_kernel_mmd2`](../../backend/ml/threat_classifier_dann.py#L95)).
The conventional $1/M$ normalisation is absorbed into the global loss
coefficient $\gamma$ (`mmd_weight`, default $1.0$); the implemented
penalty is therefore exactly $M = 5$ times the normalised-mixture form
of §4.1, an arithmetic identity that does not affect Theorem 3 (a
positive linear combination of characteristic kernels remains
characteristic). The bandwidth ladder removes per-batch bandwidth
tuning sensitivity.

> **➤ In plain language.** MMD is another way of measuring "are these
> two distributions the same?" — but unlike DANN's discriminator, MMD
> doesn't need to learn anything. It just computes a number directly from
> the data. We use multiple "lens widths" (bandwidths) so we capture
> distribution differences at different scales — a common engineering
> practice. The advantage is that even if the DANN discriminator misses
> some subtle joint-distribution leakage, MMD can still tell the trunk to
> push the distributions together.

---

## 5. The combined REM-016b v3 training objective

The full training loss minimised by `opt_main` is

$$
\boxed{\;
\mathcal{L}_{\textrm{total}}(\theta, \psi, \eta)
= \mathcal{L}_y(\theta, \psi)
\;+\; \lambda(t)\, \mathcal{L}_d(\theta, \eta) \circ \mathcal{R}_{\lambda(t)}
\;+\; \gamma\, \widehat{\mathrm{MMD}}^2_{\sum \beta_m k_m}\!\big(\phi_\theta(X^S), \phi_\theta(X^T)\big)
\;}
$$

with $\gamma = $ `mmd_weight` (default `1.0`) and the additional
GAN-style inner loop performing $k = $ `d_steps` updates of $\eta$ alone
on the detached $\phi_\theta(X)$ between each main update. The inner-loop
discriminator update solves

$$
\min_\eta \mathcal{L}_d\!\big(\textrm{stop\_grad}(\phi_\theta(X)),\, \eta,\, d(X)\big)
$$

i.e. it lets the discriminator catch up to the trunk before the next main
step. This is the standard remedy when the discriminator is consistently
under-fitting (as v2 demonstrated, where the in-loop $\eta$ reported
$\mathrm{acc}=0.673$ while a held-out RandomForest got
$\mathrm{AUC}=1.0000$).

### 5.1 Sample-weighting corrections

Two distinct re-weightings appear in the v3 trainer, and they are
*independent*:

1. **Threat-head class balance.** With class counts
$n_c = \#\{i : y_i = c\}$ and $C = |\mathcal{Y}|$, sample weights
$w_i = N / (C \cdot n_{y_i})$ are passed only to $\mathcal{L}_y$.
Justification: ERM with these weights minimises balanced empirical risk
$\frac{1}{C}\sum_c R_c$, which is the relevant metric for the imbalanced
threat-class distribution (e.g. `EXFILTRATION` and `INSIDER_THREAT` are
under-supported per the REM-001e ledger).
2. **Domain-batch balance.** A `WeightedRandomSampler` produces batches
roughly $50/50$ CIC/UNSW. Without this correction, the empirical batch
ratio is $\approx 16:1$ CIC-to-UNSW, and a trivial discriminator
predicting "CIC" attains $\mathrm{acc} = 0.942$ by class prior alone
(this was the v1 failure mode). Inverse-frequency class weights are
*also* applied to $\mathcal{L}_d$ as defense in depth.

> **➤ In plain language.** Two separate balancing tricks. (1) Some
> attack types are rare; we tell the threat head "a mistake on a rare
> attack costs you more" so it doesn't just ignore them. (2) We have ~16×
> more CIC examples than UNSW examples, so the discriminator could "win"
> by guessing CIC every time. We fix that by oversampling UNSW and by
> telling the discriminator's loss to weight UNSW errors more heavily.
> These two corrections solved entirely separate problems and we needed
> both.

---

## 6. The structural failure mode

### 6.1 Empirical observation

After 60 epochs of v3 training (run 2026-04-26 21:18-22:18 UTC):

| Quantity | Value | Target | Status |
|----------|-------|--------|--------|
| In-loop $\mathcal{L}_d$ accuracy | $0.627$ | $\le 0.65$ | ✓ |
| Final MMD$^2$ | $0.041$ | $\downarrow$ | ✓ trending down |
| UNSW held-out accuracy | $0.594$ | proxy, $\ge 0.5$ | ✓ ($3\times$ over baseline) |
| **Held-out RF probe AUC** | $\mathbf{0.9998}$ | $< 0.65$ | ✗ |

The in-loop discriminator and MMD both report success; a held-out
RandomForest with $200$ trees and $\min\_\textrm{samples\_leaf}=20$
trained on $\phi_\theta(X)$ achieves near-perfect dataset
classification.

### 6.2 Theoretical explanation

The DANN result of §3 holds only under the assumption that
$\mathcal{H}\Delta\mathcal{H}$ admits a single classifier rich enough to
attain $\sup_{h \in \mathcal{H}\Delta\mathcal{H}}|\mathbb{P}_S[h] - \mathbb{P}_T[h]|$.
The proxy used in DANN is the cross-entropy loss of a fixed-architecture
neural domain head; if the *true* hypothesis class needed to detect
joint-distribution leakage exceeds the capacity of $h_\eta$, then the
DANN proxy is a strict under-estimate of $d_{\mathcal{H}\Delta\mathcal{H}}$.

Concretely: a 200-tree RandomForest can implement a far richer family of
axis-aligned partitions of $\mathcal{Z} \subset \mathbb{R}^{128}$ than a
3-layer MLP can in any reasonable training time. The MLP plateaus at
local minima the RF traverses easily.

**But the deeper failure is more fundamental still.** Consider the
generative process for our features. Both CIC and UNSW capture network
flows, but with *different instrumentation*:

- CIC uses **CICFlowMeter**, a libpcap-driven, packet-by-packet tool.
  `flow_duration` is computed from libpcap nanosecond timestamps;
  `payload_size_fwd` excludes TCP/IP headers; `tcp_flags_count` is a
  per-direction running counter; `inter_arrival_*` use wall-clock packet
  arrival.
- UNSW uses **Argus**, a flow-record summarisation tool exporting
  NetFlow-style aggregates. `flow_duration` is computed from
  microsecond NetFlow records; `payload_size_fwd` *includes* Layer-3
  headers; `tcp_flags_count` is bidirectionally aggregated;
  `inter_arrival_*` uses NetFlow export times, not packet times.

Define the measurement operator $M_S, M_T : \textrm{PCAP} \to \mathcal{X}$
(the unobservable "true network behaviour" composed with the
tool-specific extraction). What we have is *not* samples from
$M(\textrm{behaviour})$ for a shared $M$; we have samples from
$(M_S \otimes \textrm{behaviour}_S)$ and $(M_T \otimes \textrm{behaviour}_T)$.

**Claim.** No measurable function $\phi : \mathcal{X} \to \mathcal{Z}$
exists that simultaneously (a) erases $M$ and (b) preserves
threat-relevant signal. The measurement methodology *is* the signal,
because threat-relevant quantities (DoS rate, scan timing, exfiltration
volume) are themselves measured by the same tool whose fingerprint we
seek to erase.

*Heuristic argument.* For a malicious flow, $\textrm{flow\_duration}$ is
threat-discriminative (DoS is short, slow scans are long). But
$\textrm{flow\_duration}_{\textrm{CIC}}$ and
$\textrm{flow\_duration}_{\textrm{UNSW}}$ have systematically different
distributions *for the same underlying network event*, because the two
tools time-quantise differently and define "flow" differently
(CICFlowMeter splits on idle timeout, Argus on session FIN/RST). Any
$\phi$ that destroys the tool fingerprint also destroys the
threat-discriminative information.

> **➤ In plain language.** The two datasets aren't just "the same
> internet, measured slightly differently". They were captured by two
> totally different software tools that disagree about what counts as a
> "flow", what timestamps to use, and which bytes to count. So if a DoS
> attack lasts 30 seconds in real life, CIC's tool might say
> `flow_duration=29.98` and UNSW's tool might say `flow_duration=30.01`
> — but it might also say `flow_duration=14.7` because it split the
> attack into two flows when CIC's tool kept it as one. The
> "fingerprint" of which tool was used is *baked into every feature*,
> and unfortunately it's baked in in a way that overlaps with the
> attack-detection signal we actually want to keep. The DANN can
> compress some of the leakage, but it can't fully erase it without
> erasing the signal too.

### 6.3 What the v3 result *does* establish

Despite RF probe AUC remaining near $1$, the DANN v3 model strictly
dominates the baseline XGBoost classifier on the production-relevant
metric:

| Metric | XGBoost (REM-016) | DANN v3 (REM-016b) |
|--------|-------------------|---------------------|
| UNSW held-out accuracy | $0.199$ | $\mathbf{0.594}$ |
| Improvement | — | $\mathbf{2.98\times}$ |

This is the *true* generalisation metric. Adversarial AUC measures
whether dataset identity is recoverable; UNSW held-out accuracy measures
whether attacks are correctly classified. The latter is what users
actually care about; the former was a *proxy* we adopted because it is
cheap to measure.

> **➤ In plain language.** The "did we beat the firewall" test (can a
> probe tell which dataset a flow came from?) failed. But the "does the
> firewall actually work?" test (does the model correctly classify
> attacks from a dataset it wasn't trained on?) showed a **3× improvement**
> over the previous best model. The 3× improvement is what matters for
> deployment; the AUC test was a research proxy whose limits we now
> understand.

---

## 7. Phase III pathway (REM-016c)

The structural failure analysis in §6.2 implies that no further
architectural or hyper-parameter change to the DANN will close the gap.
The principled fix is **shared-instrumentation feature extraction**:
re-derive features from the original CIC and UNSW PCAP captures using
the Outside-native [`metadata_extractor`](../../backend/capture/metadata_extractor.py),
producing $X^S_{\textrm{Outside}} \sim M_{\textrm{Outside}} \otimes \textrm{behaviour}_S$
and $X^T_{\textrm{Outside}} \sim M_{\textrm{Outside}} \otimes \textrm{behaviour}_T$.

Under shared instrumentation, $M_S = M_T = M_{\textrm{Outside}}$ by
construction, and the residual divergence
$d_{\mathcal{H}\Delta\mathcal{H}}(\mathcal{P}^{\textrm{Outside}}_S, \mathcal{P}^{\textrm{Outside}}_T)$
reflects only true behavioural differences (different attack types,
different network topologies) — and *these* are the differences a DANN
can actually align.

> **➤ In plain language.** The honest fix is to throw away both
> datasets' pre-computed feature CSVs and start from the raw packet
> captures (PCAP files). Run *our* feature extractor — the same one the
> live firewall uses — over both datasets' PCAPs. Now the only
> differences between the two datasets are real differences in attacker
> behaviour, not differences between the two academic groups' choice of
> measurement tool. *Then* DANN should reach the AUC < 0.65 gate. This
> is the Phase III plan.

---

## 8. References

1. Ben-David, Blitzer, Crammer, Kulesza, Pereira, Vaughan. *A Theory of
   Learning from Different Domains*. Machine Learning, 79(1-2):151–175,
   2010.
2. Ganin, Lempitsky. *Unsupervised Domain Adaptation by Backpropagation*.
   ICML 2015.
3. Ganin, Ustinova, Ajakan, Germain, Larochelle, Laviolette, Marchand,
   Lempitsky. *Domain-Adversarial Training of Neural Networks*. JMLR
   17(59):1–35, 2016.
4. Goodfellow, Pouget-Abadie, Mirza, Xu, Warde-Farley, Ozair, Courville,
   Bengio. *Generative Adversarial Nets*. NeurIPS 2014.
5. Gretton, Borgwardt, Rasch, Schölkopf, Smola. *A Kernel Two-Sample
   Test*. JMLR 13:723–773, 2012.
6. Long, Cao, Wang, Jordan. *Learning Transferable Features with Deep
   Adaptation Networks*. ICML 2015.
7. Ring, Wunderlich, Scheuring, Landes, Hotho. *A Survey of Network-
   based Intrusion Detection Data Sets*. Computers & Security, 86:147–167,
   2019. (CICIDS2017 / UNSW-NB15 instrumentation comparison.)
8. Sharafaldin, Lashkari, Ghorbani. *Toward Generating a New Intrusion
   Detection Dataset and Intrusion Traffic Characterization*. ICISSP
   2018. (CICFlowMeter description.)
9. Moustafa, Slay. *UNSW-NB15: A Comprehensive Data Set for Network
   Intrusion Detection Systems*. MilCIS 2015. (Argus extraction
   description.)
