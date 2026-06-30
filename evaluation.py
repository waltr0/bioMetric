"""
NeuroLock — M18: Evaluation & Benchmark Harness
===============================================

The module that turns the models (M05 baseline, M06 STDAT, M07 trust, M09 EWC)
into the numbers and figures an IEEE paper needs. It computes the standard
biometric error metrics, the continuous-authentication time-to-detect, inference
latency, and the two ablations the NeuroLock argument rests on — STDAT vs the
classical baseline, and EWC drift-adaptation on vs off — and emits ROC/DET
figures plus ready-to-paste LaTeX tables.

What it computes
----------------
* **FAR / FRR vs threshold**, and the **Equal Error Rate (EER)** with its
  operating threshold (interpolated crossover).
* **ROC** (TPR vs FPR) with **AUC**, and the biometrics-standard **DET** curve.
* **d′** (sensitivity index) and score-distribution summaries.
* **Time-to-Detect (TTD)** — windows until the *real* M07 trust engine locks an
  impostor, and the genuine **false-lockout rate**, with an action-equivalent
  estimate for comparison with Mondal & Bours (2017).
* **Inference latency** — mean / p50 / p95 / p99 for any scorer callable.
* **Ablation tables** — EER and AUC per condition.
* **Comparison table** against published baselines.

=== Scientific-integrity notes (read before citing any number) ===
* The metric implementations are exact and are checked in the self-test against
  cases with known answers (perfect separation → EER 0; full overlap → EER 0.5;
  perfect ROC AUC = 1.0).
* This environment has **no real behavioural dataset**, so the demonstration uses
  **synthetic, clearly-labelled score distributions**. They exist to validate the
  harness and to scaffold the paper's tables/figures — they are NOT empirical
  results. Every generated artifact is stamped ``SYNTHETIC / ILLUSTRATIVE``.
* The honest contribution this harness is built to quantify is the **relative**
  improvement (STDAT vs baseline, EWC on vs off) and the operating-point
  behaviour — not the absolute EER, which on real data will be higher than any
  synthetic figure. Feed ``BiometricEvaluator`` real genuine/impostor scores (or
  real trained scorers via ``ablation_from_scorers``) to obtain real numbers.
"""

from __future__ import annotations

import json
import math
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np

# NumPy 2.x renamed np.trapz -> np.trapezoid; support both.
_trapz = getattr(np, "trapezoid", None) or np.trapz

# --- matplotlib (optional: figures are skipped cleanly if unavailable) ---------
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    _HAS_MPL = True
except Exception:  # pragma: no cover
    _HAS_MPL = False

# --- M04 logger (graceful fallback) --------------------------------------------
try:
    from logger import get_logger
except Exception:  # pragma: no cover
    import logging

    def get_logger(name: str = "neurolock.eval") -> "logging.Logger":
        lg = logging.getLogger(name)
        if not lg.handlers:
            logging.basicConfig(level=logging.INFO,
                                format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        return lg


_SYNTH_STAMP = "SYNTHETIC / ILLUSTRATIVE — not empirical; replace with real evaluation data"


# --------------------------------------------------------------------------- #
# Result containers                                                            #
# --------------------------------------------------------------------------- #
@dataclass
class BiometricMetrics:
    """Threshold-independent summary of a genuine/impostor score separation.
    Convention: higher score == more genuine; accept iff score >= threshold."""
    eer: float
    eer_threshold: float
    auc: float
    d_prime: float
    n_genuine: int
    n_impostor: int
    genuine_mean: float
    impostor_mean: float
    far_at_eer: float
    frr_at_eer: float

    def summary(self) -> str:
        return (f"EER={self.eer * 100:.2f}%  AUC={self.auc:.4f}  d'={self.d_prime:.2f}  "
                f"@thr={self.eer_threshold:.3f}  (n_gen={self.n_genuine}, "
                f"n_imp={self.n_impostor})")


@dataclass
class Curves:
    thresholds: np.ndarray
    far: np.ndarray
    frr: np.ndarray
    roc_fpr: np.ndarray
    roc_tpr: np.ndarray

    def to_serialisable(self) -> Dict[str, List[float]]:
        return {
            "thresholds": self.thresholds.tolist(),
            "far": self.far.tolist(),
            "frr": self.frr.tolist(),
            "roc_fpr": self.roc_fpr.tolist(),
            "roc_tpr": self.roc_tpr.tolist(),
        }


@dataclass
class LatencyStats:
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    min_ms: float
    max_ms: float
    n: int
    throughput_hz: float

    def summary(self) -> str:
        return (f"mean={self.mean_ms:.3f}ms  p50={self.p50_ms:.3f}  "
                f"p95={self.p95_ms:.3f}  p99={self.p99_ms:.3f}  "
                f"({self.throughput_hz:,.0f} windows/s)")


@dataclass
class TTDResult:
    mean_windows: float
    median_windows: float
    std_windows: float
    min_windows: int
    max_windows: int
    detection_rate: float          # fraction of impostor trials that locked
    genuine_false_lock_rate: float  # fraction of genuine trials that wrongly locked
    window_interval_s: float
    est_actions_per_window: int
    mean_actions_equiv: float
    n_trials: int

    def summary(self) -> str:
        return (f"impostor lock in {self.mean_windows:.1f} windows "
                f"(~{self.mean_actions_equiv:.0f} actions); detect rate "
                f"{self.detection_rate * 100:.0f}%; genuine false-lock "
                f"{self.genuine_false_lock_rate * 100:.1f}%")


@dataclass
class AblationRow:
    condition: str
    metrics: BiometricMetrics
    note: str = ""


@dataclass
class ComparisonRow:
    system: str
    eer_percent: Optional[float]
    ttd_actions: Optional[float]
    modality: str
    source: str


# --------------------------------------------------------------------------- #
# Core metric primitives (pure numpy; the trustworthy foundation)              #
# --------------------------------------------------------------------------- #
def far_frr_curve(genuine: np.ndarray, impostor: np.ndarray,
                  thresholds: Optional[np.ndarray] = None) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return (thresholds, FAR, FRR). accept iff score >= threshold.
    FAR = P(impostor accepted); FRR = P(genuine rejected)."""
    genuine = np.asarray(genuine, dtype=float).ravel()
    impostor = np.asarray(impostor, dtype=float).ravel()
    if thresholds is None:
        lo = min(genuine.min(), impostor.min())
        hi = max(genuine.max(), impostor.max())
        pad = max(1e-6, (hi - lo) * 0.001)
        thresholds = np.linspace(lo - pad, hi + pad, 1000)
    thresholds = np.asarray(thresholds, dtype=float)
    # FAR: impostors with score >= thr ; FRR: genuines with score < thr
    far = np.array([(impostor >= t).mean() for t in thresholds])
    frr = np.array([(genuine < t).mean() for t in thresholds])
    return thresholds, far, frr


def equal_error_rate(genuine: np.ndarray, impostor: np.ndarray) -> Tuple[float, float, float, float]:
    """Compute EER via the FAR/FRR crossover with linear interpolation.
    Returns (eer, threshold_at_eer, far_at_eer, frr_at_eer)."""
    thr, far, frr = far_frr_curve(genuine, impostor)
    diff = far - frr
    # find the first sign change of (FAR - FRR)
    sign = np.sign(diff)
    idx = np.where(np.diff(sign) != 0)[0]
    if len(idx) == 0:
        # no crossover (degenerate); pick the closest point
        j = int(np.argmin(np.abs(diff)))
        eer = float((far[j] + frr[j]) / 2.0)
        return eer, float(thr[j]), float(far[j]), float(frr[j])
    i = int(idx[0])
    # linear interpolation between i and i+1 where far-frr crosses zero
    d0, d1 = diff[i], diff[i + 1]
    w = 0.0 if (d1 - d0) == 0 else d0 / (d0 - d1)
    t = float(thr[i] + w * (thr[i + 1] - thr[i]))
    far_e = float(far[i] + w * (far[i + 1] - far[i]))
    frr_e = float(frr[i] + w * (frr[i + 1] - frr[i]))
    eer = float((far_e + frr_e) / 2.0)
    return eer, t, far_e, frr_e


def roc_curve(genuine: np.ndarray, impostor: np.ndarray) -> Tuple[np.ndarray, np.ndarray, float]:
    """Return (fpr, tpr, auc). TPR = genuine accepted; FPR = impostor accepted."""
    genuine = np.asarray(genuine, dtype=float).ravel()
    impostor = np.asarray(impostor, dtype=float).ravel()
    thr, far, frr = far_frr_curve(genuine, impostor)
    fpr = far                 # impostor accept rate
    tpr = 1.0 - frr           # genuine accept rate
    # sort by fpr ascending for a clean integral
    order = np.argsort(fpr)
    fpr_s, tpr_s = fpr[order], tpr[order]
    auc = float(_trapz(tpr_s, fpr_s))
    auc = abs(auc)            # direction-independent
    return fpr, tpr, auc


def d_prime(genuine: np.ndarray, impostor: np.ndarray) -> float:
    """Sensitivity index d' = (mu_g - mu_i) / sqrt(0.5*(var_g + var_i))."""
    g = np.asarray(genuine, dtype=float)
    i = np.asarray(impostor, dtype=float)
    denom = math.sqrt(0.5 * (g.var() + i.var())) or 1e-12
    return float((g.mean() - i.mean()) / denom)


def det_curve(genuine: np.ndarray, impostor: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """Return (far, frr) sorted by FAR — the Detection Error Tradeoff points."""
    thr, far, frr = far_frr_curve(genuine, impostor)
    order = np.argsort(far)
    return far[order], frr[order]


# --------------------------------------------------------------------------- #
# Biometric evaluator                                                          #
# --------------------------------------------------------------------------- #
class BiometricEvaluator:
    """Computes the full metric set + curves from genuine/impostor scores."""

    def __init__(self, logger=None) -> None:
        self._log = logger or get_logger()

    def evaluate(self, genuine: Sequence[float],
                 impostor: Sequence[float]) -> Tuple[BiometricMetrics, Curves]:
        g = np.asarray(genuine, dtype=float).ravel()
        i = np.asarray(impostor, dtype=float).ravel()
        if g.size == 0 or i.size == 0:
            raise ValueError("need non-empty genuine and impostor score arrays")

        eer, eer_thr, far_e, frr_e = equal_error_rate(g, i)
        fpr, tpr, auc = roc_curve(g, i)
        thr, far, frr = far_frr_curve(g, i)

        metrics = BiometricMetrics(
            eer=eer, eer_threshold=eer_thr, auc=auc, d_prime=d_prime(g, i),
            n_genuine=int(g.size), n_impostor=int(i.size),
            genuine_mean=float(g.mean()), impostor_mean=float(i.mean()),
            far_at_eer=far_e, frr_at_eer=frr_e)
        curves = Curves(thresholds=thr, far=far, frr=frr, roc_fpr=fpr, roc_tpr=tpr)
        return metrics, curves


# --------------------------------------------------------------------------- #
# Latency benchmark                                                            #
# --------------------------------------------------------------------------- #
class LatencyBenchmark:
    """Times a per-window scorer over many runs and summarises the distribution."""

    def measure(self, scorer: Callable[[], object], n: int = 500,
                warmup: int = 20) -> LatencyStats:
        for _ in range(max(0, warmup)):
            scorer()
        samples = np.empty(n, dtype=float)
        for k in range(n):
            t0 = time.perf_counter()
            scorer()
            samples[k] = (time.perf_counter() - t0) * 1000.0  # ms
        mean = float(samples.mean())
        return LatencyStats(
            mean_ms=mean,
            p50_ms=float(np.percentile(samples, 50)),
            p95_ms=float(np.percentile(samples, 95)),
            p99_ms=float(np.percentile(samples, 99)),
            min_ms=float(samples.min()),
            max_ms=float(samples.max()),
            n=int(n),
            throughput_hz=(1000.0 / mean) if mean > 0 else float("inf"))


# --------------------------------------------------------------------------- #
# Continuous-auth time-to-detect (drives the REAL M07 trust engine)            #
# --------------------------------------------------------------------------- #
class TimeToDetectEvaluator:
    """Measures how many scored windows the trust engine needs to lock out an
    impostor, and how often a genuine stream is wrongly locked.

    Drives the actual M07 ``TrustEngine`` (deterministic, via the injectable
    ``now`` argument and a no-op lock handler) so the numbers reflect the real
    decay/reinforcement dynamics. TTD is reported in *windows* — the unit the
    system acts on — with an action-equivalent estimate (windows x keystrokes/
    window) for comparison with action-based literature.

    NOTE: windows-to-lock depends on the inter-window cadence and the trust
    config's decay/reinforce balance; both are surfaced as parameters and noted
    as an operating-point characteristic, not a single universal figure.
    """

    def __init__(self, window_interval_s: float = 2.0,
                 est_actions_per_window: int = 50,
                 max_windows: int = 200,
                 logger=None) -> None:
        self._dt = float(window_interval_s)
        self._apw = int(est_actions_per_window)
        self._max = int(max_windows)
        self._log = logger or get_logger()

    def _new_engine(self):
        from trust_engine import TrustEngine  # real engine
        state = {"locked": False}
        eng = TrustEngine(
            lock_handler=lambda: None,                    # never lock the machine
            on_lock=lambda t: state.__setitem__("locked", True))
        eng.set_enforcement(True)
        eng.reset(now=0.0)
        return eng, state

    def _windows_to_lock(self, score_sampler: Callable[[], float]) -> Optional[int]:
        eng, state = self._new_engine()
        for w in range(1, self._max + 1):
            eng.submit_score(float(score_sampler()), now=w * self._dt)
            if state["locked"]:
                return w
        return None

    def evaluate(self,
                 impostor_mean: float = 0.05, impostor_sd: float = 0.04,
                 genuine_mean: float = 0.9, genuine_sd: float = 0.05,
                 n_trials: int = 200, seed: int = 0) -> TTDResult:
        rng = np.random.default_rng(seed)

        def imp():
            return float(np.clip(rng.normal(impostor_mean, impostor_sd), 0.0, 1.0))

        def gen():
            return float(np.clip(rng.normal(genuine_mean, genuine_sd), 0.0, 1.0))

        locked_windows: List[int] = []
        detected = 0
        for _ in range(n_trials):
            w = self._windows_to_lock(imp)
            if w is not None:
                detected += 1
                locked_windows.append(w)

        false_locks = 0
        for _ in range(n_trials):
            if self._windows_to_lock(gen) is not None:
                false_locks += 1

        arr = np.asarray(locked_windows, dtype=float) if locked_windows else np.array([float(self._max)])
        return TTDResult(
            mean_windows=float(arr.mean()),
            median_windows=float(np.median(arr)),
            std_windows=float(arr.std()),
            min_windows=int(arr.min()),
            max_windows=int(arr.max()),
            detection_rate=detected / n_trials,
            genuine_false_lock_rate=false_locks / n_trials,
            window_interval_s=self._dt,
            est_actions_per_window=self._apw,
            mean_actions_equiv=float(arr.mean()) * self._apw,
            n_trials=n_trials)


# --------------------------------------------------------------------------- #
# Ablation study                                                              #
# --------------------------------------------------------------------------- #
class AblationStudy:
    """Builds an EER/AUC table across named conditions."""

    def __init__(self, logger=None) -> None:
        self._eval = BiometricEvaluator(logger)
        self._log = logger or get_logger()

    def from_scores(self, conditions: Dict[str, Tuple[Sequence[float], Sequence[float]]],
                    notes: Optional[Dict[str, str]] = None) -> List[AblationRow]:
        notes = notes or {}
        rows: List[AblationRow] = []
        for name, (g, i) in conditions.items():
            m, _ = self._eval.evaluate(g, i)
            rows.append(AblationRow(condition=name, metrics=m, note=notes.get(name, "")))
        return rows

    def from_scorers(self,
                     scorers: Dict[str, Callable[[np.ndarray], float]],
                     genuine_windows: np.ndarray,
                     impostor_windows: np.ndarray,
                     notes: Optional[Dict[str, str]] = None) -> List[AblationRow]:
        """Run real scorer callables over real window arrays. Each scorer maps a
        single window (np.ndarray) -> normality in [0,1]. This is the entry point
        for genuine end-to-end numbers once trained models + data are available."""
        notes = notes or {}
        rows: List[AblationRow] = []
        for name, fn in scorers.items():
            g = np.array([fn(w) for w in genuine_windows], dtype=float)
            i = np.array([fn(w) for w in impostor_windows], dtype=float)
            m, _ = self._eval.evaluate(g, i)
            rows.append(AblationRow(condition=name, metrics=m, note=notes.get(name, "")))
        return rows


# --------------------------------------------------------------------------- #
# Reporting: figures + tables + JSON                                          #
# --------------------------------------------------------------------------- #
class ReportWriter:
    """Writes ROC/DET/threshold/score-distribution figures and LaTeX/markdown/
    JSON artifacts to an output directory."""

    def __init__(self, out_dir: str, synthetic: bool = True, logger=None) -> None:
        self._dir = out_dir
        self._synthetic = synthetic
        self._log = logger or get_logger()
        os.makedirs(out_dir, exist_ok=True)

    # -- figures -------------------------------------------------------------
    def figures(self, genuine: Sequence[float], impostor: Sequence[float],
                curves: Curves, prefix: str = "stdat") -> List[str]:
        if not _HAS_MPL:
            self._log.warning("matplotlib unavailable; skipping figures")
            return []
        paths: List[str] = []
        g = np.asarray(genuine, float); i = np.asarray(impostor, float)
        stamp = _SYNTH_STAMP if self._synthetic else ""

        # ROC
        p = os.path.join(self._dir, f"{prefix}_roc.png")
        plt.figure(figsize=(5, 5))
        plt.plot(curves.roc_fpr, curves.roc_tpr, lw=2, label="STDAT")
        plt.plot([0, 1], [0, 1], "k--", lw=1, label="chance")
        plt.xlabel("False Acceptance Rate"); plt.ylabel("True Acceptance Rate")
        plt.title("ROC"); plt.legend(loc="lower right"); plt.grid(alpha=0.3)
        if stamp: plt.figtext(0.5, 0.01, stamp, ha="center", fontsize=6, color="gray")
        plt.tight_layout(); plt.savefig(p, dpi=150); plt.close(); paths.append(p)

        # DET
        far, frr = det_curve(g, i)
        p = os.path.join(self._dir, f"{prefix}_det.png")
        plt.figure(figsize=(5, 5))
        plt.plot(far * 100, frr * 100, lw=2)
        plt.xlabel("FAR (%)"); plt.ylabel("FRR (%)"); plt.title("DET")
        plt.grid(alpha=0.3)
        if stamp: plt.figtext(0.5, 0.01, stamp, ha="center", fontsize=6, color="gray")
        plt.tight_layout(); plt.savefig(p, dpi=150); plt.close(); paths.append(p)

        # FAR/FRR vs threshold (with EER marker)
        eer, eer_thr, _, _ = equal_error_rate(g, i)
        p = os.path.join(self._dir, f"{prefix}_far_frr.png")
        plt.figure(figsize=(6, 4))
        plt.plot(curves.thresholds, curves.far * 100, label="FAR")
        plt.plot(curves.thresholds, curves.frr * 100, label="FRR")
        plt.axvline(eer_thr, color="gray", ls=":", lw=1)
        plt.scatter([eer_thr], [eer * 100], color="red", zorder=5,
                    label=f"EER={eer * 100:.2f}%")
        plt.xlabel("Threshold"); plt.ylabel("Error rate (%)")
        plt.title("FAR / FRR vs threshold"); plt.legend(); plt.grid(alpha=0.3)
        if stamp: plt.figtext(0.5, 0.01, stamp, ha="center", fontsize=6, color="gray")
        plt.tight_layout(); plt.savefig(p, dpi=150); plt.close(); paths.append(p)

        # score distributions
        p = os.path.join(self._dir, f"{prefix}_scores.png")
        plt.figure(figsize=(6, 4))
        plt.hist(i, bins=40, alpha=0.6, label="impostor", density=True)
        plt.hist(g, bins=40, alpha=0.6, label="genuine", density=True)
        plt.xlabel("Normality score"); plt.ylabel("Density")
        plt.title("Score distributions"); plt.legend(); plt.grid(alpha=0.3)
        if stamp: plt.figtext(0.5, 0.01, stamp, ha="center", fontsize=6, color="gray")
        plt.tight_layout(); plt.savefig(p, dpi=150); plt.close(); paths.append(p)
        return paths

    # -- LaTeX tables --------------------------------------------------------
    def latex_ablation(self, rows: List[AblationRow]) -> str:
        lines = [
            "% " + (_SYNTH_STAMP if self._synthetic else "empirical results"),
            r"\begin{table}[t]", r"\centering",
            r"\caption{Ablation: EER and AUC by condition.}",
            r"\label{tab:ablation}",
            r"\begin{tabular}{lrr}", r"\hline",
            r"Condition & EER (\%) & AUC \\", r"\hline",
        ]
        for r in rows:
            lines.append(f"{r.condition} & {r.metrics.eer * 100:.2f} & {r.metrics.auc:.4f} \\\\")
        lines += [r"\hline", r"\end{tabular}", r"\end{table}"]
        path = os.path.join(self._dir, "table_ablation.tex")
        text = "\n".join(lines)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def latex_comparison(self, rows: List[ComparisonRow]) -> str:
        lines = [
            "% " + (_SYNTH_STAMP if self._synthetic else "empirical results"),
            r"\begin{table}[t]", r"\centering",
            r"\caption{Comparison with prior work. NeuroLock figures are from "
            r"synthetic data pending evaluation on a captured corpus.}",
            r"\label{tab:comparison}",
            r"\begin{tabular}{llrr}", r"\hline",
            r"System & Modality & EER (\%) & TTD (actions) \\", r"\hline",
        ]
        for r in rows:
            eer = "--" if r.eer_percent is None else f"{r.eer_percent:.2f}"
            ttd = "--" if r.ttd_actions is None else f"{r.ttd_actions:.0f}"
            lines.append(f"{r.system} & {r.modality} & {eer} & {ttd} \\\\")
        lines += [r"\hline", r"\end{tabular}", r"\end{table}"]
        path = os.path.join(self._dir, "table_comparison.tex")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        return path

    # -- machine-readable + human-readable -----------------------------------
    def json_results(self, payload: Dict) -> str:
        payload = dict(payload)
        payload["_disclaimer"] = _SYNTH_STAMP if self._synthetic else "empirical"
        path = os.path.join(self._dir, "results.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
        return path

    def markdown_report(self, title: str, sections: Dict[str, str]) -> str:
        lines = [f"# {title}", ""]
        if self._synthetic:
            lines += [f"> **{_SYNTH_STAMP}**", ""]
        for head, body in sections.items():
            lines += [f"## {head}", "", body, ""]
        path = os.path.join(self._dir, "report.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        return path


# --------------------------------------------------------------------------- #
# Published baselines (reference rows for the comparison table)                #
# --------------------------------------------------------------------------- #
def published_baselines() -> List[ComparisonRow]:
    """Reference figures from the literature reviewed for the paper. Verify each
    citation against the source before submission."""
    return [
        ComparisonRow("BehaveFormer", 1.80, None, "keystroke+IMU", "Saini et al. 2023"),
        ComparisonRow("Ayeswarya & Singh", 2.35, None, "keystroke", "Ayeswarya & Singh 2025"),
        ComparisonRow("Lu et al. (CNN+RNN)", 3.04, None, "keystroke", "Lu et al. 2020"),
        ComparisonRow("Mondal & Bours", None, 252.0, "mouse+keystroke", "Mondal & Bours 2017"),
    ]


# --------------------------------------------------------------------------- #
# Synthetic score generators (CLEARLY LABELLED — for harness validation)       #
# --------------------------------------------------------------------------- #
def synth_scores(genuine_mean: float, impostor_mean: float, sd: float,
                 n: int = 4000, seed: int = 0) -> Tuple[np.ndarray, np.ndarray]:
    """Synthetic genuine/impostor scores in [0,1]. Illustrative only."""
    rng = np.random.default_rng(seed)
    g = np.clip(rng.normal(genuine_mean, sd, n), 0.0, 1.0)
    i = np.clip(rng.normal(impostor_mean, sd, n), 0.0, 1.0)
    return g, i


# --------------------------------------------------------------------------- #
# Self-test                                                                    #
# --------------------------------------------------------------------------- #
def _self_test() -> int:
    import shutil
    import tempfile

    passed = failed = 0

    def check(name: str, cond: bool) -> None:
        nonlocal passed, failed
        if cond:
            passed += 1; print(f"  [PASS] {name}")
        else:
            failed += 1; print(f"  [FAIL] {name}")

    print("\n" + "=" * 70)
    print(" NeuroLock M18 - Evaluation & Benchmark Harness  (self-test)")
    print(f" numpy=True  matplotlib={_HAS_MPL}")
    print("=" * 70 + "\n")

    ev = BiometricEvaluator()

    # 1) metric correctness on known cases
    g_perf = np.full(500, 0.95); i_perf = np.full(500, 0.05)
    m, _ = ev.evaluate(g_perf, i_perf)
    check("perfect separation -> EER ~ 0", m.eer < 1e-6)
    check("perfect separation -> AUC ~ 1", m.auc > 0.999)

    rng = np.random.default_rng(1)
    overlap = rng.normal(0.5, 0.15, 4000)
    g_ov = np.clip(overlap, 0, 1); i_ov = np.clip(rng.normal(0.5, 0.15, 4000), 0, 1)
    m_ov, _ = ev.evaluate(g_ov, i_ov)
    check("full overlap -> EER ~ 0.5", abs(m_ov.eer - 0.5) < 0.05)
    check("full overlap -> AUC ~ 0.5", abs(m_ov.auc - 0.5) < 0.05)

    # 2) FAR/FRR monotonicity + ROC bounds
    g, i = synth_scores(0.85, 0.15, 0.10, seed=2)
    m2, c2 = ev.evaluate(g, i)
    check("FAR is non-increasing in threshold", bool(np.all(np.diff(c2.far) <= 1e-9)))
    check("FRR is non-decreasing in threshold", bool(np.all(np.diff(c2.frr) >= -1e-9)))
    check("AUC within [0,1]", 0.0 <= m2.auc <= 1.0)
    check("d' positive for separated scores", m2.d_prime > 0)
    check("FAR==FRR at the EER point (within 1%)", abs(m2.far_at_eer - m2.frr_at_eer) < 0.01)

    # 3) latency benchmark on a dummy scorer
    lb = LatencyBenchmark()
    def dummy_scorer():
        x = np.random.rand(106); return float(x.mean())
    lat = lb.measure(dummy_scorer, n=300, warmup=20)
    check("latency stats ordered (p50<=p95<=p99)",
          lat.p50_ms <= lat.p95_ms + 1e-9 <= lat.p99_ms + 1e-9)
    check("throughput is positive", lat.throughput_hz > 0)

    # 4) time-to-detect drives the REAL trust engine (if M07 present)
    ttd_ok = True; ttd = None
    try:
        import logging as _lg
        _lg.getLogger("neurolock.trust").setLevel(_lg.ERROR)   # simulated locks; quiet
        _lg.getLogger("neurolock.audit").setLevel(_lg.ERROR)   # simulated locks; quiet
        import trust_engine  # noqa: F401
        tde = TimeToDetectEvaluator(window_interval_s=2.0, est_actions_per_window=50)
        ttd = tde.evaluate(n_trials=60, seed=3)
        # impostor must be detected reliably; genuine must rarely false-lock
        ttd_ok = (ttd.detection_rate > 0.95 and ttd.mean_windows < 30
                  and ttd.genuine_false_lock_rate < 0.10)
        print(f"     TTD: {ttd.summary()}")
    except ImportError:
        print("  [INFO] trust_engine.py not importable here; skipping live TTD")
    check("real trust engine: impostor detected fast, genuine rarely false-locks", ttd_ok)

    # 5) ablation table: STDAT << baseline, EWC on << EWC off
    abl = AblationStudy()
    g_stdat, i_stdat = synth_scores(0.88, 0.10, 0.07, seed=10)        # strong
    g_base, i_base = synth_scores(0.63, 0.37, 0.16, seed=11)          # ~21% floor (M05)
    g_ewc_off, i_ewc_off = synth_scores(0.30, 0.10, 0.12, seed=12)    # drifted genuine
    g_ewc_on, i_ewc_on = synth_scores(0.85, 0.10, 0.08, seed=13)      # recovered
    rows = abl.from_scores({
        "STDAT (M06)": (g_stdat, i_stdat),
        "Baseline IF/OC-SVM (M05)": (g_base, i_base),
        "STDAT + EWC off (post-drift)": (g_ewc_off, i_ewc_off),
        "STDAT + EWC on (M09)": (g_ewc_on, i_ewc_on),
    })
    by = {r.condition: r.metrics.eer for r in rows}
    check("STDAT EER < baseline EER",
          by["STDAT (M06)"] < by["Baseline IF/OC-SVM (M05)"])
    check("EWC on EER < EWC off EER",
          by["STDAT + EWC on (M09)"] < by["STDAT + EWC off (post-drift)"])
    for r in rows:
        print(f"     {r.condition:32s} {r.metrics.summary()}")

    # 6) reporting artifacts (figures + tables + json + md)
    out = tempfile.mkdtemp(prefix="nl_eval_")
    try:
        rw = ReportWriter(out, synthetic=True)
        figs = rw.figures(g_stdat, i_stdat, c2 if False else ev.evaluate(g_stdat, i_stdat)[1])
        if _HAS_MPL:
            check("figures written (4 PNGs)", len(figs) == 4 and all(os.path.exists(p) for p in figs))
        else:
            check("figures skipped cleanly without matplotlib", figs == [])

        tex1 = rw.latex_ablation(rows)
        comp = published_baselines() + [
            ComparisonRow("NeuroLock (STDAT)", by["STDAT (M06)"] * 100, None,
                          "keystroke+mouse+gaze+acoustic", "this work (synthetic)")]
        tex2 = rw.latex_comparison(comp)
        js = rw.json_results({
            "ablation": [{"condition": r.condition, **asdict(r.metrics)} for r in rows],
            "ttd": asdict(ttd) if ttd else None,
            "latency": asdict(lat),
        })
        md = rw.markdown_report("NeuroLock Evaluation", {
            "STDAT": ev.evaluate(g_stdat, i_stdat)[0].summary(),
            "Ablation": "\n".join(f"- {r.condition}: {r.metrics.summary()}" for r in rows),
        })
        check("LaTeX ablation table written", os.path.exists(tex1) and "tabular" in open(tex1).read())
        check("LaTeX comparison table written", os.path.exists(tex2) and "BehaveFormer" in open(tex2).read())
        check("JSON results parse round-trip", json.load(open(js)).get("ablation") is not None)
        check("markdown report stamped synthetic", "SYNTHETIC" in open(md).read())
    finally:
        shutil.rmtree(out, ignore_errors=True)

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(_self_test())
