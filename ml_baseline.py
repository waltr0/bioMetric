"""
NeuroLock - Module M05: Baseline ML Engine (ml_baseline.py)
===========================================================

Unsupervised (one-class) anomaly detection over the M02 feature windows. Two
roles:

    1. Fallback detector  -- runs from the end of enrollment, giving the trust
       engine (M07) a usable score while the STDAT model (M06) is still warming
       up or unavailable.
    2. Ablation baseline   -- the comparison floor the IEEE paper reports STDAT
       against. The original spec and most surveyed pre-deep-learning work used
       exactly these two detectors, so beating their EER is the headline result.

Why one-class
-------------
    At enrollment only the legitimate user's data exists -- there are no impostor
    samples to train a supervised classifier. So each model learns the shape of
    "this user's normal" and scores how far a new window falls outside it.

Models
------
    * Isolation Forest (sklearn.ensemble.IsolationForest) -- isolates anomalies
      via random partitioning; scale-robust, fast.
    * One-Class SVM   (sklearn.svm.OneClassSVM, RBF)      -- learns a boundary
      around normal data; ACUTELY scale-sensitive, so it is wrapped with a
      StandardScaler in a Pipeline (the scaler is saved as part of the artifact).

Calibrated scoring
------------------
    Raw detector outputs are on different, uninterpretable scales. sklearn places
    each model's boundary at decision_function == 0; this module maps that through
    a logistic whose width is learned from the training scores, yielding a
    `normality` in [0,1] (0.5 == boundary). That is the SAME [0,1] contract M06's
    STDAT exposes, so the trust engine can consume either interchangeably.

Persistence
-----------
    joblib bundle -> bytes, so the model can be stored either as a plain file or,
    preferably, through M03's encrypted vault (`save_to_vault` / `load_from_vault`).

Dependencies
------------
    pip install scikit-learn joblib numpy

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import io
import time
import logging
from dataclasses import dataclass, field
from typing import Optional, List, Any, Dict, Sequence

# --------------------------------------------------------------------------- #
# Dependencies                                                                #
# --------------------------------------------------------------------------- #
try:
    import numpy as np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    _HAS_NUMPY = False

try:
    import joblib
    from sklearn.ensemble import IsolationForest
    from sklearn.svm import OneClassSVM
    from sklearn.preprocessing import StandardScaler
    from sklearn.pipeline import Pipeline
    import sklearn as _sklearn
    _HAS_SKLEARN = True
except Exception:  # pragma: no cover
    _HAS_SKLEARN = False

# --------------------------------------------------------------------------- #
# Sibling modules (graceful standalone fallbacks)                             #
# --------------------------------------------------------------------------- #
try:
    from config import get_config  # type: ignore
except Exception:  # pragma: no cover
    get_config = None  # type: ignore

try:
    from logger import get_logger  # type: ignore
except Exception:  # pragma: no cover
    def get_logger(name: str = "neurolock.ml_baseline") -> logging.Logger:
        lg = logging.getLogger(name)
        if not lg.handlers:
            h = logging.StreamHandler()
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            lg.addHandler(h)
            lg.setLevel(logging.INFO)
        return lg

try:
    from feature_extractor import FEATURE_DIM  # type: ignore
except Exception:  # pragma: no cover
    FEATURE_DIM = None  # type: ignore

_ARTIFACT_VERSION = 1


# --------------------------------------------------------------------------- #
# Helpers                                                                     #
# --------------------------------------------------------------------------- #
def _as_vector(x: Any) -> "np.ndarray":
    """Accept either a raw vector or an M02 FeatureWindow (duck-typed .vector)."""
    if hasattr(x, "vector"):
        return np.asarray(x.vector, dtype=float)
    return np.asarray(x, dtype=float)


def _sigmoid(x: "np.ndarray") -> "np.ndarray":
    return 1.0 / (1.0 + np.exp(-np.clip(x, -60.0, 60.0)))


# --------------------------------------------------------------------------- #
# Score object                                                                #
# --------------------------------------------------------------------------- #
@dataclass
class BaselineScore:
    """Calibrated baseline output. `normality` in [0,1] is the value the trust
    engine consumes (1 = looks like the enrolled user, 0 = anomalous)."""
    normality: float                 # fused [0,1]
    anomaly: float                   # 1 - normality
    is_anomaly: bool                 # normality < decision threshold
    if_normality: float              # Isolation Forest [0,1]
    oc_normality: float              # One-Class SVM [0,1]
    if_decision: float               # raw IF decision_function
    oc_decision: float               # raw OC-SVM decision_function
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "normality": self.normality, "anomaly": self.anomaly,
            "is_anomaly": self.is_anomaly,
            "if_normality": self.if_normality, "oc_normality": self.oc_normality,
            "if_decision": self.if_decision, "oc_decision": self.oc_decision,
            "ts": self.ts,
        }


# --------------------------------------------------------------------------- #
# Baseline engine                                                             #
# --------------------------------------------------------------------------- #
class BaselineEngine:
    """Isolation Forest + One-Class SVM ensemble with calibrated [0,1] scoring."""

    def __init__(self, contamination: Optional[float] = None,
                 nu: Optional[float] = None,
                 n_estimators: int = 200,
                 random_state: int = 42,
                 fusion: str = "mean",                # "mean" | "min"
                 decision_normality: float = 0.5,
                 logger: Optional[logging.Logger] = None) -> None:
        if not (_HAS_SKLEARN and _HAS_NUMPY):
            raise RuntimeError("BaselineEngine requires scikit-learn, joblib and numpy "
                               "(pip install scikit-learn joblib numpy)")
        cfg_model = None
        if get_config is not None:
            try:
                cfg_model = get_config().model
            except Exception:
                cfg_model = None
        self._contamination = (contamination if contamination is not None
                               else (cfg_model.baseline_if_contamination if cfg_model else 0.05))
        self._nu = (nu if nu is not None
                    else (cfg_model.baseline_ocsvm_nu if cfg_model else 0.05))
        self._n_estimators = n_estimators
        self._random_state = random_state
        self._fusion = fusion
        self._decision_normality = decision_normality
        self._log = logger or get_logger("neurolock.ml_baseline")

        self._if_pipe: Optional[Pipeline] = None
        self._oc_pipe: Optional[Pipeline] = None
        self._if_scale = 1.0
        self._oc_scale = 1.0
        self._feature_dim: Optional[int] = None
        self._n_train = 0
        self._trained_at: Optional[float] = None
        self._fitted = False

    # -- properties -----------------------------------------------------------
    @property
    def is_fitted(self) -> bool:
        return self._fitted

    @property
    def metadata(self) -> Dict[str, Any]:
        return {
            "version": _ARTIFACT_VERSION,
            "fitted": self._fitted,
            "feature_dim": self._feature_dim,
            "n_train": self._n_train,
            "trained_at": self._trained_at,
            "contamination": self._contamination,
            "nu": self._nu,
            "fusion": self._fusion,
            "sklearn": _sklearn.__version__ if _HAS_SKLEARN else None,
        }

    # -- training -------------------------------------------------------------
    def fit(self, windows: Sequence[Any]) -> "BaselineEngine":
        """Fit both detectors on the legitimate user's feature windows."""
        if len(windows) == 0:
            raise ValueError("cannot fit on an empty window set")
        X = np.vstack([_as_vector(w) for w in windows])
        n, d = X.shape
        self._feature_dim = d
        if FEATURE_DIM is not None and d != FEATURE_DIM:
            self._log.warning("feature dim %d != M02 FEATURE_DIM %d", d, FEATURE_DIM)

        min_needed = 50
        if get_config is not None:
            try:
                min_needed = get_config().enrollment.min_windows_for_training
            except Exception:
                pass
        if n < min_needed:
            self._log.warning("training on %d windows (< recommended %d); baseline "
                              "may be unstable", n, min_needed)

        self._if_pipe = Pipeline([
            ("scaler", StandardScaler()),
            ("det", IsolationForest(n_estimators=self._n_estimators,
                                    contamination=self._contamination,
                                    random_state=self._random_state)),
        ])
        self._oc_pipe = Pipeline([
            ("scaler", StandardScaler()),
            ("det", OneClassSVM(nu=self._nu, kernel="rbf", gamma="scale")),
        ])
        self._if_pipe.fit(X)
        self._oc_pipe.fit(X)

        # calibration: learn the spread of training decision scores per detector
        if_df = self._if_pipe.decision_function(X)
        oc_df = self._oc_pipe.decision_function(X)
        self._if_scale = max(float(np.std(if_df)), 1e-6)
        self._oc_scale = max(float(np.std(oc_df)), 1e-6)

        self._n_train = n
        self._trained_at = time.time()
        self._fitted = True
        self._log.info("baseline fitted on %d windows (dim=%d, contamination=%.3f, nu=%.3f)",
                       n, d, self._contamination, self._nu)
        return self

    # -- inference ------------------------------------------------------------
    def _fuse(self, a: float, b: float) -> float:
        return min(a, b) if self._fusion == "min" else 0.5 * (a + b)

    def _make_score(self, if_df: float, oc_df: float) -> BaselineScore:
        if_norm = float(_sigmoid(np.array(if_df / self._if_scale)))
        oc_norm = float(_sigmoid(np.array(oc_df / self._oc_scale)))
        fused = float(self._fuse(if_norm, oc_norm))
        return BaselineScore(
            normality=fused, anomaly=1.0 - fused,
            is_anomaly=fused < self._decision_normality,
            if_normality=if_norm, oc_normality=oc_norm,
            if_decision=if_df, oc_decision=oc_df,
        )

    def score(self, x: Any) -> BaselineScore:
        if not self._fitted:
            raise RuntimeError("BaselineEngine is not fitted - call fit() first")
        v = _as_vector(x).reshape(1, -1)
        return self._make_score(float(self._if_pipe.decision_function(v)[0]),
                                float(self._oc_pipe.decision_function(v)[0]))

    def score_batch(self, items: Sequence[Any]) -> List[BaselineScore]:
        """Score many windows with two vectorised ``decision_function`` calls
        instead of two per item (2N sklearn round-trips -> 2)."""
        if not self._fitted:
            raise RuntimeError("BaselineEngine is not fitted - call fit() first")
        if len(items) == 0:
            return []
        X = np.vstack([_as_vector(it).reshape(1, -1) for it in items])
        if_df = self._if_pipe.decision_function(X)
        oc_df = self._oc_pipe.decision_function(X)
        return [self._make_score(float(if_df[k]), float(oc_df[k]))
                for k in range(len(items))]

    def score_values(self, items: Sequence[Any]) -> "np.ndarray":
        """Return just the fused normality values as an array (handy for M18)."""
        return np.asarray([s.normality for s in self.score_batch(items)], dtype=float)

    # -- persistence ----------------------------------------------------------
    def _bundle(self) -> Dict[str, Any]:
        return {
            "version": _ARTIFACT_VERSION,
            "if_pipe": self._if_pipe,
            "oc_pipe": self._oc_pipe,
            "if_scale": self._if_scale,
            "oc_scale": self._oc_scale,
            "feature_dim": self._feature_dim,
            "n_train": self._n_train,
            "trained_at": self._trained_at,
            "contamination": self._contamination,
            "nu": self._nu,
            "fusion": self._fusion,
            "decision_normality": self._decision_normality,
        }

    def _restore(self, bundle: Dict[str, Any]) -> None:
        self._if_pipe = bundle["if_pipe"]
        self._oc_pipe = bundle["oc_pipe"]
        self._if_scale = bundle["if_scale"]
        self._oc_scale = bundle["oc_scale"]
        self._feature_dim = bundle.get("feature_dim")
        self._n_train = bundle.get("n_train", 0)
        self._trained_at = bundle.get("trained_at")
        self._contamination = bundle.get("contamination", self._contamination)
        self._nu = bundle.get("nu", self._nu)
        self._fusion = bundle.get("fusion", self._fusion)
        self._decision_normality = bundle.get("decision_normality", self._decision_normality)
        self._fitted = True

    def to_bytes(self) -> bytes:
        if not self._fitted:
            raise RuntimeError("nothing to serialise - fit() first")
        buf = io.BytesIO()
        joblib.dump(self._bundle(), buf)
        return buf.getvalue()

    @classmethod
    def from_bytes(cls, data: bytes, logger: Optional[logging.Logger] = None) -> "BaselineEngine":
        obj = cls(logger=logger)
        obj._restore(joblib.load(io.BytesIO(data)))
        return obj

    def save(self, path: str) -> None:
        with open(path, "wb") as fh:
            fh.write(self.to_bytes())

    @classmethod
    def load(cls, path: str, logger: Optional[logging.Logger] = None) -> "BaselineEngine":
        with open(path, "rb") as fh:
            return cls.from_bytes(fh.read(), logger=logger)

    def save_to_vault(self, vault: Any, name: str = "baseline_model") -> None:
        """Store the model through M03's encrypted vault."""
        vault.put_bytes(name, self.to_bytes(), content_type="joblib")

    @classmethod
    def load_from_vault(cls, vault: Any, name: str = "baseline_model",
                        logger: Optional[logging.Logger] = None) -> "BaselineEngine":
        return cls.from_bytes(vault.get_bytes(name), logger=logger)

    # -- evaluation utility (M18 owns the full harness; this is the quick check) #
    @staticmethod
    def compute_eer(genuine_normality: Sequence[float],
                    impostor_normality: Sequence[float],
                    steps: int = 1001) -> Dict[str, float]:
        """Equal Error Rate from genuine vs impostor normality scores.

        A window is *accepted as the user* when normality >= threshold.
            FAR = impostors accepted ; FRR = genuine rejected.
        EER is the threshold where FAR ~= FRR.
        """
        g = np.asarray(genuine_normality, dtype=float)
        im = np.asarray(impostor_normality, dtype=float)
        thresholds = np.linspace(0.0, 1.0, steps)
        # Vectorised over the whole threshold grid: broadcast each score set
        # against all thresholds at once instead of a Python loop of np.mean
        # calls. Identical result, evaluated in C rather than the interpreter.
        far = ((im[None, :] >= thresholds[:, None]).mean(axis=1)
               if im.size else np.zeros(steps))
        frr = ((g[None, :] < thresholds[:, None]).mean(axis=1)
               if g.size else np.zeros(steps))
        i = int(np.argmin(np.abs(far - frr)))
        return {"eer": 0.5 * (float(far[i]) + float(frr[i])),
                "threshold": float(thresholds[i]),
                "far": float(far[i]), "frr": float(frr[i])}


# --------------------------------------------------------------------------- #
# Synthetic data for the self-test                                            #
# --------------------------------------------------------------------------- #
def _synthetic_dataset(dim: int, seed: int = 11):
    """Return (train_genuine, test_genuine, impostor) feature matrices.
    Genuine ~ N(0, I); impostor is a shifted distribution (a different user)."""
    rng = np.random.default_rng(seed)
    train_g = rng.standard_normal((300, dim))
    test_g = rng.standard_normal((100, dim))
    shift = np.zeros(dim)
    shift[: max(1, dim // 3)] = 0.9          # impostor differs on a third of features
    impostor = rng.standard_normal((100, dim)) + shift
    return train_g, test_g, impostor


# --------------------------------------------------------------------------- #
# Self-test                                                                   #
# --------------------------------------------------------------------------- #
def _selftest() -> None:
    import tempfile
    import os

    passed = failed = 0

    def check(label: str, cond: bool) -> None:
        nonlocal passed, failed
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
        passed += cond
        failed += (not cond)

    print("\n" + "=" * 70)
    print(" NeuroLock M05 - Baseline ML Engine  (self-test)")
    print(f" sklearn={_sklearn.__version__ if _HAS_SKLEARN else 'MISSING'}")
    print("=" * 70 + "\n")

    dim = FEATURE_DIM or 106
    train_g, test_g, impostor = _synthetic_dataset(dim)

    engine = BaselineEngine(contamination=0.05, nu=0.05)
    engine.fit(train_g)
    check("engine reports fitted", engine.is_fitted)

    g_scores = engine.score_values(test_g)
    im_scores = engine.score_values(impostor)
    g_mean, im_mean = float(g_scores.mean()), float(im_scores.mean())
    print(f"     genuine mean normality = {g_mean:.3f}")
    print(f"     impostor mean normality = {im_mean:.3f}")
    check("genuine scores higher than impostor (separation)", g_mean > im_mean + 0.1)

    eer = BaselineEngine.compute_eer(g_scores, im_scores)
    print(f"     EER = {eer['eer']*100:.2f}%  @ threshold {eer['threshold']:.3f} "
          f"(FAR={eer['far']*100:.1f}%, FRR={eer['frr']*100:.1f}%)")
    check("baseline EER is reasonable (< 25%)", eer["eer"] < 0.25)

    g_flags = [engine.score(v).is_anomaly for v in test_g]
    im_flags = [engine.score(v).is_anomaly for v in impostor]
    check("most genuine windows accepted", (sum(not f for f in g_flags) / len(g_flags)) > 0.7)
    check("most impostor windows flagged", (sum(im_flags) / len(im_flags)) > 0.6)

    # serialisation round-trip
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "baseline.joblib")
        engine.save(path)
        reloaded = BaselineEngine.load(path)
        s1 = engine.score(test_g[0]).normality
        s2 = reloaded.score(test_g[0]).normality
        check("save/load reproduces identical score", abs(s1 - s2) < 1e-9)

        # optional vault round-trip
        try:
            from vault import SecureVault, VaultConfig, DeviceKeyProvider
            vcfg = VaultConfig(vault_dir=os.path.join(tmp, "vault"), iterations=50_000)
            with SecureVault(vcfg, DeviceKeyProvider()) as v:
                engine.save_to_vault(v, "baseline_model")
                from_vault = BaselineEngine.load_from_vault(v, "baseline_model")
                s3 = from_vault.score(test_g[0]).normality
                check("vault round-trip reproduces identical score", abs(s1 - s3) < 1e-9)
        except Exception as exc:
            print(f"     (vault round-trip skipped: {exc})")

    # dimension guard
    try:
        engine.score(np.zeros(dim + 5))
        check("dimension mismatch raises", False)
    except Exception:
        check("dimension mismatch raises", True)

    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    if not (_HAS_SKLEARN and _HAS_NUMPY):
        print("Install scikit-learn, joblib and numpy to run the baseline engine: "
              "pip install scikit-learn joblib numpy")
    else:
        _selftest()
