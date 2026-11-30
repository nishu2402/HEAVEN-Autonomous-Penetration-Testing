"""Confidence-calibration fitting in heaven.ml.train_priors.

The shipped calibrator uses a hand-tuned bootstrap curve + source weights. These
tests cover the honest data-fit path that closes that TODO: isotonic calibration,
Beta-smoothed per-source reliability, Expected Calibration Error / Brier metrics,
and the "adopt only when at least as well calibrated" gate. The math is exercised
on synthetic labelled data (deterministic seeds) so correctness is provable
without a live scan; the shipped bootstrap stays the default when a fit is not
clearly better or the history is thin.
"""
from __future__ import annotations

import random
import sqlite3

from heaven.ml.train_priors import (
    MIN_CALIBRATION_SAMPLES,
    _read_calibration_samples,
    calibration_metrics,
    fit_calibration,
    fit_calibration_curve,
    fit_source_weights,
)


# ── calibration_metrics ───────────────────────────────────────────────────────

def test_metrics_perfect_calibration_is_zero():
    # Predictions equal to outcomes → no gap between confidence and accuracy.
    pairs = [(1.0, 1)] * 50 + [(0.0, 0)] * 50
    m = calibration_metrics(pairs)
    assert m["ece"] == 0.0
    assert m["brier"] == 0.0
    assert m["n"] == 100 and m["n_pos"] == 50


def test_metrics_confident_and_wrong_is_maximally_miscalibrated():
    # Always says 0.9 but is always wrong → ECE and Brier are large.
    pairs = [(0.9, 0)] * 100
    m = calibration_metrics(pairs)
    assert m["ece"] == 0.9                 # the whole mass sits one bin, gap 0.9
    assert abs(m["brier"] - 0.81) < 1e-9   # (0.9 - 0)^2
    assert m["mce"] == 0.9


def test_metrics_empty_is_zero():
    m = calibration_metrics([])
    assert m == {"ece": 0.0, "mce": 0.0, "brier": 0.0, "n": 0, "n_pos": 0}


# ── fit_calibration_curve ─────────────────────────────────────────────────────

def _bernoulli_pairs(n, rate_of_raw, seed=0):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        raw = rng.random()
        out.append((raw, 1 if rng.random() < rate_of_raw(raw) else 0))
    return out


def test_fit_curve_is_monotone_bounded_and_better_calibrated():
    # True P(true | raw) = raw**2, so a raw confidence overstates the real rate.
    pairs = _bernoulli_pairs(4000, lambda r: r * r, seed=1)
    curve = fit_calibration_curve(pairs)
    assert curve is not None
    ys = [y for _, y in curve]
    assert ys == sorted(ys)                       # monotone non-decreasing
    assert all(0.0 <= y <= 0.999 for y in ys)     # bounded
    assert curve[0][0] == 0.0 and curve[-1][0] == 1.0

    # Mapping the raw confidence through the fitted curve is better calibrated
    # than trusting the raw confidence as-is.
    from heaven.ml.train_priors import _curve_interpolate
    raw_ece = calibration_metrics([(r, y) for r, y in pairs])["ece"]
    fit_ece = calibration_metrics(
        [(_curve_interpolate(curve, r), y) for r, y in pairs])["ece"]
    assert fit_ece < raw_ece
    # The curve recovers the ~r**2 shape: midpoint maps well below the diagonal.
    assert _curve_interpolate(curve, 0.5) < 0.4


def test_fit_curve_returns_none_on_thin_or_single_class():
    assert fit_calibration_curve([(0.5, 1)] * (MIN_CALIBRATION_SAMPLES - 1)) is None
    # Enough samples but only one class → nothing to calibrate.
    assert fit_calibration_curve([(0.5, 1)] * (MIN_CALIBRATION_SAMPLES + 10)) is None


# ── fit_source_weights ────────────────────────────────────────────────────────

def test_source_weights_beta_smoothed_and_bounded_to_evidence():
    boot = {"reliable": 0.5, "flaky": 0.5, "unseen": 0.7}
    out = fit_source_weights(
        {"reliable": (100, 100), "flaky": (0, 100)}, boot, strength=10.0)
    assert out["reliable"] > 0.9      # (5 + 100) / (10 + 100)
    assert out["flaky"] < 0.1         # (5 + 0) / (10 + 100)
    assert out["unseen"] == 0.7       # no history → keeps its bootstrap weight


# ── fit_calibration (end to end, with the adopt-if-better gate) ────────────────

def test_fit_calibration_adopts_when_it_beats_a_bad_bootstrap():
    # A deliberately useless bootstrap curve (constant 0.5) against data whose
    # true rate tracks the confidence. The isotonic fit must be better and adopted.
    rng = random.Random(7)
    samples = []
    for _ in range(2000):
        raw = rng.random()
        samples.append((raw, "x", 1 if rng.random() < raw else 0))
    boot_curve = [[0.0, 0.5], [1.0, 0.5]]
    boot_weights = {"x": 1.0}
    res = fit_calibration(samples, boot_curve, boot_weights, strength=10.0)
    assert res["adopt"] is True
    d = res["diagnostics"]
    assert d["ece_fitted"] <= d["ece_bootstrap"]
    ys = [y for _, y in res["curve"]]
    assert ys == sorted(ys)                       # adopted curve is monotone


def test_fit_calibration_keeps_bootstrap_when_signal_is_thin():
    # Too few samples to fit a curve → never adopt, bootstrap returned unchanged.
    samples = [(0.6, "x", 1), (0.6, "x", 0), (0.4, "x", 0)]
    boot_curve = [[0.0, 0.1], [1.0, 0.9]]
    boot_weights = {"x": 0.8}
    res = fit_calibration(samples, boot_curve, boot_weights)
    assert res["adopt"] is False
    assert res["curve"] == boot_curve
    assert res["source_weights"] == boot_weights


# ── _read_calibration_samples (engagement-DB label extraction) ─────────────────

def test_read_calibration_samples_labels_by_status(tmp_path):
    db = tmp_path / "eng.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        "CREATE TABLE findings (confidence REAL, status TEXT, cve_id TEXT, "
        "evidence_json TEXT)")
    conn.executemany(
        "INSERT INTO findings VALUES (?,?,?,?)",
        [
            (0.9, "verified", None, '{"signals": ["oob_callback_confirmed"]}'),  # TP
            (0.8, "fixed", "CVE-2021-1", None),                                  # TP
            (0.7, "false_positive", None, '{"signals": ["fuzz_anomaly"]}'),      # FP
            (0.5, "open", None, None),                                           # skipped
            (0.5, "accepted_risk", None, None),                                  # skipped
        ],
    )
    conn.commit()
    conn.close()

    samples = _read_calibration_samples(db)
    # open / accepted_risk carry no ground-truth label and are skipped.
    assert len(samples) == 3
    assert sorted(o for _, _, o in samples) == [0, 1, 1]
    # Confidence is carried through, and the source is a real key assigned by the
    # same calibration_source() the live calibrator uses (so the fit matches
    # runtime), not necessarily a specific value for a given synthetic row.
    for conf, source, _ in samples:
        assert 0.0 <= conf <= 1.0
        assert isinstance(source, str) and source


def test_read_calibration_samples_missing_db_is_empty(tmp_path):
    assert _read_calibration_samples(tmp_path / "nope.db") == []
