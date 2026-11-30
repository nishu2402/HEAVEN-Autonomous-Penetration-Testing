"""
HEAVEN: Priors trainer

Aggregates findings from engagement DBs into empirical Bayesian priors
that replace (or smooth over) the bootstrap values in
`data/models/priors_bootstrap.json`.

Output: `data/models/priors_learned.json`, same schema as the bootstrap,
plus a `_provenance` block recording how many engagements / findings
contributed.

Honest scoping:
  - SERVICE_PRIORS, learned (Bayesian-smoothed against bootstrap prior)
  - VALUE_WEIGHTS, EFFECTIVENESS_MATRIX, WAF_BYPASS_PRIORITY,
    CALIBRATION_CURVE, SOURCE_WEIGHTS, passed through from bootstrap
    with a note. These require richer telemetry the engagement DB
    doesn't yet capture (payload-level attribution, isotonic regression
    on labeled FP data). Marked clearly in the output file so future
    work knows what's empirically derived vs. inherited.
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from heaven.utils.logger import get_logger

logger = get_logger("ml.train_priors")


# Pseudo-observation count for the Beta prior. Higher = bootstrap values
# dominate longer. 10 is a reasonable default; users can override via
# the CLI flag --prior-strength.
DEFAULT_PRIOR_STRENGTH = 10.0


# Port → canonical service name mapping. Mirrors the small subset used in
# SERVICE_PRIORS, the rest of the well-known ports map to services we
# don't prior on, which we lump into "other".
PORT_TO_SERVICE: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 161: "snmp", 389: "ldap",
    443: "https", 445: "smb", 465: "smtps", 587: "smtp",
    993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 2049: "nfs",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
    6379: "redis", 8080: "http", 8443: "https", 8888: "http",
    9200: "elasticsearch", 27017: "mongodb",
    # Container/CI surface
    2375: "docker", 2376: "docker", 6443: "kubernetes",
    9090: "grafana", 3000: "grafana", 8081: "jenkins", 50000: "jenkins",
}


@dataclass
class PriorsTrainingResult:
    engagement_count: int
    finding_count: int
    services_observed: int
    service_priors_updated: int      # how many service entries got a non-bootstrap value
    out_path: Path
    summary: dict[str, Any] = field(default_factory=dict)


# ═══════════════════════════════════════════
# DB aggregation
# ═══════════════════════════════════════════


def _service_from_url(url: str) -> str:
    """Best-effort: extract service name from a URL or host:port string."""
    if not url:
        return ""
    if "://" not in url and ":" in url and "/" not in url:
        url = "tcp://" + url
    try:
        parsed = urlparse(url if "://" in url else f"http://{url}")
    except Exception:
        return ""
    port = parsed.port
    if port is None:
        # Infer from scheme
        port = {"http": 80, "https": 443, "ftp": 21, "ssh": 22}.get(parsed.scheme, 0)
    return PORT_TO_SERVICE.get(port, "other")


def _read_engagement_findings(db_path: Path) -> tuple[int, list[tuple[str, str]]]:
    """Return (host_count_distinct, list of (target_host_or_service, vuln_type))."""
    if not db_path.exists():
        return 0, []
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        cur = conn.execute("SELECT target, vuln_type FROM findings")
        rows = [(r["target"], r["vuln_type"]) for r in cur if r["target"]]
        # Distinct host count via the scope table, the canonical denominator
        cur2 = conn.execute("SELECT COUNT(DISTINCT target) FROM scope WHERE in_scope = 1")
        n_hosts = int(cur2.fetchone()[0] or 0)
        conn.close()
        return n_hosts, rows
    except sqlite3.OperationalError as e:
        logger.warning(f"could not read {db_path}: {e}")
        return 0, []


def aggregate_findings(engagement_paths: list[Path]) -> tuple[dict[str, int], dict[str, int], int]:
    """Walk every engagement DB, return (service_finding_count, service_host_count, total_engagements_with_data)."""
    findings_per_service: dict[str, int] = defaultdict(int)
    hosts_per_service: dict[str, int] = defaultdict(int)
    engagements_with_data = 0

    for db in engagement_paths:
        n_hosts, rows = _read_engagement_findings(db)
        if not rows:
            continue
        engagements_with_data += 1

        # Hosts per service, best-effort distribution. We don't know which
        # of the engagement's hosts ran which service, so we approximate:
        # each service that produced findings is credited with one host per
        # finding observed (caps at n_hosts).
        per_service_findings: dict[str, int] = defaultdict(int)
        for target, vuln in rows:
            svc = _service_from_url(target)
            if not svc or svc == "other":
                continue
            per_service_findings[svc] += 1
            findings_per_service[svc] += 1

        for svc, n in per_service_findings.items():
            hosts_per_service[svc] += min(n, max(n_hosts, 1))

    return dict(findings_per_service), dict(hosts_per_service), engagements_with_data


# ═══════════════════════════════════════════
# Bayesian smoothing
# ═══════════════════════════════════════════


def _smoothed_posterior(prior: float, observations_pos: int, observations_total: int,
                         strength: float = DEFAULT_PRIOR_STRENGTH) -> float:
    """
    Beta-prior smoothing: posterior = (α + obs_pos) / (α + β + obs_total)
    with α = prior * strength, β = (1 - prior) * strength.

    With strength=10 the bootstrap value contributes 10 pseudo-observations,
    so the posterior only shifts meaningfully after a comparable amount
    of real data has accumulated.
    """
    alpha = prior * strength
    beta = (1 - prior) * strength
    return (alpha + observations_pos) / (alpha + beta + observations_total)


# ═══════════════════════════════════════════
# Confidence-calibration fitting
#
# The bootstrap priors ship a hand-tuned calibration_curve + source_weights
# (data/models/priors_bootstrap.json). They are sane and monotone, but they are
# not fit from data. When an operator has accumulated labelled findings, ones a
# human marked verified/fixed (a true positive) or false_positive, we fit an
# HONEST, data-grounded calibration instead: per-source reliability
# (Beta-smoothed empirical P(true | source)) and a monotone calibration curve
# (isotonic regression of the source-weighted confidence onto the observed
# outcome, sampled at the calibrator's 11 knots). The fit is ADOPTED only when it
# is at least as well calibrated as the bootstrap on a held-out split (no higher
# Expected Calibration Error), so a thin or noisy history can never make the
# calibrator worse. Everything degrades cleanly to the bootstrap.
# ═══════════════════════════════════════════

# Minimum labelled findings (with BOTH classes present) before a data fit is even
# attempted; below this the bootstrap curve is kept. Conservative on purpose: a
# curve fit on a handful of points is worse than a sane hand-tuned one.
MIN_CALIBRATION_SAMPLES = 200
MIN_PER_CLASS = 20
_CURVE_KNOTS = [round(0.1 * i, 1) for i in range(11)]  # 0.0 .. 1.0


def calibration_metrics(pairs: list[tuple[float, int]], n_bins: int = 10) -> dict[str, float]:
    """Reliability of predicted probabilities against binary outcomes.

    ``pairs`` is ``(predicted_probability, outcome)`` with outcome in {0, 1}.
    Returns the Expected Calibration Error (ECE, the sample-weighted mean gap
    between predicted confidence and observed accuracy across equal-width bins),
    the Maximum Calibration Error (MCE), and the Brier score (mean squared error
    of the probability). Lower is better for all three; an empty input is zeros.
    """
    n = len(pairs)
    if n == 0:
        return {"ece": 0.0, "mce": 0.0, "brier": 0.0, "n": 0, "n_pos": 0}
    brier = sum((p - y) ** 2 for p, y in pairs) / n
    bins = [[0.0, 0.0, 0.0] for _ in range(n_bins)]  # sum_p, sum_y, count
    for p, y in pairs:
        idx = min(n_bins - 1, max(0, int(p * n_bins)))
        bins[idx][0] += p
        bins[idx][1] += y
        bins[idx][2] += 1
    ece = 0.0
    mce = 0.0
    for sum_p, sum_y, count in bins:
        if count == 0:
            continue
        gap = abs(sum_p / count - sum_y / count)
        ece += (count / n) * gap
        mce = max(mce, gap)
    n_pos = sum(1 for _, y in pairs if y)
    return {"ece": round(ece, 4), "mce": round(mce, 4), "brier": round(brier, 4),
            "n": n, "n_pos": n_pos}


def fit_calibration_curve(pairs: list[tuple[float, int]]) -> Optional[list[list[float]]]:
    """Fit a monotone calibration curve from ``(confidence, outcome)`` pairs.

    Uses isotonic regression (the standard non-parametric monotone calibrator) to
    map a confidence onto the empirical probability of a true positive, then
    samples it at the 11 knots the calibrator interpolates over. Returns ``None``
    when there are too few samples or only one outcome class (nothing to fit).
    """
    if len(pairs) < MIN_CALIBRATION_SAMPLES:
        return None
    if len({y for _, y in pairs}) < 2:
        return None
    try:
        from sklearn.isotonic import IsotonicRegression
    except Exception:  # noqa: BLE001 - sklearn optional; keep bootstrap
        return None
    xs = [max(0.0, min(1.0, float(p))) for p, _ in pairs]
    ys = [int(y) for _, y in pairs]
    iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
    iso.fit(xs, ys)
    preds = iso.predict(_CURVE_KNOTS)
    curve: list[list[float]] = []
    prev = 0.0
    for x, yhat in zip(_CURVE_KNOTS, preds):
        y = max(prev, max(0.0, min(0.999, float(yhat))))  # bounded + monotone
        curve.append([float(x), round(y, 4)])
        prev = y
    return curve


def fit_source_weights(by_source: dict[str, tuple[int, int]],
                       bootstrap: dict[str, float],
                       strength: float = DEFAULT_PRIOR_STRENGTH) -> dict[str, float]:
    """Beta-smoothed empirical reliability per calibration source.

    ``by_source`` maps a source key to ``(true_positives, total)``. Each weight is
    the Beta-smoothed posterior P(true | source), with the bootstrap weight as the
    prior mean, so a source with little history stays close to its hand-tuned
    value. Sources absent from the history keep their bootstrap weight.
    """
    out: dict[str, float] = dict(bootstrap)
    for source, (pos, total) in by_source.items():
        prior = bootstrap.get(source, 0.5)
        if total > 0:
            out[source] = round(_smoothed_posterior(prior, pos, total, strength), 3)
    return out


def _curve_interpolate(curve: list[list[float]], x: float) -> float:
    """Piecewise-linear interpolation on a calibration curve, mirroring the live
    calibrator's own interpolation so ECE measured here matches runtime."""
    x = max(0.0, min(1.0, x))
    for i in range(len(curve) - 1):
        x0, y0 = curve[i]
        x1, y1 = curve[i + 1]
        if x0 <= x <= x1:
            t = (x - x0) / (x1 - x0) if x1 != x0 else 0.0
            return y0 + t * (y1 - y0)
    return curve[-1][1] if curve else x


def _predicted_prob(curve: list[list[float]], weights: dict[str, float],
                    raw: float, source: str) -> float:
    """The calibrated probability the live calibrator would assign (curve applied
    to the source-weighted confidence), used to score a curve's calibration."""
    return _curve_interpolate(curve, raw * weights.get(source, 0.5))


def fit_calibration(samples: list[tuple[float, str, int]],
                    boot_curve: list[list[float]],
                    boot_weights: dict[str, float],
                    strength: float = DEFAULT_PRIOR_STRENGTH) -> dict[str, Any]:
    """Fit source weights + an isotonic curve on a train split, then compare the
    fit's calibration (ECE) to the bootstrap's on a held-out split. Adopt the fit
    only when it is at least as well calibrated (never make the calibrator worse).

    Returns ``{"adopt", "curve", "source_weights", "diagnostics"}``. When not
    adopted, ``curve``/``source_weights`` are the bootstrap values unchanged.
    """
    import random

    diagnostics: dict[str, Any] = {
        "n_labeled": len(samples),
        "n_pos": sum(1 for _, _, o in samples if o == 1),
        "n_neg": sum(1 for _, _, o in samples if o == 0),
    }
    rng = random.Random(42)  # nosec B311 # reproducible 75/25 split, not security
    idx = list(range(len(samples)))
    rng.shuffle(idx)
    cut = int(len(idx) * 0.75)
    train = [samples[i] for i in idx[:cut]]
    test = [samples[i] for i in idx[cut:]]
    if len(test) < 40:  # too few to hold out: evaluate in-sample (honest, noted)
        train, test = samples, samples
        diagnostics["split"] = "in_sample"

    by_source: dict[str, list[int]] = {}
    for raw, src, out in train:
        b = by_source.setdefault(src, [0, 0])
        b[0] += out
        b[1] += 1
    fitted_weights = fit_source_weights(
        {k: (v[0], v[1]) for k, v in by_source.items()}, boot_weights, strength)

    curve_pairs = [(max(0.0, min(1.0, raw * fitted_weights.get(src, 0.5))), out)
                   for raw, src, out in train]
    fitted_curve = fit_calibration_curve(curve_pairs)
    if fitted_curve is None:
        diagnostics["fit"] = "insufficient signal to fit a curve"
        return {"adopt": False, "curve": boot_curve,
                "source_weights": boot_weights, "diagnostics": diagnostics}

    m_boot = calibration_metrics(
        [(_predicted_prob(boot_curve, boot_weights, raw, src), out)
         for raw, src, out in test])
    m_fit = calibration_metrics(
        [(_predicted_prob(fitted_curve, fitted_weights, raw, src), out)
         for raw, src, out in test])
    diagnostics.update(
        ece_bootstrap=m_boot["ece"], ece_fitted=m_fit["ece"],
        brier_bootstrap=m_boot["brier"], brier_fitted=m_fit["brier"])
    adopt = m_fit["ece"] <= m_boot["ece"]
    return {
        "adopt": adopt,
        "curve": fitted_curve if adopt else boot_curve,
        "source_weights": fitted_weights if adopt else boot_weights,
        "diagnostics": diagnostics,
    }


def _read_calibration_samples(db_path: Path) -> list[tuple[float, str, int]]:
    """Labelled calibration samples from an engagement DB.

    Returns ``(raw_confidence, calibration_source, outcome)`` for every finding a
    human adjudicated: ``verified`` / ``fixed`` → outcome 1 (a true positive),
    ``false_positive`` → outcome 0. Undecided findings (``open`` /
    ``accepted_risk``) carry no ground-truth label and are skipped. The source is
    recovered from the persisted evidence with the same mapping the live
    calibrator uses, so a fitted curve matches how ``calibrate()`` consumes it.
    """
    if not db_path.exists():
        return []
    try:
        from heaven.vulnscan.calibration import calibration_source
    except Exception:  # noqa: BLE001
        calibration_source = None  # type: ignore[assignment]

    samples: list[tuple[float, str, int]] = []
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        cur = conn.execute(
            "SELECT confidence, status, cve_id, evidence_json FROM findings")
        for r in cur:
            status = (r["status"] or "").lower()
            if status in ("verified", "fixed"):
                outcome = 1
            elif status == "false_positive":
                outcome = 0
            else:
                continue
            try:
                conf = float(r["confidence"] or 0.0)
            except (TypeError, ValueError):
                conf = 0.0
            ev: dict[str, Any] = {}
            if r["evidence_json"]:
                try:
                    parsed = json.loads(r["evidence_json"])
                    if isinstance(parsed, dict):
                        ev = parsed
                except (json.JSONDecodeError, TypeError, ValueError):
                    ev = {}
            source = "heuristic"
            if calibration_source is not None:
                try:
                    source = calibration_source(
                        {"confidence": conf, "cve": r["cve_id"], "evidence": ev})
                except Exception:  # noqa: BLE001 - source is best-effort
                    source = "heuristic"
            samples.append((conf, source, outcome))
        conn.close()
    except sqlite3.OperationalError as e:
        logger.warning(f"could not read calibration samples from {db_path}: {e}")
    return samples


# ═══════════════════════════════════════════
# Entry point
# ═══════════════════════════════════════════


def train_priors(
    engagement_paths: list[Path],
    bootstrap_path: Path,
    out_path: Path,
    prior_strength: float = DEFAULT_PRIOR_STRENGTH,
) -> PriorsTrainingResult:
    """Aggregate, smooth, and emit a learned priors file."""
    if not bootstrap_path.exists():
        raise FileNotFoundError(f"bootstrap priors not found: {bootstrap_path}")

    bootstrap = json.loads(bootstrap_path.read_text(encoding="utf-8"))

    findings_per_svc, hosts_per_svc, eng_with_data = aggregate_findings(engagement_paths)
    total_findings = sum(findings_per_svc.values())

    # Smooth each service prior
    learned_service_priors: dict[str, float] = {}
    updated_count = 0
    for svc, bootstrap_p in bootstrap.get("service_priors", {}).items():
        n_pos = findings_per_svc.get(svc, 0)
        n_total = hosts_per_svc.get(svc, 0)
        if n_total > 0:
            posterior = _smoothed_posterior(bootstrap_p, n_pos, n_total, prior_strength)
            learned_service_priors[svc] = round(posterior, 3)
            updated_count += 1
        else:
            learned_service_priors[svc] = bootstrap_p

    # ── Confidence calibration: data-fit when enough labelled history exists ──
    # Assemble labelled (confidence, source, outcome) samples from the engagement
    # DBs and fit an isotonic curve + per-source reliability. Adopted only if it
    # is at least as well calibrated as the bootstrap on a held-out split; else
    # the hand-tuned bootstrap is kept unchanged. See fit_calibration above.
    cal_samples: list[tuple[float, str, int]] = []
    for db in engagement_paths:
        cal_samples.extend(_read_calibration_samples(db))
    boot_curve = [list(p) for p in bootstrap.get("calibration_curve", [])]
    boot_weights = dict(bootstrap.get("source_weights", {}))
    calibration_curve: list[Any] = boot_curve
    source_weights: dict[str, Any] = boot_weights
    calib_curve_status = "bootstrap (needs labeled TP/FP data + isotonic regression)"
    source_weights_status = "bootstrap (needs per-source success-rate telemetry)"
    cal_diag: dict[str, Any] = {"n_labeled": len(cal_samples)}
    n_pos = sum(1 for _, _, o in cal_samples if o == 1)
    n_neg = sum(1 for _, _, o in cal_samples if o == 0)
    if (len(cal_samples) >= MIN_CALIBRATION_SAMPLES
            and n_pos >= MIN_PER_CLASS and n_neg >= MIN_PER_CLASS):
        fit = fit_calibration(cal_samples, boot_curve, boot_weights, prior_strength)
        cal_diag = fit["diagnostics"]
        if fit["adopt"]:
            calibration_curve = fit["curve"]
            source_weights = fit["source_weights"]
            ece_b = fit["diagnostics"].get("ece_bootstrap")
            ece_f = fit["diagnostics"].get("ece_fitted")
            calib_curve_status = (
                f"learned (isotonic fit on {len(cal_samples)} labelled findings; "
                f"held-out ECE {ece_b} -> {ece_f})")
            source_weights_status = (
                f"learned (Beta-smoothed per-source reliability on "
                f"{len(cal_samples)} labelled findings)")
        else:
            calib_curve_status = (
                f"bootstrap (fit on {len(cal_samples)} labelled findings was not "
                f"better calibrated; kept the hand-tuned curve)")

    learned: dict[str, Any] = {
        "_schema": "heaven.ai.priors.v1",
        "_provenance": {
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "engagement_count": len(engagement_paths),
            "engagements_with_data": eng_with_data,
            "finding_count": total_findings,
            "prior_strength": prior_strength,
            "bootstrap_source": str(bootstrap_path),
            "service_priors_updated": updated_count,
            "calibration": cal_diag,
        },
        "_status_by_section": {
            "service_priors":       "learned (Bayesian-smoothed)",
            "value_weights":        "bootstrap (no learning signal in engagement DB yet)",
            "calibration_curve":    calib_curve_status,
            "source_weights":       source_weights_status,
            "effectiveness_matrix": "bootstrap (needs payload-level attribution in findings)",
            "waf_bypass_priority":  "bootstrap (needs per-bypass success tracking)",
        },
        "service_priors":       learned_service_priors,
        "value_weights":        bootstrap.get("value_weights", {}),
        "calibration_curve":    calibration_curve,
        "source_weights":       source_weights,
        "effectiveness_matrix": bootstrap.get("effectiveness_matrix", {}),
        "waf_bypass_priority":  bootstrap.get("waf_bypass_priority", {}),
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(learned, indent=2), encoding="utf-8")

    return PriorsTrainingResult(
        engagement_count=len(engagement_paths),
        finding_count=total_findings,
        services_observed=len(findings_per_svc),
        service_priors_updated=updated_count,
        out_path=out_path,
        summary={
            "engagements_with_data": eng_with_data,
            "top_services_by_findings": sorted(
                findings_per_svc.items(), key=lambda x: -x[1]
            )[:5],
            "calibration": cal_diag,
        },
    )


def discover_engagement_dbs(*dirs: Path) -> list[Path]:
    """Find all *.db files under the given directories (recursive)."""
    out: list[Path] = []
    for d in dirs:
        if not d.exists():
            continue
        out.extend(sorted(d.rglob("*.db")))
    return out
