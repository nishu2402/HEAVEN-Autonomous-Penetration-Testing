"""
HEAVEN: Core Async Orchestrator
Manages the complete scan lifecycle with dependency-aware task scheduling,
concurrency control, and real-time progress reporting.
"""

from __future__ import annotations

import asyncio
import contextvars
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Coroutine, Optional

from heaven.config import HeavenConfig, ScanMode, get_config
from heaven.feedback import HOST, URL, FeedbackEngine
from heaven.net.egress import client_session as _egress_cs  # egress-routed aiohttp
from heaven.ml.ai_brain import BayesianPrioritiser
# eTLD+1 extraction, shared with auth_scanner via one module so they never drift.
from heaven.utils.domains import registered_domain as _registered_domain
from heaven.utils.logger import get_logger

logger = get_logger("orchestrator")

# Hard per-task timeout for the injection sweep. The scanner is given a soft
# deadline at 90% of this so it returns partial findings before the hard cancel
# (see _injection_scan / scan_for_injections time_budget).
_INJECTION_TIMEOUT_S = 600

# Upper bound on Nuclei's internal self-salvage timeout. Nuclei self-kills at
# this deadline and parses its partial JSONL, so it is a soft cap, not a loss.
# Capping it here stops Nuclei (whose hard task timeout is 30 min, scaled up
# further on a wide/slow scan) from expanding its self-deadline to the entire
# remaining scan budget and monopolising the VULN phase, which starved the
# concurrent injection sweep on a small, fragile target.
_NUCLEI_TIMEOUT_S = 600

# The running task's effective (scope/stealth-scaled) timeout, published per
# task so a fan-out scanner can soft-cap itself well below the orchestrator's
# hard cancel and RETURN partial findings instead of losing them all (the
# orchestrator harvests findings only from COMPLETED tasks). `_run_task` sets it
# inside each task's own contextvars context, which asyncio.wait_for copies into
# the scanner coroutine, so it never leaks between concurrently running tasks.
_CURRENT_EFF_TIMEOUT: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar(
    "heaven_task_eff_timeout", default=None)


def current_task_budget(frac: float = 0.9) -> Optional[float]:
    """Soft fan-out deadline for the running task: ``frac`` of its effective
    timeout, leaving a drain margin before the hard cancel. ``None`` when no task
    context is active (e.g. a scanner called directly in a test), which the
    fan-out helpers treat as "unbounded"."""
    eff = _CURRENT_EFF_TIMEOUT.get()
    return (eff * frac) if eff else None


def _build_coverage_notes(results: "dict[str, TaskResult]",
                          *, cancelled: bool = False) -> list[dict]:
    """Honest coverage caveats from the task results of a finished scan.

    Two silent-miss cases, both rendered by the CLI and the report:
      * a fan-out scanner that COMPLETED but hit its soft time budget, it
        salvaged the findings it gathered in time, yet its coverage is PARTIAL
        (it signals this with ``budget_exhausted`` + ``urls_audited`` /
        ``urls_requested`` in its result data);
      * a task that FAILED or timed out, it contributed ZERO findings, so its
        whole surface is absent from the report.

    When the operator cancelled the scan, the per-task failure notes are skipped
    (a scan-wide stop makes partial coverage obvious and would otherwise flood
    the report with a note per unfinished task); budget-salvage notes are still
    emitted because those tasks did complete with real partial results.
    """
    notes: list[dict] = []
    for res in results.values():
        data = res.data if isinstance(getattr(res, "data", None), dict) else {}
        if res.state == TaskState.COMPLETED and data.get("budget_exhausted"):
            aud = data.get("urls_audited")
            req = data.get("urls_requested")
            scope = (f"{aud} of {req}" if (aud is not None and req) else "part of the")
            notes.append({
                "type": "scanner_time_budget",
                "scanner": res.name,
                "urls_audited": aud,
                "urls_requested": req,
                "impact": (
                    f"{res.name} reached its time budget after auditing {scope} "
                    "target(s); the remaining targets were not scanned. The findings "
                    "it did return are complete and accurate, but this scanner's "
                    "coverage is PARTIAL on this host"),
                "remediation": (
                    "re-run with a longer per-task timeout (a wider scope / "
                    "aggressive mode already scales it up), or lower the stealth "
                    "level so the host answers faster, to cover the rest"),
            })
            continue
        # Only a FAILED task (a timeout is recorded as FAILED, see _run_task) is a
        # miss. SKIPPED is intentional (mode/scope/dependency); CANCELLED only on a
        # scan-wide stop.
        if cancelled or res.state != TaskState.FAILED:
            continue
        err = str(getattr(res, "error", "") or "").strip()
        reason = "timed out" if ("timeout" in err.lower() or "timed out" in err.lower()) \
            else "failed"
        notes.append({
            "type": "scanner_incomplete",
            "scanner": res.name,
            "state": res.state.value,
            "error": err or None,
            "impact": (
                f"{res.name} {reason} and contributed no findings; its coverage is "
                "MISSING from this report. A clean result here means the scanner did "
                "not run to completion, not that the target is clean"
                + (f" ({err})" if err else "")),
            "remediation": (
                "re-run the scan (optionally with a longer timeout or lower stealth "
                f"level) so {res.name} completes and its surface is covered"),
        })
    return notes


def _scan_domains(targets: dict) -> list[str]:
    """Registered domain names to run domain-level DNS checks against.

    Domain-level lookups, DNS enumeration (records/subdomains), SPF/DMARC/DKIM,
    DNSSEC, tenant recon, only make sense against a real domain name. The CLI and
    API both drop plain hostnames into the ``ips`` bucket (it carries "IPs,
    hostnames, or CIDRs"), so a scan of ``--target example.com`` used to reach the
    DNS task with an empty domain list and enumerate nothing. This gathers domains
    from every source that can carry a hostname, the explicit ``domains`` bucket,
    URL hosts, and hostnames living in ``ips``, collapsing each to its registered
    domain (eTLD+1). IP literals, ``localhost`` and single-label hosts are dropped
    by :func:`_registered_domain`, so we never fire DNS record lookups at them.
    """
    from urllib.parse import urlparse

    out: list[str] = []

    def _add(host: str) -> None:
        if host and host not in out:
            out.append(host)

    # Explicit domains are honoured as given (a user who names sub.example.com
    # wants that zone), only normalised for case / trailing dot.
    for d in targets.get("domains", []) or []:
        _add(str(d).strip().rstrip(".").lower())
    # URL hosts and hostnames in the ips bucket collapse to their registered
    # domain, that is where MX/NS/SOA/TXT records and the subdomain space live.
    for u in targets.get("urls", []) or []:
        reg = _registered_domain(urlparse(str(u)).hostname or "")
        if reg:
            _add(reg)
    for ip in targets.get("ips", []) or []:
        reg = _registered_domain(str(ip))
        if reg:
            _add(reg)
    return out


class TaskState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class ScanPhase(str, Enum):
    INIT = "init"
    RECON = "recon"
    AI_PARSE = "ai_parse"               # Layer B: LLM digests raw recon → AssetProfile
    AD_RECON = "ad_recon"
    IOT_SCAN = "iot_scan"
    VULN_SCAN = "vuln_scan"
    API_SCAN = "api_scan"
    CONTAINER_SCAN = "container_scan"
    DYNAMIC_FOLLOWUP = "dynamic_followup"  # Closed-loop: scan hosts the run itself surfaced
    VALIDATION = "validation"
    AI_TRIAGE = "ai_triage"             # Layer E: LLM borderline FP review
    AI_PLAN = "ai_plan"                 # Layer D: LLM proposes attack chains from confirmed findings
    EXPLOIT_PROOF = "exploit_proof"     # Auto-confirm high-confidence findings via sqlmap / RCE canary / SSRF callback
    POST_EX = "post_ex"                 # Auto-chain linpeas / cred-reuse from initial-access findings
    ML_SCORING = "ml_scoring"
    MITRE_MAPPING = "mitre_mapping"
    REPORTING = "reporting"
    DONE = "done"


@dataclass
class TaskResult:
    """Result of a single orchestrator task."""
    task_id: str
    name: str
    state: TaskState
    duration_ms: float = 0.0
    data: Any = None
    error: Optional[str] = None
    items_processed: int = 0


@dataclass
class ScanProgress:
    """Real-time scan progress tracking."""
    scan_id: str
    phase: ScanPhase = ScanPhase.INIT
    total_tasks: int = 0
    completed_tasks: int = 0
    failed_tasks: int = 0
    current_task: str = ""
    start_time: float = field(default_factory=time.time)
    findings_count: int = 0
    assets_discovered: int = 0
    vulns_found: int = 0
    # task_id -> (started_at, timeout_seconds) for tasks currently in flight, so
    # a running task contributes genuine, time-based partial progress instead of
    # the bar jumping only when whole tasks finish.
    running: dict = field(default_factory=dict)
    # Weighted-progress accounting. Every task is weighted by its expected cost
    # (a clamp of its timeout) so the bar tracks *work done*, not task count,
    # otherwise the many cheap recon tasks race the bar to ~50% and the few
    # heavy scan tasks then crawl it 50→100 ("fast then slow"). These are
    # populated by the orchestrator; when they are zero (e.g. a ScanProgress
    # built directly in a unit test) progress_pct falls back to the task-count
    # estimate so existing behaviour is preserved.
    total_weight: float = 0.0
    completed_weight: float = 0.0

    @staticmethod
    def task_weight(timeout: Optional[float]) -> float:
        """Expected-cost weight for a task, from its timeout.

        Heavier tasks (bigger timeouts, deep scans, fuzzers) weigh more than
        trivial checks, so the bar advances in proportion to real work. Clamped
        to ``[20, 600]`` so a single very-long task can't dominate and a tiny
        check still registers.
        """
        try:
            t = float(timeout) if timeout else 60.0
        except (TypeError, ValueError):
            t = 60.0
        return min(600.0, max(20.0, t))

    @property
    def progress_pct(self) -> float:
        now = time.time()
        if self.total_weight > 0:
            # Weighted, time-linear progress. A running task earns its *actual*
            # elapsed seconds (capped at 95% of its weight, so the last sliver
            # lands only on real completion); a finished task contributes its
            # full weight. Because credit and weight are both in ~seconds, this
            # tracks the fraction of expected work-time completed, smooth and
            # honest, never a fabricated animation.
            running_credit = 0.0
            for started_at, timeout in self.running.values():
                weight = self.task_weight(timeout)
                running_credit += min(0.95 * weight, max(0.0, now - started_at))
            done = self.completed_weight + running_credit
            pct = done / self.total_weight * 100.0
            return max(0.0, min(99.0, pct))

        # ── Legacy task-count fallback (no weights populated) ──────────────
        if self.total_tasks == 0:
            return 0.0
        running_frac = 0.0
        for started_at, timeout in self.running.values():
            expected = max(10.0, min(float(timeout) if timeout else 60.0, 60.0))
            running_frac += min(0.9, max(0.0, (now - started_at) / expected))
        pct = (self.completed_tasks + running_frac) / self.total_tasks * 100.0
        # Never show a premature 100, the final 100 is set once run() returns.
        return max(0.0, min(99.0, pct))

    @property
    def elapsed_seconds(self) -> float:
        return time.time() - self.start_time

    @property
    def eta_seconds(self) -> Optional[float]:
        """Estimated seconds remaining, or ``None`` when it is too early to tell.

        A straight linear extrapolation from observed progress: at fraction
        ``f`` after ``elapsed`` seconds, the whole run is projected at
        ``elapsed / f`` and the remainder is the difference. Honest and
        self-correcting, it tightens as the scan proceeds. Suppressed for the
        first few percent / seconds where the estimate is meaningless.
        """
        pct = self.progress_pct
        elapsed = self.elapsed_seconds
        if pct < 3.0 or elapsed < 4.0:
            return None
        frac = pct / 100.0
        if frac <= 0:
            return None
        remaining = elapsed / frac - elapsed
        if remaining < 0:
            return 0.0
        # Cap absurd early extrapolations so the UI never shows a wild number.
        return round(min(remaining, 6 * 3600.0), 0)

    def to_dict(self) -> dict:
        eta = self.eta_seconds
        return {
            "scan_id": self.scan_id,
            "phase": self.phase.value,
            "progress": round(self.progress_pct, 1),
            "completed": self.completed_tasks,
            "total": self.total_tasks,
            "failed": self.failed_tasks,
            "current_task": self.current_task,
            "elapsed_s": round(self.elapsed_seconds, 1),
            "eta_s": round(eta, 0) if eta is not None else None,
            "findings": self.findings_count,
            "assets": self.assets_discovered,
            "vulns": self.vulns_found,
        }


@dataclass
class OrchestratorTask:
    """A task node in the execution graph."""
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    name: str = ""
    phase: ScanPhase = ScanPhase.RECON
    coro_factory: Optional[Callable[..., Coroutine]] = None
    kwargs: dict = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    state: TaskState = TaskState.PENDING
    result: Optional[TaskResult] = None
    concurrency_group: str = "default"
    timeout: float = 300.0  # 5 min default


class ScanOrchestrator:
    """
    Central async orchestrator for HEAVEN scan lifecycle.

    Features:
    - Dependency-aware task graph execution
    - Per-segment concurrency pools (network=500, web=100, cloud=50)
    - Real-time progress via callback/websocket
    - Graceful cancellation and timeout handling
    - Phase-based execution: RECON → VULN_SCAN → VALIDATION → ML_SCORING → REPORTING
    """

    def __init__(self, config: Optional[HeavenConfig] = None,
                 checkpoint_store=None, resume_scan_id: Optional[str] = None,
                 scan_mode: Optional[ScanMode] = None):
        self.config = config or get_config()
        # The active scan mode decides which tasks are registered. FULL runs
        # every module; a focused mode (WEB/NETWORK/API/…) registers only the
        # tasks tagged for it, so each mode is a genuine, targeted scan rather
        # than the full pipeline with a different label. An explicit arg wins
        # over config so concurrent API scans never race on the shared singleton.
        self.active_mode: ScanMode = scan_mode or self.config.scan_mode or ScanMode.FULL
        # Use the resumed scan_id if provided so checkpoints line up
        self.scan_id = resume_scan_id or str(uuid.uuid4())
        self.tasks: dict[str, OrchestratorTask] = {}
        self.results: dict[str, TaskResult] = {}
        self.progress = ScanProgress(scan_id=self.scan_id)
        self._cancelled = False
        self._progress_callbacks: list[Callable[[ScanProgress], Any]] = []
        self._finding_callbacks: list[Callable[[dict], Any]] = []
        # Per-task asyncio.Event so dep waiters can be unblocked on completion
        # without busy-polling.
        self._task_done_events: dict[str, asyncio.Event] = {}

        # Checkpoint store, if set, each task's terminal state is persisted.
        # On resume, completed tasks are skipped.
        self._prioritiser = BayesianPrioritiser()
        self.priority_targets: list[str] = []
        self.net_task_id: Optional[str] = None
        self._injected_service_keys: set[str] = set()
        # The shared targets dict (set by build_full_scan). After RECON the
        # orchestrator appends web URLs it derives from discovered open HTTP(S)
        # ports into this same dict, so the web vuln scanners run against a
        # bare-IP target that turned out to host a web app. `_auth_cfg` carries
        # any authenticated session so the derived-URL crawl stays logged in.
        self.scan_targets: dict[str, Any] = {}
        self._auth_cfg: Optional[dict] = None
        # Closed-loop feedback: as later phases surface fresh hosts / JS-derived
        # endpoints / credentials, the engine distils them into new, in-scope
        # scan inputs and the run acts on them in the DYNAMIC_FOLLOWUP phase.
        # Initialised lazily from build_full_scan (needs the targets dict).
        self.feedback: Optional[FeedbackEngine] = None
        self._followup_hosts: set[str] = set()  # hosts already given a follow-on task
        # Shared out-of-band (OAST) collaborator for the whole run. The OOB
        # SSRF/XXE/cmdi task and the injection task's DNS-exfil blind-SQLi probe
        # use the SAME listener, so there is a single DNS bind (two separate
        # listeners would collide on the DNS port and one would silently degrade
        # to HTTP-only). Started lazily on first use, building an orchestrator
        # must bind no socket, since the test suite builds many, and stopped in
        # run()'s teardown. The bug-bounty routable profile is what makes the
        # operator export HEAVEN_OAST_DNS_ZONE / HEAVEN_OAST_PUBLIC_IP, which
        # from_env() reads to activate the DNS channel.
        self._oast = None
        self._oast_lock = asyncio.Lock()
        self._oast_started = False
        # Web/vuln task timeouts scale up for slower / quieter / wider scans, so a
        # rate-limiting real-world host does not trip the old fixed caps mid-scan
        # and lose the task's partial work. Set from stealth + scope in
        # build_full_scan; 1.0 means no change. The per-phase deadline in
        # _execute_phase reads the SAME effective timeout, so the two never drift.
        self._web_timeout_scale: float = 1.0
        # Per-phase hard ceiling = slowest effective task timeout * factor + margin.
        # This is the backstop that guarantees a scan can never hang forever, even
        # when a task's own cancellation stalls (e.g. aiohttp/TLS teardown against
        # an unresponsive target). Generous by design, it force-finalises stuck
        # work, it does not curtail healthy work. Tunable so tests can drive it fast.
        self._phase_deadline_factor: float = 1.5
        self._phase_deadline_margin: float = 180.0
        # Optional overall wall-clock budget for the ENTIRE scan, in seconds
        # (0.0 = unlimited, the default, normal scans are never truncated). When
        # positive, run() stops launching new phases once the budget is spent and
        # _execute_phase caps each phase to the time remaining, so the scan always
        # FINALISES with the findings it has already collected instead of being
        # killed by an outer hard timeout (e.g. a CI harness' subprocess timeout
        # that would otherwise SIGKILL the process and lose every finding). This is
        # the global companion to the per-phase deadline above: that bounds any one
        # phase; this bounds their sum. Set from HEAVEN_SCAN_DEADLINE in
        # build_full_scan, or directly by a caller / test.
        self._scan_budget_s: float = 0.0

        self._checkpoint_store = checkpoint_store
        self._resumed_checkpoints: dict[str, dict] = {}
        if checkpoint_store and resume_scan_id:
            try:
                self._resumed_checkpoints = checkpoint_store.load_checkpoints(resume_scan_id)
                if self._resumed_checkpoints:
                    logger.info(
                        f"Resuming scan {resume_scan_id}: "
                        f"{len(self._resumed_checkpoints)} prior task(s) on disk"
                    )
            except Exception as e:
                logger.warning(f"Could not load checkpoints for resume: {e}")

        # Concurrency semaphores per segment
        self._semaphores = {
            "network": asyncio.Semaphore(self.config.scanner.net_concurrency),
            "web": asyncio.Semaphore(self.config.scanner.web_concurrency),
            "cloud": asyncio.Semaphore(self.config.scanner.cloud_concurrency),
            "default": asyncio.Semaphore(200),
            "ml": asyncio.Semaphore(10),
        }

    async def get_oast(self):
        """Lazily start and return the run's shared OAST collaborator.

        Returns ``None`` when a collaborator cannot be started (no socket). The
        DNS channel activates only when ``HEAVEN_OAST_DNS_ZONE`` is set; the
        listener binds loopback by default, which already covers localhost/lab
        targets. Safe to call from several tasks concurrently, the first caller
        starts the listener under the lock, the rest get the same instance.
        """
        async with self._oast_lock:
            if self._oast_started:
                return self._oast
            self._oast_started = True
            try:
                from heaven.vulnscan.oast import OASTListener
                self._oast = OASTListener.from_env().start()
                if getattr(self._oast, "dns_enabled", False):
                    logger.info(
                        "OAST DNS channel active (zone %s), blind DNS-exfil "
                        "SSRF/RCE/SQLi provable", self._oast.dns_zone)
            except OSError as e:
                logger.debug("shared OAST collaborator unavailable (%s)", e)
                self._oast = None
            return self._oast

    def _stop_oast(self) -> None:
        """Stop the shared collaborator if it was started (run() teardown)."""
        if self._oast is not None:
            try:
                self._oast.stop()
            except Exception:  # noqa: BLE001 - teardown must never fail a scan
                logger.debug("suppressed OAST stop error", exc_info=True)
            self._oast = None

    def add_task(
        self,
        name: str,
        coro_factory: Callable[..., Coroutine],
        phase: ScanPhase = ScanPhase.RECON,
        depends_on: Optional[list[str]] = None,
        concurrency_group: str = "default",
        timeout: float = 300.0,
        modes: Optional[frozenset[ScanMode]] = None,
        **kwargs,
    ) -> Optional[str]:
        """Register a task in the execution graph. Returns task ID, or ``None``
        if the task is skipped because it does not belong to the active scan
        mode.

        ``modes`` is the set of scan modes this task belongs to; ``None`` means
        "every mode". In FULL mode every task registers. In a focused mode a
        task whose ``modes`` set excludes the active mode is skipped, so callers
        that store the returned id may get ``None``, that is expected and is
        filtered out of any ``depends_on`` list automatically.
        """
        if (
            modes is not None
            and self.active_mode is not ScanMode.FULL
            and self.active_mode not in modes
        ):
            logger.debug(f"Task skipped (mode {self.active_mode.value}): {name}")
            return None

        # Drop dependency ids that were skipped (None) or never registered
        # (a prerequisite that belongs to a different mode). A dependent task
        # then simply waits on whichever of its prerequisites are present.
        resolved_deps = [d for d in (depends_on or []) if d and d in self.tasks]

        task = OrchestratorTask(
            name=name,
            phase=phase,
            coro_factory=coro_factory,
            kwargs=kwargs,
            depends_on=resolved_deps,
            concurrency_group=concurrency_group,
            timeout=timeout,
        )
        self.tasks[task.id] = task
        self._task_done_events[task.id] = asyncio.Event()
        self.progress.total_tasks += 1
        self.progress.total_weight += ScanProgress.task_weight(timeout)
        logger.debug(f"Task registered: {name} (id={task.id}, phase={phase.value})")
        return task.id

    def _effective_timeout(self, task: "OrchestratorTask") -> float:
        """The task's real deadline after scope/stealth scaling.

        Web-facing tasks (crawl/fuzz/injection/auth/…) get more wall-clock on a
        slow or rate-limiting host or a wide scan (``_web_timeout_scale``). The
        network task self-scales its own timeout already, so it is left alone.
        Both ``_run_task`` (the per-task cap) and ``_execute_phase`` (the phase
        ceiling) call this, so a scaled task can never outrun its phase.
        """
        base = float(task.timeout or 0.0)
        scale = getattr(self, "_web_timeout_scale", 1.0) or 1.0
        if scale != 1.0 and task.id != self.net_task_id and (
            task.concurrency_group == "web" or task.phase == ScanPhase.VULN_SCAN
        ):
            return base * scale
        return base

    def on_progress(self, callback: Callable[[ScanProgress], Any]) -> None:
        """Register a progress callback (fired on task start, task completion,
        and on a periodic heartbeat while tasks are in flight)."""
        self._progress_callbacks.append(callback)

    async def _emit_progress(self) -> None:
        """Fire every registered progress callback with the current snapshot."""
        for cb in self._progress_callbacks:
            try:
                ret = cb(self.progress)
                if asyncio.iscoroutine(ret):
                    await ret
            except Exception as e:
                logger.debug(f"Progress callback error: {e}")

    async def _progress_heartbeat(self, interval: float = 2.0) -> None:
        """Emit a progress snapshot on a fixed cadence while tasks are running,
        so the bar keeps advancing during a single long task (e.g. an nmap
        sweep) instead of freezing between completions. Read-only and honest,
        it just re-reads the elapsed-time-based estimate."""
        try:
            while True:
                await asyncio.sleep(interval)
                if self.progress.running:
                    await self._emit_progress()
        except asyncio.CancelledError:
            return

    def on_finding(self, callback: Callable[[dict], Any]) -> None:
        """Register a callback fired for each new finding discovered during the scan."""
        self._finding_callbacks.append(callback)

    def cancel(self) -> None:
        """Request graceful cancellation of the scan."""
        self._cancelled = True
        logger.warning("Scan cancellation requested")

    async def _run_task(self, task: OrchestratorTask) -> TaskResult:
        """Execute a single task with concurrency control and timeout."""
        sem = self._semaphores.get(task.concurrency_group, self._semaphores["default"])

        # Resume short-circuit: if this task previously completed, replay it
        prior = self._resumed_checkpoints.get(task.id) if self._resumed_checkpoints else None
        if prior and prior.get("state") == "completed":
            logger.info(f"⏵ {task.name} skipped (resumed from checkpoint)")
            result = TaskResult(
                task_id=task.id, name=task.name,
                state=TaskState.COMPLETED, duration_ms=0.0,
                data=prior.get("result"),
            )
            task.state = TaskState.COMPLETED
            task.result = result
            self.results[task.id] = result
            evt = self._task_done_events.get(task.id)
            if evt:
                evt.set()
            return result

        async with sem:
            if self._cancelled:
                result = TaskResult(
                    task_id=task.id, name=task.name,
                    state=TaskState.CANCELLED,
                )
                task.state = TaskState.CANCELLED
                task.result = result
                self.results[task.id] = result
                evt = self._task_done_events.get(task.id)
                if evt:
                    evt.set()
                self._maybe_checkpoint(task, result)
                return result

            task.state = TaskState.RUNNING
            self.progress.current_task = task.name
            start = time.time()
            # Effective (scope/stealth-scaled) deadline, the same value the phase
            # ceiling uses, so a scaled task never outruns its phase.
            eff_timeout = self._effective_timeout(task)
            # Publish this task's effective deadline so a fan-out scanner can
            # soft-cap itself (current_task_budget) and return partial findings
            # before the hard wait_for cancel below. Set inside this task's own
            # context (each task is its own ensure_future), so it never bleeds
            # into a concurrently running task.
            _CURRENT_EFF_TIMEOUT.set(eff_timeout)
            # Register as in-flight so it earns time-based partial progress, and
            # push an immediate update so the bar reacts the moment work starts.
            self.progress.running[task.id] = (start, eff_timeout)
            await self._emit_progress()

            MAX_RETRIES = 2
            retry_count = 0
            last_error = None
            result_data = None
            timed_out = False

            while retry_count <= MAX_RETRIES:
                try:
                    if task.coro_factory is None:
                        raise RuntimeError(f"Task '{task.name}' has no coro_factory")
                    result_data = await asyncio.wait_for(
                        task.coro_factory(**task.kwargs),
                        timeout=eff_timeout,
                    )
                    last_error = None
                    break
                except asyncio.TimeoutError:
                    last_error = f"Timeout after {eff_timeout:.0f}s"
                    timed_out = True
                    break  # Don't retry timeouts
                except Exception as e:
                    last_error = str(e)
                    if retry_count < MAX_RETRIES:
                        wait = 5 * (2 ** retry_count)
                        logger.warning(f"↻ Retrying {task.name} in {wait}s (attempt {retry_count+1}/{MAX_RETRIES})")
                        await asyncio.sleep(wait)
                    retry_count += 1

            duration = (time.time() - start) * 1000
            # No longer in flight, its credit converts to a full completed unit.
            self.progress.running.pop(task.id, None)

            if last_error is None:
                result = TaskResult(
                    task_id=task.id,
                    name=task.name,
                    state=TaskState.COMPLETED,
                    duration_ms=duration,
                    data=result_data,
                )
                task.state = TaskState.COMPLETED
                logger.info(f"✓ {task.name} completed in {duration:.0f}ms")
            else:
                result = TaskResult(
                    task_id=task.id, name=task.name,
                    state=TaskState.FAILED, duration_ms=duration,
                    error=last_error,
                )
                task.state = TaskState.FAILED
                if timed_out:
                    logger.error(f"✗ {task.name} timed out after {eff_timeout:.0f}s")
                else:
                    logger.error(f"✗ {task.name} failed after {retry_count} attempt(s): {last_error}")

            # Fire finding callbacks for any findings produced by this task
            if last_error is None and result_data and isinstance(result_data, dict):
                new_findings = []
                for key in ("vulnerabilities", "findings", "candidates", "validated_findings"):
                    for f in result_data.get(key, []):
                        if isinstance(f, dict):
                            new_findings.append(f)
                for f in new_findings:
                    for cb in self._finding_callbacks:
                        try:
                            cb_ret = cb(f)
                            if asyncio.iscoroutine(cb_ret):
                                await cb_ret
                        except Exception as e:
                            logger.debug(f"Finding callback error: {e}")
                if new_findings:
                    self.progress.findings_count += len(new_findings)
                    self.progress.vulns_found += sum(
                        1 for f in new_findings
                        if f.get("severity", "info").lower() in ("critical", "high")
                    )
                asset_count = (
                    len(result_data.get("hosts", []))
                    + len(result_data.get("endpoints", []))
                    + len(result_data.get("assets", []))
                )
                if asset_count:
                    self.progress.assets_discovered += asset_count

            task.result = result
            self.results[task.id] = result
            # Wake any tasks waiting on us as a dependency
            evt = self._task_done_events.get(task.id)
            if evt:
                evt.set()
            # Persist for resume
            self._maybe_checkpoint(task, result)
            return result

    def _maybe_checkpoint(self, task: "OrchestratorTask", result: "TaskResult") -> None:
        """Persist task state to checkpoint store if one is configured."""
        if not self._checkpoint_store:
            return
        try:
            # Only persist serializable result data, raw objects might not encode
            persistable = result.data
            if persistable is not None and not isinstance(persistable, (dict, list, str, int, float, bool)):
                persistable = None
            self._checkpoint_store.checkpoint_task(
                self.scan_id, task.id, task.name, task.state.value,
                result={"data": persistable, "duration_ms": result.duration_ms,
                        "error": result.error},
            )
        except Exception as e:
            logger.debug(f"Checkpoint write failed (non-fatal): {e}")

    async def _wait_for_dependencies(self, task: OrchestratorTask) -> bool:
        """Wait for all dependencies to complete. Returns False if any failed."""
        for dep_id in task.depends_on:
            dep_task = self.tasks.get(dep_id)
            if dep_task is None:
                logger.warning(f"Unknown dependency {dep_id} for task {task.name}")
                continue

            done_event = self._task_done_events.get(dep_id)
            if done_event is None:
                # Should never happen, but be defensive
                logger.warning(f"No done-event for dep {dep_id}; falling back to poll")
                while dep_task.state in (TaskState.PENDING, TaskState.RUNNING):
                    if self._cancelled:
                        return False
                    await asyncio.sleep(0.1)
            else:
                # Race the cancellation flag against the dep's done event
                while not done_event.is_set():
                    if self._cancelled:
                        return False
                    try:
                        await asyncio.wait_for(done_event.wait(), timeout=1.0)
                    except asyncio.TimeoutError:
                        continue

            if dep_task.state == TaskState.FAILED:
                logger.warning(f"Dependency {dep_task.name} failed; skipping {task.name}")
                return False

        return True

    def _inject_service_tasks(self, net_data: dict) -> None:
        """Inject follow-on tasks based on services discovered during RECON."""
        hosts = net_data.get("hosts", [])
        derived_web_urls: list[str] = []
        for host in hosts:
            ip = host.get("ip", "") or host.get("host", "")
            for port_info in host.get("open_ports", []):
                port = port_info.get("port", 0)
                service = (port_info.get("service") or "").lower()
                task_key = f"dynamic_{ip}_{port}"
                if task_key in self._injected_service_keys:
                    continue
                self._injected_service_keys.add(task_key)

                if "ssh" in service or port == 22:
                    async def _ssh_check(ip=ip, port=port, **kw):
                        try:
                            from heaven.vulnscan.advanced_attacks import CredentialSprayer
                            import aiohttp
                            async with _egress_cs(
                            timeout=aiohttp.ClientTimeout(total=25, connect=10)) as session:
                                sprayer = CredentialSprayer()
                                return await sprayer.spray(session, f"ssh://{ip}:{port}")
                        except Exception:
                            return {}
                    self.add_task(f"SSH Credential Check {ip}:{port}", _ssh_check,
                                  phase=ScanPhase.VULN_SCAN, timeout=120)

                    # Credential-free crypto posture audit: parse the server's
                    # KEXINIT and flag weak host-key / kex / cipher / MAC algorithms
                    # (ssh-dss, ssh-rsa SHA-1, 3DES/RC4/CBC, MD5/SHA-1 MACs). This
                    # is the deep SSH finding class scanners like ssh-audit report.
                    async def _ssh_crypto_audit(ip=ip, port=port, **kw):
                        try:
                            from heaven.vulnscan.ssh_audit import scan_ssh
                            return await scan_ssh(ip, port)
                        except Exception:
                            return {}
                    self.add_task(f"SSH Crypto Audit {ip}:{port}", _ssh_crypto_audit,
                                  phase=ScanPhase.VULN_SCAN, timeout=60)

                elif port in (445, 139) or "smb" in service or "microsoft-ds" in service:
                    async def _smb_enum(ip=ip, **kw):
                        try:
                            from heaven.recon.ad_scanner import scan_active_directory
                            return await scan_active_directory(dc_host=ip)
                        except Exception:
                            return {}
                    self.add_task(f"SMB Enumeration {ip}", _smb_enum,
                                  phase=ScanPhase.AD_RECON, timeout=180)

                elif port == 3389 or "rdp" in service or "ms-wbt-server" in service:
                    async def _rdp_check(ip=ip, port=port, **kw):
                        try:
                            from heaven.vulnscan.advanced_attacks import CredentialSprayer
                            import aiohttp
                            async with _egress_cs(
                            timeout=aiohttp.ClientTimeout(total=25, connect=10)) as session:
                                sprayer = CredentialSprayer()
                                return await sprayer.spray(session, f"http://{ip}:{port}")
                        except Exception:
                            return {}
                    self.add_task(f"RDP Default Credentials {ip}", _rdp_check,
                                  phase=ScanPhase.VULN_SCAN, timeout=120)

                elif port in (3306, 5432, 1433, 27017, 6379) or any(
                    db in service for db in ("mysql", "postgres", "mssql", "mongodb", "redis")
                ):
                    async def _db_check(ip=ip, port=port, service=service, **kw):
                        svc = (service or {
                            3306: "mysql", 5432: "postgresql", 1433: "mssql",
                            27017: "mongodb", 6379: "redis",
                        }.get(port, "database"))
                        name = svc.upper()
                        # Emit under a plural key the aggregator harvests
                        # (line ~585); a singular "finding" is silently dropped.
                        #
                        # Canonical slug is ``database_exposed`` (NOT the reversed
                        # ``exposed_database``) so this collapses with the richer,
                        # public-host-scoped emitter in ``network_exposure.py`` under
                        # one identity, otherwise the SAME exposed DB is reported
                        # twice under two spellings (one of them evidence-less). Carry
                        # evidence so that on an INTERNAL host, where network_exposure
                        # deliberately stays silent, this is still an evidence-backed
                        # finding rather than a bare title.
                        return {
                            "findings": [{
                                "target": f"{ip}:{port}",
                                "vuln_type": "database_exposed",
                                "title": f"Exposed {name} service on port {port}",
                                "severity": "high",
                                "confidence": 0.8,
                                "evidence": {"port": port, "service": svc,
                                             "product": svc},
                            }]
                        }
                    self.add_task(f"Exposed DB {ip}:{port}", _db_check,
                                  phase=ScanPhase.VULN_SCAN, timeout=30)

                elif port == 25 or service == "smtp":
                    # A bare SMTP box (open port 25, no mail domain to MX-resolve)
                    # still gets the non-intrusive relay / STARTTLS / VRFY probe,
                    # so an open relay on an internal host is caught. The probe
                    # sends RSET before DATA, no mail is ever relayed.
                    async def _smtp_relay(ip=ip, port=port, **kw):
                        try:
                            from heaven.recon.email_scanner import scan_smtp_endpoint
                            return await scan_smtp_endpoint(ip, port)
                        except Exception:
                            return {}
                    self.add_task(f"SMTP Relay/Posture {ip}:{port}", _smtp_relay,
                                  phase=ScanPhase.VULN_SCAN, timeout=60)

                elif port == 1194 or "openvpn" in service or service == "vpn":
                    # OpenVPN control-channel exposure: a server without
                    # tls-auth/tls-crypt answers an unauthenticated hard-reset. Try
                    # both UDP (the default) and TCP framing. No auth, no exploit.
                    async def _openvpn_check(ip=ip, port=port, **kw):
                        try:
                            from heaven.vulnscan.vpn_scanner import scan_openvpn
                            return await scan_openvpn(ip, port, proto="both")
                        except Exception:
                            return {}
                    self.add_task(f"OpenVPN Control-Channel Check {ip}:{port}",
                                  _openvpn_check, phase=ScanPhase.VULN_SCAN, timeout=60)

                # Web service (HTTP/HTTPS on any port) → remember its origin.
                # Checked for EVERY open port, independently of the elif chain
                # above, because web ports don't overlap ssh/smb/rdp/db. This is
                # what lets a bare-IP target that turns out to host a web app get
                # web-scanned instead of showing only its open ports.
                #
                # Scope gate: only bridge a *derived* origin when the host was
                # submitted as a bare IP / hostname / CIDR (the ``ips`` bucket).
                # A host reached only via an explicit ``scheme://host:port`` URL
                # is scanned at exactly that origin, its *other* open ports are
                # out of the operator's declared scope, so authorising
                # ``https://app.example.com`` never drags in a different service
                # on ``app.example.com:8080`` (which may be a separate app/team),
                # and scanning ``http://localhost:8080/`` never pulls in an
                # unrelated dev server co-located on ``localhost:5000``.
                _wurl = self._web_url_for(ip, port, service)
                if _wurl and self._is_port_expansion_host(ip):
                    derived_web_urls.append(_wurl)

        # Bridge discovered web origins into the shared targets + a crawl so the
        # injection/auth/fuzzer/misconfig scanners receive a real attack surface.
        self._bridge_derived_web_urls(derived_web_urls)

        injected = [t for t in self.tasks.values() if t.id.startswith("dynamic_") or
                    any(x in t.name for x in ("SSH", "SMB", "RDP", "Exposed DB",
                                              "SMTP Relay", "Web Crawling (discovered"))]
        if injected:
            logger.info(f"Dynamic injection: {len(injected)} service-specific tasks added")

    # Ports treated as web when nmap didn't label the service "http" (e.g. an
    # unknown banner on 8080). Kept tight so a random high port never becomes a
    # bogus URL, the service-name check catches "http"/"https"/"http-proxy"/…
    _HTTP_PORTS = frozenset({80, 8080, 8000, 8008, 8081, 8090, 5000, 3000, 8888})
    _TLS_PORTS = frozenset({443, 8443, 4443, 9443, 4433})

    def _web_url_for(self, host: str, port: int, service: str) -> Optional[str]:
        """Return a scannable URL for an open web port, or ``None`` if it isn't
        web. This only decides "should the web scanners look at this origin?",
        it never fabricates a finding; the scanners confirm any vuln themselves."""
        host = (host or "").strip()
        if not host or not port:
            return None
        svc = (service or "").lower()
        is_tls = "https" in svc or "ssl" in svc or "tls" in svc or port in self._TLS_PORTS
        is_web = "http" in svc or port in self._HTTP_PORTS or is_tls
        if not is_web:
            return None
        scheme = "https" if is_tls else "http"
        is_default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        return f"{scheme}://{host}/" if is_default else f"{scheme}://{host}:{port}/"

    def _port_expansion_scope(self) -> tuple[set[str], list, set[str]]:
        """The operator's *port-expansion* scope: hosts submitted as a bare IP,
        hostname, or CIDR (the ``ips`` bucket). Only these hosts have their
        *other* discovered ports bridged into web scanning, a host reached only
        via an explicit ``scheme://host:port`` URL is scanned at exactly that
        origin. Cached; returns ``(exact_hosts, ip_networks, domains)``. The
        network-scanner preserves the operator's original target string as each
        host's identifier (``HostResult(host=host)``), so hostnames and IPs match
        without any resolution guesswork."""
        cached = getattr(self, "_pexp_scope_cache", None)
        if cached is not None:
            return cached
        import ipaddress
        from urllib.parse import urlparse
        exact: set[str] = set()
        nets: list = []
        domains: set[str] = set()
        tgts = self.scan_targets if isinstance(self.scan_targets, dict) else {}
        for raw in tgts.get("ips", []) or []:
            h = str(raw or "").strip().lower()
            if "://" in h:
                h = urlparse(h).hostname or ""
            if not h:
                continue
            try:
                nets.append(ipaddress.ip_network(h, strict=False))
                exact.add(h)
            except ValueError:
                hh = h.split("/", 1)[0].split(":", 1)[0].strip("[]")
                if hh:
                    exact.add(hh)
                    domains.add(hh)
        cached = (exact, nets, domains)
        self._pexp_scope_cache = cached
        return cached

    def _is_port_expansion_host(self, host: str) -> bool:
        """True if ``host`` is inside the operator's bare-host/IP/CIDR scope and
        may therefore have its *other* discovered ports bridged into web
        scanning. False for a host reached only via an explicit URL, a
        scope-safety guarantee (an out-of-scope service on another port is never
        scanned), not merely noise reduction."""
        import ipaddress
        host = (host or "").strip().lower()
        if not host:
            return False
        exact, nets, domains = self._port_expansion_scope()
        if host in exact:
            return True
        try:
            probe = ipaddress.ip_network(host, strict=False)
            for net in nets:
                try:
                    if probe.subnet_of(net):  # type: ignore[arg-type]
                        return True
                except TypeError:
                    continue  # mixed IPv4/IPv6, not comparable
        except ValueError:
            for dom in domains:
                if host == dom or host.endswith("." + dom):
                    return True
        return False

    def _bridge_derived_web_urls(self, urls: list[str]) -> None:
        """Append newly-discovered web URLs to the shared targets dict and inject
        a crawl of them, so a bare-IP target that turned out to host a web app is
        actually web-scanned. Only runs in modes whose pipeline includes web
        scanners (FULL/WEB/API); a no-op otherwise. Dedups by origin so a URL the
        operator already supplied is never scanned twice."""
        from urllib.parse import urlparse
        if not urls or self.active_mode not in (ScanMode.FULL, ScanMode.WEB, ScanMode.API):
            return
        targets = self.scan_targets
        if not isinstance(targets, dict):
            return

        def _origin(u: str) -> str:
            p = urlparse(u)
            return f"{p.scheme}://{p.netloc}".lower() if p.scheme and p.netloc else ""

        existing = targets.setdefault("urls", [])
        seen = {_origin(u) for u in existing if isinstance(u, str)}
        seen.discard("")
        new_urls: list[str] = []
        for u in urls:
            o = _origin(u)
            if o and o not in seen:
                seen.add(o)
                existing.append(u)  # mutate the SHARED list the web scanners read
                new_urls.append(u)
        if not new_urls:
            return
        logger.info(
            f"Derived {len(new_urls)} web URL(s) from open ports → web scanners: {new_urls[:5]}"
        )

        stealth = targets.get("stealth_level", "normal")
        auth_cfg = self._auth_cfg

        async def _derived_crawl(_urls=list(new_urls), **kw):
            try:
                from heaven.recon.web_crawler import crawl_targets
                return await crawl_targets(
                    urls=_urls, stealth_level=stealth, auth_config=auth_cfg)
            except Exception:  # noqa: BLE001 - best-effort crawl, never fail the scan
                logger.debug("derived-URL crawl failed", exc_info=True)
                return {}

        # AI_PARSE runs immediately after RECON and before VULN_SCAN, so the
        # crawl's endpoints are in orch.results before the web scanners read them.
        self.add_task(
            "Web Crawling (discovered services)", _derived_crawl,
            phase=ScanPhase.AI_PARSE, concurrency_group="web", timeout=600,
        )

    # ── Dynamic closed-loop feedback ──────────────────────────────────────────

    def _feedback_cycle(self, completed_phase: "ScanPhase") -> None:
        """Distil everything discovered so far into fresh, in-scope scan inputs
        and act on the ones not seen before. Called after each main scan phase.

        Two channels:

        * **URL leads** (JS-bundle-derived endpoints, crawler links, finding
          targets) are appended to the shared ``targets['urls']`` list so any
          web scanner in a *still-pending* phase picks them up in-phase, no new
          task needed.
        * **HOST leads** (a new in-scope host named by loot / a redirect / a
          finding) each get a self-contained ``_scan_new_host`` follow-on task
          injected into the DYNAMIC_FOLLOWUP phase, which runs after the main
          scan phases and before validation.

        Idempotent and bounded: the FeedbackEngine dedupes leads, caps hosts,
        and stops deriving past a generation limit, so the loop always
        terminates."""
        if self.feedback is None:
            return
        # Ingest every completed result once (engine dedupes internally).
        for _tid, res in self.results.items():
            if getattr(res, "state", None) == TaskState.COMPLETED and isinstance(res.data, dict):
                self.feedback.ingest_result(res.data)

        leads = self.feedback.drain()
        if not leads:
            return

        # 1. URL leads → shared targets list (dedup by CANONICAL URL, not exact
        # string). A crawler emits the root as ``http://h:5001/`` while the
        # operator supplied ``http://h:5001``, an exact-string dedup treats those
        # as different and re-adds the root, so every web/api scanner runs twice on
        # the same origin and every finding duplicates (``:5001`` vs ``:5001/``).
        # Canonicalising (case + redundant slashes) collapses the variant while a
        # genuinely new deep path still differs and is still added.
        from heaven.engagement import _canon_url_path as _canon
        targets = self.scan_targets if isinstance(self.scan_targets, dict) else None
        new_urls = [lead.value for lead in leads if lead.kind == URL]
        if targets is not None and new_urls:
            url_list = targets.setdefault("urls", [])
            have = {_canon(u) for u in url_list if isinstance(u, str)}
            added = []
            for u in new_urls:
                k = _canon(u) if isinstance(u, str) else ""
                if k and k not in have:
                    have.add(k)
                    added.append(u)
            if added:
                url_list.extend(added)
                logger.info(
                    f"Feedback loop: +{len(added)} URL(s) into web scanners "
                    f"(from {completed_phase.value}): {added[:5]}"
                )

        # 2. HOST leads → a self-contained follow-on scan in DYNAMIC_FOLLOWUP.
        for lead in leads:
            if lead.kind != HOST:
                continue
            host = str(lead.value).strip().lower()
            if host in self._followup_hosts:
                continue
            self._followup_hosts.add(host)

            async def _followup(_host=host, **kw):
                return await self._scan_new_host(_host)

            self.add_task(
                f"Dynamic Follow-up Scan {host}", _followup,
                phase=ScanPhase.DYNAMIC_FOLLOWUP,
                concurrency_group="web", timeout=600,
            )
            logger.info(
                f"Feedback loop: queued follow-up scan of newly-discovered "
                f"in-scope host {host} (source: {lead.source})"
            )

    async def _scan_new_host(self, host: str) -> dict[str, Any]:
        """Self-contained follow-on assessment of a host the run itself
        surfaced: quick network recon, then, for any open web port, a crawl
        plus an injection pass. Returns findings/hosts/endpoints in the standard
        keys the aggregator harvests, so a dynamically-found host is assessed and
        reported exactly like a seed target. Read-only; scope was checked before
        this host was ever queued."""
        result: dict[str, Any] = {"followup_host": host, "hosts": [],
                                  "endpoints": [], "findings": []}
        _st = self.scan_targets if isinstance(self.scan_targets, dict) else {}
        stealth = _st.get("stealth_level", "normal")
        evade = bool(_st.get("evade", False))
        try:
            from heaven.recon.network_scanner import scan_network
            net = await scan_network([host], port_range="1-10000",
                                     stealth_level=stealth, time_budget=90,
                                     evade=evade)
        except Exception as e:  # noqa: BLE001 - best-effort follow-on
            logger.debug(f"follow-up recon failed for {host}: {e}")
            net = {}
        hosts = net.get("hosts", []) if isinstance(net, dict) else []
        result["hosts"] = hosts

        # Derive web origins from open web ports.
        web_urls: list[str] = []
        for h in hosts:
            ip = h.get("ip") or h.get("host") or host
            for pinfo in h.get("open_ports", []):
                wurl = self._web_url_for(ip, pinfo.get("port", 0),
                                         pinfo.get("service", ""))
                if wurl and wurl not in web_urls:
                    web_urls.append(wurl)
        if not web_urls:
            return result

        try:
            from heaven.recon.web_crawler import crawl_targets
            crawl = await crawl_targets(urls=web_urls, stealth_level=stealth,
                                        auth_config=self._auth_cfg)
        except Exception as e:  # noqa: BLE001
            logger.debug(f"follow-up crawl failed for {host}: {e}")
            crawl = {}
        endpoints = crawl.get("endpoints", []) if isinstance(crawl, dict) else []
        result["endpoints"] = endpoints

        # Injection pass on the discovered surface.
        try:
            from heaven.vulnscan.injection_scanner import (
                build_injection_targets,
                scan_for_injections,
            )
            urls, forms_by_url = build_injection_targets(endpoints, seed_urls=web_urls)
            if urls or forms_by_url:
                inj = await scan_for_injections(urls, forms_by_url=forms_by_url,
                                                stealth_level=stealth)
                if isinstance(inj, dict):
                    result["findings"].extend(inj.get("findings", []))
                    result["findings"].extend(inj.get("vulnerabilities", []))
        except Exception as e:  # noqa: BLE001
            logger.debug(f"follow-up injection scan failed for {host}: {e}")
        return result

    async def _execute_phase(self, phase: ScanPhase) -> list[TaskResult]:
        """Execute all tasks for a given phase with dependency resolution."""
        phase_tasks = [t for t in self.tasks.values() if t.phase == phase and t.state == TaskState.PENDING]

        if not phase_tasks:
            return []

        self.progress.phase = phase
        logger.info(f"═══ Phase: {phase.value.upper()} ({len(phase_tasks)} tasks) ═══")

        async def run_with_deps(task: OrchestratorTask) -> TaskResult:
            deps_ok = await self._wait_for_dependencies(task)
            if not deps_ok:
                task.state = TaskState.SKIPPED
                result = TaskResult(task_id=task.id, name=task.name, state=TaskState.SKIPPED)
                task.result = result
                self.results[task.id] = result
                self.progress.completed_tasks += 1
                self.progress.completed_weight += ScanProgress.task_weight(task.timeout)
                # Wake anyone waiting on us
                evt = self._task_done_events.get(task.id)
                if evt:
                    evt.set()
                return result

            result = await self._run_task(task)

            if result.state == TaskState.COMPLETED:
                self.progress.completed_tasks += 1
                self.progress.completed_weight += ScanProgress.task_weight(task.timeout)
            elif result.state == TaskState.FAILED:
                self.progress.failed_tasks += 1
                self.progress.completed_tasks += 1
                self.progress.completed_weight += ScanProgress.task_weight(task.timeout)

            # Notify progress callbacks (task reached a terminal state)
            await self._emit_progress()

            return result

        # Run all phase tasks concurrently (semaphores control actual parallelism),
        # but NEVER without a ceiling. A phase's deadline is its slowest task's own
        # (scope/stealth-scaled) timeout plus generous headroom for dependency
        # waits, retry backoff and cleanup. Without this, a single web request
        # whose cancellation stalls in aiohttp/TLS teardown against an
        # unresponsive target could (and did) freeze the whole scan indefinitely
        # at a fixed percentage. We use asyncio.wait (not gather) so we can walk
        # away from a task that refuses to die, instead of blocking forever on its
        # cancellation.
        slowest = max((self._effective_timeout(t) for t in phase_tasks), default=60.0)
        phase_deadline = slowest * self._phase_deadline_factor + self._phase_deadline_margin
        # Honour the overall scan budget (opt-in): never let a single phase run
        # past the time remaining in the budget, so the SUM of phases cannot
        # overshoot it, the fixed per-phase margin above otherwise could. At or
        # past budget the phase still gets a small grace window to finalise its
        # in-flight work rather than being cut to zero.
        if self._scan_budget_s:
            remaining = self._scan_budget_s - self.progress.elapsed_seconds
            phase_deadline = min(phase_deadline, max(1.0, remaining))

        futures = {asyncio.ensure_future(run_with_deps(t)): t for t in phase_tasks}
        done, pending = await asyncio.wait(futures.keys(), timeout=phase_deadline)

        processed: list[TaskResult] = []
        for fut in done:
            if fut.cancelled():
                continue
            exc = fut.exception()
            if exc is not None:
                logger.error(f"Unexpected task error: {exc}")
                continue
            r = fut.result()
            if isinstance(r, TaskResult):
                processed.append(r)

        if pending:
            stuck = [futures[f].name for f in pending]
            logger.error(
                f"⏰ Phase {phase.value.upper()} hit its {phase_deadline:.0f}s deadline "
                f"with {len(pending)} task(s) still running; force-finalising and "
                f"moving on: {stuck[:6]}"
            )
            for f in pending:
                t = futures[f]
                # Request cancellation but DO NOT await it, a task hung in
                # aiohttp/TLS teardown can stall its own cancellation, and awaiting
                # would reintroduce the very freeze we are fixing. Swallow the
                # eventual outcome so asyncio does not warn about an unretrieved
                # exception on the abandoned task.
                f.cancel()
                f.add_done_callback(lambda fin: fin.cancelled() or fin.exception())
                if t.state not in (TaskState.COMPLETED, TaskState.FAILED,
                                   TaskState.SKIPPED, TaskState.CANCELLED):
                    res = TaskResult(
                        task_id=t.id, name=t.name, state=TaskState.FAILED,
                        error=f"Phase deadline exceeded ({phase_deadline:.0f}s)",
                    )
                    t.state = TaskState.FAILED
                    t.result = res
                    self.results[t.id] = res
                    processed.append(res)
                    # Keep progress accounting whole so the bar can still reach 100.
                    self.progress.running.pop(t.id, None)
                    self.progress.failed_tasks += 1
                    self.progress.completed_tasks += 1
                    self.progress.completed_weight += ScanProgress.task_weight(t.timeout)
                    self._maybe_checkpoint(t, res)
                # Release anything waiting on this task as a dependency.
                evt = self._task_done_events.get(t.id)
                if evt:
                    evt.set()
            await self._emit_progress()

        return processed

    async def run(self) -> dict[str, Any]:
        """
        Execute the full scan pipeline in phase order.

        Returns a summary dict with all results.
        """
        logger.info(f"╔══ HEAVEN Scan {self.scan_id[:8]} starting ══╗")
        self.progress.start_time = time.time()

        # Install a scan-scoped HTTP proof store so every web detector's request/
        # response is captured for its findings' evidence (Proof of issue). Set
        # here, before any task is created, so each task inherits the same store
        # via contextvars. Isolated per run(): concurrent scans never share it.
        from heaven.vulnscan import proof_capture as _proof_capture
        _proof_capture.begin()

        # ── Egress preflight (kill-switch) ──────────────────────────────────
        # Only when an anonymity egress is armed, a direct scan does no network
        # check here. Confirms the tunnel/proxy is actually carrying traffic
        # BEFORE any packet leaves; with the kill-switch on, a mis-set or dropped
        # egress aborts the scan cleanly instead of leaking the operator's real
        # IP. Returns a clean aborted summary (never a traceback).
        try:
            from heaven.net import egress as _egress
            _egc = _egress.resolve_egress()
            if _egc.armed:
                try:
                    _eres = await _egress.assert_ready(timeout=12.0)
                    logger.info(
                        f"🛡  Egress {_egc.mode}: exit "
                        f"{_eres.get('public_ip') or '?'} via {_eres.get('via')} "
                        f": {_eres.get('detail')}")
                except _egress.EgressError as _ee:
                    logger.error(f"✗ Egress kill-switch aborted the scan: {_ee}")
                    return {
                        "scan_id": self.scan_id, "status": "aborted",
                        "aborted": True, "abort_reason": str(_ee),
                        "elapsed_seconds": 0.0,
                        "total_tasks": self.progress.total_tasks,
                        "completed": 0, "failed": 0,
                        "vulnerabilities": [], "findings": [], "assets": [],
                        "dns_records": [],
                        "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
                        "results": {},
                    }
        except Exception:  # noqa: BLE001 - egress must never break a direct scan
            logger.debug("egress preflight skipped", exc_info=True)

        phase_order = [
            ScanPhase.INIT,
            ScanPhase.RECON,
            ScanPhase.AI_PARSE,         # Layer B: LLM digests raw recon → AssetProfile
            ScanPhase.AD_RECON,
            ScanPhase.IOT_SCAN,
            ScanPhase.VULN_SCAN,
            ScanPhase.API_SCAN,
            ScanPhase.CONTAINER_SCAN,
            ScanPhase.DYNAMIC_FOLLOWUP,  # Closed-loop: scan hosts the run surfaced
            ScanPhase.VALIDATION,
            ScanPhase.AI_TRIAGE,        # Layer E: LLM second-opinion on borderline findings
            ScanPhase.AI_PLAN,          # Layer D: LLM proposes attack chains from confirmed findings
            ScanPhase.EXPLOIT_PROOF,    # Auto-confirm high-confidence findings (gated by --auto-prove)
            ScanPhase.POST_EX,          # Auto-chain post-ex (gated by --autonomous)
            ScanPhase.ML_SCORING,
            ScanPhase.MITRE_MAPPING,
            ScanPhase.REPORTING,
        ]

        all_results: list[TaskResult] = []

        # Heartbeat: keeps the progress bar advancing (via the time-based
        # estimate) during long single tasks, not just at task boundaries.
        heartbeat = asyncio.create_task(self._progress_heartbeat())

        for phase in phase_order:
            if self._cancelled:
                logger.warning("Scan cancelled: stopping pipeline")
                break

            # Overall wall-clock budget (opt-in; 0 = unlimited). Once the scan has
            # spent its budget, stop launching new phases and fall through to
            # finalisation so the findings already collected are aggregated,
            # returned and persisted, a graceful early stop instead of an outer
            # hard-timeout SIGKILL that would lose everything. Findings from every
            # phase that already ran are captured in the aggregation below,
            # regardless of where the pipeline stops.
            if self._scan_budget_s and self.progress.elapsed_seconds >= self._scan_budget_s:
                logger.warning(
                    "⏱ Scan budget of %.0fs reached (elapsed %.0fs); finalising "
                    "with findings collected so far and skipping remaining phases "
                    "from %s onward.",
                    self._scan_budget_s, self.progress.elapsed_seconds, phase.value,
                )
                break

            phase_results = await self._execute_phase(phase)
            all_results.extend(phase_results)

            if phase == ScanPhase.RECON and self.net_task_id:
                net_result = self.results.get(self.net_task_id)
                if net_result and net_result.data:
                    self._prioritiser.initialise_beliefs(net_result.data)
                    top = self._prioritiser.get_next_targets(n=20)
                    logger.info(f"Prioritised targets: {[t.host for t in top[:5]]}")
                    self.priority_targets = [t.host for t in top]
                    # Dynamic task injection based on discovered services
                    self._inject_service_tasks(net_result.data)
                else:
                    self.priority_targets = []

            # Closed-loop: after each main scan phase, feed newly-surfaced hosts /
            # endpoints / creds back into the run. Ends at CONTAINER_SCAN, the
            # last point before DYNAMIC_FOLLOWUP where a host follow-up task can
            # still be scheduled to execute.
            if phase in (ScanPhase.RECON, ScanPhase.AI_PARSE, ScanPhase.AD_RECON,
                         ScanPhase.IOT_SCAN, ScanPhase.VULN_SCAN,
                         ScanPhase.API_SCAN, ScanPhase.CONTAINER_SCAN):
                self._feedback_cycle(phase)

        # Stop the progress heartbeat now that all phases are done.
        heartbeat.cancel()
        try:
            await heartbeat
        except (asyncio.CancelledError, Exception):  # noqa: BLE001 - cleanup only
            logger.debug("progress heartbeat cleanup", exc_info=True)

        self.progress.phase = ScanPhase.DONE
        elapsed = self.progress.elapsed_seconds

        all_vulns, all_assets, all_dns = [], [], []
        # Honest coverage notes (e.g. a SPA crawled without a headless browser, so
        # DOM-rendered routes may be under-reported). The crawler emits these but
        # nothing used to consume them, so the operator never learned coverage was
        # reduced, a silent under-report on JS-heavy apps. Surface them here.
        all_coverage_notes: list[dict] = []
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        # CVE id -> {in_kev, epss} from the NVD CPE catalog sweep (Vulnerability
        # Mapping task). Threat-intel enrichment we cross-reference onto the real
        # findings after dedup, so KEV / EPSS from the broad NVD sweep lands on
        # the curated findings that actually name a host and port.
        nvd_threat_intel: dict[str, dict] = {}

        for tid, res in self.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            all_vulns.extend(data.get("vulnerabilities", []))
            all_vulns.extend(data.get("findings", []))
            all_vulns.extend(data.get("candidates", []))
            all_vulns.extend(data.get("validated_findings", []))
            # Adjudicated false positives, carried in only so dedup_findings can
            # purge the raw candidate sharing their identity (they are dropped,
            # never shown). See safe_validator's suppressed_findings.
            all_vulns.extend(data.get("suppressed_findings", []))
            all_assets.extend(data.get("hosts", []))
            all_assets.extend(data.get("endpoints", []))
            # DNS enumeration records (from the DNS recon task), persisted into
            # the summary so the Assets view and the report's DNS section render
            # the attack surface's naming layer, not just host/port inventory.
            all_dns.extend(data.get("dns_records", []))
            all_coverage_notes.extend(data.get("coverage_notes", []))
            for cve in data.get("nvd_cve_catalog", []):
                cid = str(cve.get("cve_id") or "").upper()
                if cid:
                    nvd_threat_intel[cid] = {
                        "in_kev": bool(cve.get("in_kev")),
                        "epss": cve.get("epss_score", 0.0),
                    }

        # Fold each web detector's captured request/response into the findings
        # that lack one, so "Proof of issue" shows the real transaction instead
        # of a fabricated "HTTP 0 (0 bytes), no response captured". Only fills
        # gaps; never overwrites evidence a detector already stored. Best-effort.
        try:
            enriched = _proof_capture.attach_all(all_vulns)
            if enriched:
                logger.debug(f"proof_capture: attached responses to {enriched} findings")
        except Exception:  # noqa: BLE001 - evidence enrichment must never break a scan
            logger.debug("proof_capture attach failed", exc_info=True)

        # One vuln flows through the pipeline as candidate -> validated ->
        # scored, and a single scanner emits it under both "findings" and
        # "vulnerabilities". Summing all of those double-counts. Collapse to
        # one entry per stable identity so the report, scan list, kill chain
        # and engagement store all agree on the finding count.
        from heaven.engagement import dedup_findings, extract_leads
        # Honest leads: substantiated candidates the FP layer dropped below the
        # finding bar. Captured from the RAW stream before dedup discards them,
        # so a weak-but-real signal reaches a human instead of vanishing. Never
        # findings, never counted as findings.
        all_leads = extract_leads(all_vulns)
        all_vulns = dedup_findings(all_vulns)
        # Cross-reference the NVD sweep's KEV / EPSS onto the real findings by CVE
        # id. KEV (CISA Known-Exploited) is a strong triage signal the inline
        # mapper does not carry; only fill gaps, never overwrite a value a
        # detector already set.
        if nvd_threat_intel:
            for f in all_vulns:
                ti = nvd_threat_intel.get(str(f.get("cve_id") or "").upper())
                if not ti:
                    continue
                if ti["in_kev"] and not f.get("in_kev"):
                    f["in_kev"] = True
                if ti["epss"] and not f.get("epss") and not f.get("epss_score"):
                    f["epss_score"] = ti["epss"]
        # Reconcile each finding to the authoritative, CVSS-aligned severity band
        # AND a CVSS base consistent with it, the SAME reconciliation
        # upsert_finding persists and the findings list / report render. Without
        # this the JSON summary and the live tally kept the raw detector label, so
        # a weak-signal finding could read High in the scan JSON yet Medium
        # everywhere that loads the engagement DB (an SSH weak-host-key finding:
        # High in -o json, Medium in the saved report). The base matters too:
        # anything built straight off this summary (the report JSON, the aggregator
        # SARIF/HTML) reads cvss_base via objective_base_score, so a finding capped
        # to Low that kept its raw 7.5 base would show "Low" badge next to a 7.5
        # CVSS column (and a 7.5 security-severity GitHub buckets as High). Mutate
        # both here so the summary is self-consistent. The KB is optional, so a
        # failure must never block a scan, keep the raw label/base.
        try:
            from heaven.devsecops.vuln_kb import canonical_finding
        except Exception:  # noqa: BLE001 - KB optional
            canonical_finding = None  # type: ignore[assignment]
        for f in all_vulns:
            if canonical_finding is not None:
                try:
                    canon = canonical_finding(f)
                    canon_sev = str(canon.get("severity") or "").strip().lower()
                    if canon_sev:
                        f["severity"] = canon_sev
                    rb = (canon.get("evidence") or {}).get("cvss_base")
                    if rb is None:
                        rb = canon.get("cvss_base")
                    if isinstance(rb, (int, float)) and 0.0 < float(rb) <= 10.0:
                        ev = f.get("evidence")
                        if not isinstance(ev, dict):
                            ev = {}
                            f["evidence"] = ev
                        ev["cvss_base"] = round(float(rb), 1)
                except Exception:  # noqa: BLE001 - never block on one finding
                    logger.debug("canonical reconciliation failed for a finding", exc_info=True)
            sev = (f.get("severity") or "info").lower()
            if sev in sev_counts:
                sev_counts[sev] += 1

        # Remediation economics: stamp each finding with its fix effort
        # (low/medium/high, by weakness class), a return-on-effort priority score
        # (risk lifted by KEV/exploit/EPSS, divided by effort) and a quick-win
        # flag (high impact + low effort). This lets the report lead with the
        # cheap high-value fixes instead of a flat severity list. Additive
        # metadata, never block a scan on it.
        try:
            from heaven.devsecops.remediation_economics import annotate as _annotate_econ
            annotated = _annotate_econ(all_vulns)
            if annotated:
                logger.debug(f"remediation economics: annotated {annotated} finding(s)")
        except Exception:  # noqa: BLE001 - economics is additive, never fatal
            logger.debug("remediation economics annotation failed", exc_info=True)

        # Chain of custody: stamp each finalised finding with a SHA-256 digest of
        # its proof content + the UTC collection time + the tool version + the
        # collection method, so the delivered report carries verifiable evidence
        # integrity (an auditor/insurer/legal reviewer can confirm nothing was
        # altered after capture). Done here, after dedup + severity reconciliation,
        # so the digest covers the final proof. One shared collection time for the
        # run. Best-effort, integrity stamping must never fail a scan.
        try:
            from heaven.devsecops.chain_of_custody import stamp_all as _stamp_custody
            stamped = _stamp_custody(all_vulns)
            if stamped:
                logger.debug(f"chain-of-custody: stamped {stamped} finding(s)")
        except Exception:  # noqa: BLE001 - evidence integrity must never break a scan
            logger.debug("chain-of-custody stamping failed", exc_info=True)

        # Disclose where coverage was partial or missing: a scanner that hit its
        # soft budget (COMPLETED with partial findings) or that failed / timed out
        # (ZERO findings, the harvest loop above skips non-COMPLETED tasks). Both
        # are the "silent miss" this effort exists to prevent.
        all_coverage_notes.extend(
            _build_coverage_notes(self.results, cancelled=self._cancelled))

        summary = {
            "scan_id": self.scan_id,
            "status": "cancelled" if self._cancelled else "completed",
            "elapsed_seconds": round(elapsed, 2),
            "total_tasks": self.progress.total_tasks,
            "completed": self.progress.completed_tasks,
            "failed": self.progress.failed_tasks,
            "vulnerabilities": all_vulns,
            "findings": all_vulns,
            "leads": all_leads,
            "assets": all_assets,
            "dns_records": all_dns,
            "coverage_notes": all_coverage_notes,
            **sev_counts,
            "results": {r.task_id: r.state.value for r in all_results},
        }

        # Chain of authorization: carry the run's authorization record (operator,
        # time, method, targets, intrusive capabilities) into the summary so it
        # reaches the report and the JSON output. Set by the CLI after the gate
        # passed; absent for programmatic runs that never populated it.
        _auth_record = (self.scan_targets or {}).get("authorization") \
            if isinstance(self.scan_targets, dict) else None
        if _auth_record:
            summary["authorization"] = _auth_record

        status = "CANCELLED" if self._cancelled else "COMPLETED"
        logger.info(
            f"╚══ Scan {status} in {elapsed:.1f}s "
            f"({self.progress.completed_tasks}/{self.progress.total_tasks} tasks, "
            f"{self.progress.failed_tasks} failed) ══╝"
        )

        # Populate the cross-engagement knowledge graph from this scan's real
        # outcomes so it learns which techniques work against which target
        # profiles (previously nothing wrote to it, so it stayed permanently
        # empty). Best-effort, never let learning capture fail a scan.
        try:
            from heaven.ai.knowledge_graph import record_findings_to_knowledge
            eng_name = ""
            _cp = getattr(self, "_checkpoint_store", None)
            _dbp = getattr(_cp, "db_path", None) if _cp is not None else None
            if _dbp is not None:
                eng_name = getattr(_dbp, "stem", "") or ""
            record_findings_to_knowledge(all_vulns, all_assets, engagement_name=eng_name)
        except Exception:  # noqa: BLE001
            logger.debug("knowledge-graph capture skipped", exc_info=True)

        # Release the shared OAST collaborator (HTTP + any DNS listener/thread).
        self._stop_oast()

        return summary


def build_full_scan(targets: dict, config: Optional[HeavenConfig] = None,
                    checkpoint_store=None,
                    resume_scan_id: Optional[str] = None,
                    scan_mode: Optional[ScanMode] = None) -> ScanOrchestrator:
    """
    Build the HEAVEN scan pipeline for the requested ``scan_mode``.

    In ``ScanMode.FULL`` every module runs. In a focused mode (WEB, NETWORK,
    API, CLOUD, CONTAINER, IOT, OT, AD, EMAIL) only the tasks tagged for that
    mode are registered, so each mode is a genuine, targeted assessment, plus
    the shared enrichment tail (validation, FP-suppression, ML scoring, MITRE
    mapping, reporting) which every mode runs on whatever it discovered.

    If ``checkpoint_store`` is provided (an EngagementStore), each task's
    terminal state is persisted, and passing ``resume_scan_id`` makes the
    orchestrator skip tasks that previously completed.
    """
    from heaven.recon.network_scanner import scan_network
    from heaven.recon.web_crawler import crawl_targets
    from heaven.recon.cloud_enum import enumerate_cloud
    from heaven.recon.git_secrets import scan_repositories
    from heaven.recon.honeypot_detector import check_honeypots

    orch = ScanOrchestrator(config, checkpoint_store=checkpoint_store,
                             resume_scan_id=resume_scan_id, scan_mode=scan_mode)
    stealth = targets.get("stealth_level", "normal")
    # Firewall/IDS-evasion opt-in (CLI --evade / web launcher toggle). When off,
    # the network scanner still AUTO-detects a filtering perimeter and runs a
    # bounded evasion re-probe on the affected hosts, this flag applies evasion
    # to every host from the first packet.
    evade = bool(targets.get("evade", False))
    # UDP service scanning opt-in (CLI --udp / web launcher protocol control).
    # Off by default because a UDP sweep is slow (silent ports cost a full
    # timeout each), but when on, real UDP services (DNS/NTP/SNMP/NetBIOS/IKE/
    # SIP/…) that the TCP sweep can never see are probed and reported.
    scan_udp = bool(targets.get("scan_udp", False))
    udp_ports = targets.get("udp_ports") or None

    # ── Scan-mode task groups ─────────────────────────────────────────────
    # Each add_task is tagged with the set of modes it belongs to. `None`
    # (the add_task default) means "every mode". FULL always registers all.
    M = ScanMode
    # Network reconnaissance (open ports / service versions / OS) is foundational
    # recon for every host-based assessment, so it runs for WEB and API too, not
    # just NETWORK. That is what populates the Host & Service Inventory; without
    # WEB/API here, a web/api scan produced an empty inventory. CLOUD and EMAIL
    # (no network host to port-scan) and the code-analysis modes are excluded.
    NET_MODES = frozenset({M.NETWORK, M.WEB, M.API, M.AD, M.IOT, M.OT,
                           M.CONTAINER, M.EXPLOIT, M.DOS, M.SNIFF, M.MALWARE})
    WEB_MODES = frozenset({M.WEB})
    WEBAPI_MODES = frozenset({M.WEB, M.API})
    WEBNET_MODES = frozenset({M.WEB, M.NETWORK, M.API})

    # Authenticated scanning: if the operator loaded a cookie file / login session
    # (`heaven scan --cookie-file` / `--auth`), feed those cookies + headers to the
    # crawler so it can follow links PAST the login wall and discover the deep,
    # protected endpoints (e.g. DVWA's /vulnerabilities/*). Without this the crawl
    # stops at /login.php and the injection scanners never receive the real
    # attack surface. The per-endpoint scanners read the same session globally.
    _auth_cfg = None
    try:
        from heaven.recon.auth_session import get_active_session
        _sess = get_active_session()
        if _sess and (_sess.cookies or _sess.headers):
            _auth_cfg = {"cookies": dict(_sess.cookies), "headers": dict(_sess.headers)}
            logger.info(f"Authenticated crawl enabled ({len(_sess.cookies)} cookie(s))")
    except Exception as e:  # noqa: BLE001 - auth is optional, never block the scan
        logger.debug(f"no active auth session for crawl: {e}")

    # Give the orchestrator the SAME targets dict + auth session so that, after
    # RECON, it can append web URLs derived from discovered open HTTP(S) ports
    # (see _bridge_derived_web_urls) into the very list the web scanners read.
    orch.scan_targets = targets
    orch._auth_cfg = _auth_cfg
    # Closed-loop feedback engine, scoped to exactly the operator's targets, it
    # can only ever action a host already inside the authorised scope.
    orch.feedback = FeedbackEngine(targets)

    # Optional overall scan budget. When HEAVEN_SCAN_DEADLINE (seconds) is set,
    # the whole scan self-finalises at that wall-clock mark with the findings it
    # has, instead of running unbounded. Left unset (or <= 0) the scan is
    # unbounded, exactly as before. Used by the DVWA benchmark to guarantee the
    # scan always returns (and persists) before the harness' subprocess timeout,
    # so a slow CI runner degrades to a graceful partial result rather than a
    # SIGKILL that loses every finding.
    import os as _os
    try:
        _budget = float(_os.environ.get("HEAVEN_SCAN_DEADLINE", "0") or "0")
    except ValueError:
        _budget = 0.0
    if _budget > 0:
        orch._scan_budget_s = _budget
        logger.info(f"Overall scan budget: {_budget:.0f}s (graceful finalise on expiry)")

    # ═══ Phase: RECON (parallel multi-vector) ═══
    # Network recon must scan every target host, whether the operator entered a
    # bare IP, a hostname, or a full URL. Previously it only received `ips`, so a
    # URL target (e.g. https://app.example.com) never reached nmap and the Host &
    # Service Inventory came back empty. Derive the host from each URL and merge.
    from urllib.parse import urlparse as _urlparse

    def _host_of(value: str) -> str:
        v = (value or "").strip()
        if not v:
            return ""
        if "://" in v:
            return (_urlparse(v).hostname or "").strip()
        # bare host[:port][/path], strip path then a trailing :port
        v = v.split("/", 1)[0]
        if v.count(":") == 1:
            v = v.split(":", 1)[0]
        return v.strip()

    _net_targets: list[str] = []
    _seen_net: set[str] = set()
    for _t in list(targets.get("ips", [])) + [_host_of(u) for u in targets.get("urls", [])]:
        _t = (_t or "").strip()
        if _t and _t.lower() not in _seen_net:
            _seen_net.add(_t.lower())
            _net_targets.append(_t)

    # Scale the network-recon deadline to the size of the range. The default
    # 300s is fine for one host but far too tight for a CIDR: a /24 that
    # discovers a handful of live hosts still needs headroom to full-port-scan
    # them. Estimate the expanded host count, budget generously, and cap at
    # 30 min. `time_budget` (below the task timeout) tells scan_network to
    # return whatever finished before the orchestrator hard-cancels it, so a
    # big sweep yields partial results instead of nothing.
    import ipaddress as _ipaddress

    def _estimate_hosts(net_targets: list[str]) -> int:
        total = 0
        for _t in net_targets:
            try:
                _net = _ipaddress.ip_network(_t, strict=False)
                total += min(_net.num_addresses, 65536)
            except ValueError:
                total += 1
        return total

    _host_estimate = _estimate_hosts(_net_targets)

    # Scale the deadline to the PORT BREADTH as well as the host count. A full
    # 1-65535 `-sV -sC` sweep of a single reachable host legitimately takes many
    # minutes; the old host-only budget (≈225s for one host) truncated it
    # mid-scan and returned only the handful of ports that had answered so far,
    # the "it only scans a few ports vs nmap" symptom. Budget linearly with
    # breadth: a common (≤1k) range stays ~5 min, a full 65k sweep gets ~13 min,
    # everything still capped at 30 min and bounded per-host by nmap's
    # --host-timeout.
    def _port_breadth(spec: str) -> int:
        try:
            from heaven.recon.network_scanner import parse_port_range
            return len(parse_port_range(str(spec)))
        except Exception:
            return 1024

    _port_count = _port_breadth(targets.get("ports", "1-65535"))
    _port_budget = 180.0 + min(1.0, _port_count / 65535.0) * 540.0

    # A UDP scan adds a second, slower pass: silent UDP ports each cost a full
    # probe timeout, so budget for it explicitly when it's on. Without this the
    # UDP pass would be cancelled by the same deadline sized for TCP only, and the
    # host's UDP services would be silently dropped. Scaled by the UDP port count.
    if scan_udp:
        try:
            from heaven.recon.udp_scanner import resolve_udp_ports
            _udp_count = len(resolve_udp_ports(udp_ports))
        except Exception:
            _udp_count = 64
        _port_budget += 120.0 + min(1.0, _udp_count / 1024.0) * 600.0

    # When the operator explicitly asks for the FULL 65 535-port range, a slow or
    # heavily-filtered real-world host legitimately needs longer than a common-port
    # sweep, and a full scan is precisely where a truncated deadline produced the
    # "toggled full but only got a few ports" symptom (the deep scan was cancelled
    # and only the curated preflight ports survived). A full scan is a deliberate
    # "take the time you need" choice, so give it real head-room: mark it so the
    # cap below lifts to 60 min even at normal stealth.
    _is_full_range = _port_count >= 60000

    # Right-size the WEB/VULN task timeouts to the same scope + stealth reality.
    # The old fixed caps (300-900s) were set for one fast host; against a slow or
    # rate-limiting real-world target, or a wide/UDP scan, or a quiet profile
    # that sends fewer req/s by design, they fired mid-scan and the task's
    # partial work was discarded ("timeout too fast"). A quieter profile needs
    # proportionally longer; a full-range or UDP sweep covers more surface per
    # task. Aggressive/loud on a common range keep the original caps (factor 1.0).
    # The per-phase deadline in _execute_phase still bounds the total, so this
    # widens headroom without ever letting a phase run unbounded.
    _web_factor = {
        "paranoid": 3.0, "stealth": 2.0, "normal": 1.25,
        "aggressive": 1.0, "loud": 1.0,
    }.get(str(stealth).strip().lower(), 1.25)
    if _is_full_range or scan_udp:
        _web_factor *= 1.5
    orch._web_timeout_scale = _web_factor

    # Scale the deadline to the STEALTH level too. A quieter profile sends far
    # fewer packets/sec by design (paranoid -T1, stealth -T2), so the very same
    # host+port sweep legitimately takes several times longer. Without this a
    # stealth/paranoid scan was cancelled mid-run and returned a truncated (often
    # empty) port set, so the SAME target produced DIFFERENT results at different
    # stealth levels. Give the slow profiles proportionally more wall-clock (and a
    # higher ceiling) so they converge on the same inventory as a normal scan,
    # just slower. Fast profiles finish sooner, so they get a little less.
    _stealth_factor = {
        "paranoid": 4.0, "stealth": 2.0, "normal": 1.0,
        "aggressive": 0.8, "loud": 0.7,
    }.get(str(stealth).strip().lower(), 1.0)
    # Slow profiles may exceed the standard 30-min cap on a wide range, the
    # operator explicitly chose "very slow", so allow up to 60 min for them. An
    # explicit full-range scan (and any UDP scan, which is inherently slow) is
    # likewise a "take the time you need" choice, so it gets the 60-min ceiling too
    #this is what lets a full sweep of a slow real host actually FINISH instead
    # of being cut short and reporting only a handful of ports.
    _net_cap = 3600.0 if (_stealth_factor > 1.0 or _is_full_range or scan_udp) else 1800.0
    _net_timeout = float(min(
        _net_cap, max(300, (90 + _host_estimate * 2 + _port_budget) * _stealth_factor)))
    # Leave generous headroom below the hard task timeout for the deep scan's
    # cleanup PLUS the passive-OSINT enrichment pass (which self-bounds well under
    # a minute). Undersizing this let a firewalled host's enrichment tip the whole
    # network task over its hard timeout, cancelling it and discarding the active
    # results too. 75s keeps the ~55s enrichment backstop comfortably inside.
    _net_budget = max(60.0, _net_timeout - 75)

    net_id = orch.add_task(
        "Network Reconnaissance", scan_network,
        phase=ScanPhase.RECON, concurrency_group="network",
        modes=NET_MODES,
        timeout=_net_timeout,
        targets=_net_targets,
        port_range=targets.get("ports", "1-65535"),
        include_udp=scan_udp,
        udp_ports=udp_ports,
        stealth_level=stealth,
        time_budget=_net_budget,
        evade=evade,
    )
    orch.net_task_id = net_id

    web_id = orch.add_task(
        "Web Application Crawling", crawl_targets,
        phase=ScanPhase.RECON, concurrency_group="web",
        modes=WEBAPI_MODES,
        urls=targets.get("urls", []),
        stealth_level=stealth,
        auth_config=_auth_cfg,
    )

    # ═══ Phase: PARAMETER MINING ═══
    # Discover *unlinked* GET parameters (?debug= / ?redirect= / ?file= …) that
    # the crawler can't see because nothing links to them. Each confirmed
    # parameter is emitted as an ``input_vector`` so the injection/anomaly
    # scanners fuzz it and actively confirm any vuln, discovery alone never
    # raises a finding. Runs in RECON so its output is present before the
    # VULN_SCAN injection task gathers endpoints.
    async def _param_mine(**kw):
        try:
            from heaven.recon.param_miner import mine_parameters
        except ImportError:
            return {}
        mine_urls: list[str] = list(targets.get("urls", []))
        web_res = orch.results.get(web_id)
        if web_res and web_res.state == TaskState.COMPLETED and isinstance(web_res.data, dict):
            for ep in web_res.data.get("endpoints", []):
                ep_url = ep if isinstance(ep, str) else (ep.get("url", "") if isinstance(ep, dict) else "")
                if ep_url and ep_url not in mine_urls:
                    mine_urls.append(ep_url)
        if not mine_urls:
            return {"skipped": True, "reason": "no URLs for parameter mining"}
        return await mine_parameters(mine_urls, stealth_level=stealth,
                                     time_budget=current_task_budget())

    orch.add_task(
        "Parameter Mining (hidden inputs)", _param_mine,
        phase=ScanPhase.RECON, depends_on=[web_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=600,
    )

    # ═══ Phase: JS BUNDLE ENDPOINT MINING ═══
    # SPAs expose their real attack surface only in their JavaScript bundles,
    # /api/* routes the crawler never sees a link to. Fetch every discovered .js
    # file, extract + resolve the endpoints to absolute same-origin URLs, and
    # feed them into the shared targets list so the injection / API / fuzz
    # scanners (which read targets['urls']) actually test them. Runs in AI_PARSE,
    # after the RECON crawl and before the VULN_SCAN/API_SCAN web scanners.
    async def _js_endpoint_mining(**kw):
        try:
            from heaven.recon.web_crawler import extract_js_endpoints
        except ImportError:
            return {}
        js_files: list[str] = []
        already: list[str] = []
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not isinstance(res.data, dict):
                continue
            for ep in res.data.get("endpoints", []):
                if isinstance(ep, dict):
                    js_files.extend(ep.get("js_files", []) or [])
            # Absolute endpoints the crawler already resolved from its own JS.
            for u in res.data.get("js_endpoints", []) or []:
                if isinstance(u, str) and u.startswith(("http://", "https://")):
                    already.append(u)
        js_files = list(dict.fromkeys(js_files))
        mined = await extract_js_endpoints(js_files) if js_files else []
        endpoints = list(dict.fromkeys([*already, *mined]))
        if not endpoints:
            return {"skipped": True, "reason": "no JS endpoints discovered"}
        # Append into the shared targets list the web scanners read.
        url_list = targets.setdefault("urls", [])
        have = {u for u in url_list if isinstance(u, str)}
        added = [u for u in endpoints if u not in have]
        url_list.extend(added)
        logger.info(f"JS bundle mining: {len(endpoints)} endpoint(s), {len(added)} new → web scanners")
        return {
            "endpoints": [{"url": u} for u in endpoints],
            "js_endpoints": endpoints,
            "new_url_count": len(added),
        }

    orch.add_task(
        "JS Bundle Endpoint Mining", _js_endpoint_mining,
        phase=ScanPhase.AI_PARSE, depends_on=[web_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=300,
    )

    cloud_id = orch.add_task(
        "Cloud Asset Enumeration", enumerate_cloud,
        phase=ScanPhase.RECON, concurrency_group="cloud",
        modes=frozenset({M.CLOUD}),
        providers=targets.get("cloud_providers", []),
    )

    # Opt-in only (fires external requests to AWS/GCS/Azure), off unless the
    # operator passes --cloud-buckets. Guesses bucket names from the target
    # hostnames and proves public exposure from each provider's own response.
    async def _cloud_bucket_scan(**kw):
        # Selecting CLOUD mode is itself the opt-in: the operator explicitly asked
        # for a cloud assessment, so the public-bucket exposure probe runs
        # automatically. In any other mode it stays opt-in (--cloud-buckets)
        # because it fires external requests to AWS / GCS / Azure.
        if not (targets.get("cloud_buckets") or orch.active_mode is ScanMode.CLOUD):
            return {"skipped": True, "reason": "not requested (--cloud-buckets or CLOUD mode)"}
        from urllib.parse import urlparse

        from heaven.vulnscan.cloud_scanner import CloudStorageScanner
        seeds: list[str] = list(targets.get("ips", []))
        for u in targets.get("urls", []):
            host = urlparse(u).netloc or u
            if host:
                seeds.append(host)
        seeds = [s for s in dict.fromkeys(seeds) if s]
        scanner = CloudStorageScanner()
        findings: list[dict] = []
        for seed in seeds[:10]:
            res = await scanner.scan(seed)
            findings.extend(res.to_findings())
        return {"findings": findings, "total": len(findings), "targets": seeds[:10]}

    orch.add_task(
        "Public Cloud Bucket Exposure", _cloud_bucket_scan,
        phase=ScanPhase.VULN_SCAN, concurrency_group="cloud",
        modes=frozenset({M.CLOUD}),
    )

    # Credential-free Azure AD / Microsoft 365 tenant recon via Microsoft's own
    # public discovery endpoints (getuserrealm + OpenID metadata). Maps the cloud
    # *identity* surface, tenant existence, managed-vs-federated auth, tenant
    # GUID, that the bucket/metadata checks don't touch. Read-only; CLOUD mode.
    async def _azure_tenant_recon(**kw):
        from heaven.recon.azure_tenant import recon_azure_tenants
        domains: list[str] = _scan_domains(targets)
        if not domains:
            return {"skipped": True, "reason": "no domains for Azure tenant recon"}
        return await recon_azure_tenants(domains)

    orch.add_task(
        "Azure AD / M365 Tenant Recon", _azure_tenant_recon,
        phase=ScanPhase.RECON, concurrency_group="cloud",
        modes=frozenset({M.CLOUD}),
    )

    # Authenticated AWS IAM privilege audit, the "keys supplied" counterpart to
    # the credential-free identity recon above. Runs only when valid AWS
    # credentials are present (standard AWS credential chain); read-only (STS
    # GetCallerIdentity + IAM List*/Get*). No-ops gracefully with no key, so a
    # credential-free CLOUD scan is unaffected.
    async def _aws_iam_audit(**kw):
        from heaven.recon.cloud_iam import recon_aws_iam
        res = await recon_aws_iam()
        if not res.get("authenticated"):
            return {"skipped": True,
                    "reason": res.get("skipped_reason", "no AWS credentials")}
        return res

    orch.add_task(
        "Authenticated AWS IAM Audit", _aws_iam_audit,
        phase=ScanPhase.RECON, concurrency_group="cloud",
        modes=frozenset({M.CLOUD}),
    )

    # GCP + Azure IAM/RBAC parity, same "keys supplied" audit for the other two
    # major clouds. Each no-ops gracefully when its SDK or credentials are absent,
    # so a scan with only AWS creds (or none) is unaffected.
    async def _gcp_iam_audit(**kw):
        from heaven.recon.cloud_iam import recon_gcp_iam
        res = await recon_gcp_iam()
        if not res.get("authenticated"):
            return {"skipped": True,
                    "reason": res.get("skipped_reason", "no GCP credentials")}
        return res

    orch.add_task(
        "Authenticated GCP IAM Audit", _gcp_iam_audit,
        phase=ScanPhase.RECON, concurrency_group="cloud",
        modes=frozenset({M.CLOUD}),
    )

    async def _azure_iam_audit(**kw):
        from heaven.recon.cloud_iam import recon_azure_iam
        res = await recon_azure_iam()
        if not res.get("authenticated"):
            return {"skipped": True,
                    "reason": res.get("skipped_reason", "no Azure credentials")}
        return res

    orch.add_task(
        "Authenticated Azure RBAC Audit", _azure_iam_audit,
        phase=ScanPhase.RECON, concurrency_group="cloud",
        modes=frozenset({M.CLOUD}),
    )

    git_id = orch.add_task(
        "Git Secret Scanning", scan_repositories,
        phase=ScanPhase.RECON,
        modes=frozenset({M.DEVSECOPS, M.CI}),
        repos=targets.get("repositories", []),
    )

    async def _honeypot_phase(**kw):
        # Feed the real honeypot analyzer the hosts the network scan found.
        net_res = orch.results.get(net_id)
        hosts = []
        if net_res and net_res.data and isinstance(net_res.data, dict):
            hosts = net_res.data.get("hosts", [])
        return await check_honeypots(scan_id=orch.scan_id, hosts=hosts)

    hp_id = orch.add_task(
        "Honeypot Detection", _honeypot_phase,
        phase=ScanPhase.RECON, depends_on=[net_id],
        modes=frozenset({M.NETWORK}),
    )

    # ═══ Phase: DEEP RECON (subdomain enum, JS secrets, endpoint fuzzing) ═══
    async def _deep_recon(**kw):
        try:
            from heaven.recon.deep_recon import (
                analyze_certificate, discover_vhosts, enumerate_subdomains,
                extract_js_secrets, fuzz_endpoints,
            )
            import aiohttp
            results = {"subdomains": [], "js_secrets": [], "endpoints": [],
                       "vhosts": []}
            # Subdomain enumeration (CT-log + DNS brute) maps a domain's whole
            # subdomain tree, appropriate only when the operator authorised
            # subdomain-wide scope. For a bare single-host / URL target
            # (exact-host scope) it is skipped, so a one-host engagement never
            # discovers, counts, logs or feeds back ~hundreds of out-of-scope
            # subdomains (many on third-party infra). Scope discipline mirrors
            # ScopeGuard exactly (see feedback.ScopeGuard.allows_subdomains).
            scope = orch.feedback.scope if orch.feedback else None
            # Soft budget so a wide target list (many URLs each doing subdomain
            # enum + cert + vhost + JS-secret + endpoint-fuzz) returns the recon
            # gathered so far instead of being cancelled at the hard timeout with
            # nothing (this task feeds endpoints to every downstream web scanner).
            _budget = current_task_budget()
            _deadline = (time.monotonic() + _budget) if _budget else None
            async with _egress_cs(
                            timeout=aiohttp.ClientTimeout(total=25, connect=10)) as session:
                for url in targets.get("urls", []):
                    if _deadline is not None and time.monotonic() >= _deadline:
                        results["budget_exhausted"] = True
                        logger.warning(
                            "deep recon: soft budget reached; returning partial "
                            "recon (%d subdomain(s), %d endpoint(s))",
                            len(results["subdomains"]), len(results["endpoints"]))
                        break
                    from urllib.parse import urlparse
                    parsed = urlparse(url)
                    domain = parsed.hostname or ""
                    if domain and (scope is None or scope.allows_subdomains(domain)):
                        subs = await enumerate_subdomains(domain, session, concurrency=50)
                        results["subdomains"].extend([s.value for s in subs])
                        # Live-cert SAN read: a source complementary to CT logs
                        # (catches freshly issued certs and internal hosts absent
                        # from public CT). Only over TLS, and only SANs that are
                        # subdomains of the scoped domain are kept, so a shared /
                        # multi-domain cert never injects out-of-scope hosts.
                        if parsed.scheme == "https" or (parsed.port == 443):
                            cert_port = parsed.port or 443
                            cert_assets = await analyze_certificate(domain, cert_port)
                            suffix = "." + domain.lower()
                            for a in cert_assets:
                                if a.asset_type != "subdomain":
                                    continue
                                san = a.value.lower()
                                if san.endswith(suffix) and san not in results["subdomains"]:
                                    results["subdomains"].append(san)
                        # Virtual-host discovery: probe candidate Host headers
                        # against this exact origin (same IP the operator
                        # authorised) to surface same-server apps that CT logs
                        # and DNS brute may miss. Candidates are <word>.<domain>
                        # only, so it inherits subdomain scope. Discovered vhosts
                        # are recon assets: a resolvable one rides the fully
                        # wired subdomains path (feedback host-leads + DNS
                        # inventory + report); every one is also recorded under
                        # ``vhosts`` for the scan record. Never a finding.
                        vhosts = await discover_vhosts(
                            session, domain, domain,
                            scheme=parsed.scheme or "http", port=parsed.port)
                        for vh in vhosts:
                            name = vh.value.lower()
                            if name not in results["vhosts"]:
                                results["vhosts"].append(name)
                            if name not in results["subdomains"]:
                                results["subdomains"].append(name)
                    secrets = await extract_js_secrets(session, url)
                    results["js_secrets"].extend([s.value for s in secrets if s.asset_type == "secret"])
                    results["endpoints"].extend([s.value for s in secrets if s.asset_type == "endpoint"])
                    eps = await fuzz_endpoints(session, url)
                    results["endpoints"].extend([e.value for e in eps])
            return results
        except ImportError:
            return {}

    deep_id = orch.add_task(
        "Deep Reconnaissance", _deep_recon,
        phase=ScanPhase.RECON, depends_on=[web_id],
        modes=WEBAPI_MODES,
        timeout=600,
    )

    # ═══ Phase: SHODAN PASSIVE RECON ═══
    async def _shodan_recon(**kw):
        try:
            from heaven.recon.shodan_recon import ShodanRecon
            recon = ShodanRecon()
            results = {"hosts": [], "domains": []}
            for ip in targets.get("ips", []):
                info = await recon.lookup_host(ip)
                if info:
                    results["hosts"].append(info)
            for url in targets.get("urls", []):
                from urllib.parse import urlparse
                domain = urlparse(url).hostname or ""
                if domain:
                    info = await recon.lookup_domain(domain)
                    if info:
                        results["domains"].append(info)
            return results
        except ImportError:
            return {}

    orch.add_task(
        "Shodan Passive Intelligence", _shodan_recon,
        phase=ScanPhase.RECON,
        modes=WEBNET_MODES,
        timeout=120,
    )

    # ═══ Phase: ADAPTIVE PROFILING (WAF fingerprint, tech stack) ═══
    async def _adaptive_profile(**kw):
        try:
            from heaven.recon.adaptive_intel import AdaptiveIntelligence
            import aiohttp
            intel = AdaptiveIntelligence()
            profiles = []
            async with _egress_cs(
                            timeout=aiohttp.ClientTimeout(total=25, connect=10)) as session:
                for url in targets.get("urls", []):
                    p = await intel.profile_target(session, url)
                    profiles.append({
                        "url": url, "waf": p.waf.name if p.waf else None,
                        "tech": p.technologies, "server": p.server,
                        "recommended_attacks": p.recommended_attacks,
                    })
            return {"profiles": profiles}
        except ImportError:
            return {}

    adapt_id = orch.add_task(
        "Adaptive Target Profiling", _adaptive_profile,
        phase=ScanPhase.RECON, depends_on=[web_id],
        modes=WEBAPI_MODES,
    )

    # ═══ Phase: AI_PARSE (Layer B, agentic recon parser) ═══
    # Feeds raw recon output through an LLM with tool use to produce
    # structured AssetProfile records. No-op when LLM gateway is
    # unavailable, the deterministic adaptive_intel.py stays the
    # primary path.
    async def _ai_parse_recon(**kw):
        try:
            from heaven.ai.recon_agent import ReconAgent
        except ImportError:
            return {"skipped": True, "reason": "heaven.ai not importable"}
        agent = ReconAgent()
        if not agent.available:
            return {"skipped": True, "reason": "LLM gateway unavailable"}

        # Collect raw recon from completed upstream tasks
        recon_inputs: list[dict] = []
        for tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for host in data.get("hosts", []):
                recon_inputs.append(host)
            for prof in data.get("profiles", []):
                recon_inputs.append(prof)

        if not recon_inputs:
            return {"asset_profiles": [], "skipped": True, "reason": "no recon inputs"}

        profiles = []
        for recon in recon_inputs[:25]:  # cap LLM-call budget per scan
            try:
                profile = await agent.parse(recon)
                profiles.append(profile.model_dump() if hasattr(profile, "model_dump")
                                else profile.__dict__)
            except Exception as e:
                logger.warning(f"recon_agent failed on input: {e}")
        return {"asset_profiles": profiles, "count": len(profiles)}

    ai_parse_id = orch.add_task(
        "AI Recon Parsing", _ai_parse_recon,
        phase=ScanPhase.AI_PARSE,
        depends_on=[net_id, web_id, adapt_id, hp_id],
        timeout=300,
    )

    # ═══ Phase: VULN_SCAN ═══
    async def _lookup_vulnerabilities(**kw):
        try:
            from heaven.vulnscan.nvd_client import lookup_vulnerabilities
            # Collect discovered services and technologies
            cpes = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                # From network scan
                for host in data.get("hosts", []):
                    for p in host.get("open_ports", []):
                        if p.get("cpe"):
                            cpes.append(p["cpe"])
                # From adaptive profile
                for p in data.get("profiles", []):
                    for tech in p.get("tech", []):
                        cpes.append(f"cpe:2.3:a:{tech.lower()}:{tech.lower()}:*:*:*:*:*:*:*")
            result = await lookup_vulnerabilities(scan_id=orch.scan_id, cpes=list(set(cpes)))
            # This NVD CPE sweep returns a broad CVE *catalog* keyed by CPE, not
            # host-anchored findings, the entries carry no vuln_type / target /
            # confidence, so emitting them as "vulnerabilities" floods the live
            # view with hundreds of blank conf=0.00 lines, inflates the running
            # findings counter, and then every one is dropped by dedup (no stable
            # identity). The curated inline+live CVE mapper (`_cve_map`) is the
            # authoritative finding source. Publish the catalog under a key the
            # orchestrator does NOT collect as findings so it stays out of the
            # finding stream, and keep its KEV/EPSS enrichment for a post-dedup
            # cross-reference onto the real findings by CVE id.
            if isinstance(result, dict) and "vulnerabilities" in result:
                result["nvd_cve_catalog"] = result.pop("vulnerabilities")
            return result
        except ImportError:
            return {}

    vuln_id = orch.add_task(
        "Vulnerability Mapping", _lookup_vulnerabilities,
        phase=ScanPhase.VULN_SCAN,
        depends_on=[net_id, web_id, cloud_id, hp_id],
    )

    # ═══ Phase: ANOMALY PROBE (behavioural fuzzing, not 0-day discovery) ═══
    async def _anomaly_probe(**kw):
        try:
            from heaven.vulnscan.anomaly_probe import WebAnomalyProbe
            from heaven.vulnscan.url_surface import has_injectable_surface
            import aiohttp
            import time
            scanner = WebAnomalyProbe()
            candidates = []
            # The anomaly probe fires the MOST requests of any web task (payloads ×
            # params × URLs). When a target starts throttling / dropping our
            # connections mid-scan, a real defensive response to a heavy scan,
            # every one of those requests stalls to its connect timeout, and the
            # task would otherwise burn its entire 600 s budget for ZERO extra
            # findings (a throttled target answers nothing new), dominating the
            # scan wall-clock and starving nothing but the clock. Two guards keep
            # it bounded and honest: a short per-request connect timeout so a
            # dropped SYN fails fast, and a monotonic wall-budget that stops the
            # sweep once the probe alone has run too long, the point at which the
            # target is plainly not answering, so continuing only delays the report.
            _budget_s = 180.0
            _started = time.monotonic()
            _stalls = 0
            _budget_hit = False
            _audited = 0
            async with _egress_cs(
                            timeout=aiohttp.ClientTimeout(total=15, connect=5)) as session:
                for url in targets.get("urls", []):
                    if time.monotonic() - _started > _budget_s:
                        _budget_hit = True
                        logger.warning(
                            "Anomaly Probe: %.0fs wall-budget reached (target likely "
                            "throttling): stopping the sweep early with %d candidate(s) "
                            "instead of stalling on unanswered requests.",
                            _budget_s, len(candidates))
                        break
                    # A parameter-less static document (.md/.pdf/.png …) has no
                    # server-side surface for the anomaly payloads (cmdi/SSTI/
                    # traversal all need a param), so skip it rather than spend
                    # the per-URL battery, several payloads are time-based, on a
                    # URL that categorically cannot yield a candidate.
                    if not has_injectable_surface(url):
                        continue
                    _audited += 1
                    try:
                        # Hand the probe the SAME wall-budget so it can stop
                        # mid-URL: several per-param tests are time-based, so one
                        # slow/throttling URL battery could otherwise overrun the
                        # between-URL budget check below and run to the hard task
                        # cap (the 562s symptom). Preempting only ends the sweep
                        # sooner, it never fabricates a candidate.
                        found = await scanner.scan_endpoint(
                            session, url, ["id", "q", "page", "file", "url"],
                            deadline=_started + _budget_s)
                    except (aiohttp.ClientError, asyncio.TimeoutError):
                        # A URL the target dropped: count it and bail out of the
                        # whole probe if the target has gone dark for several in a
                        # row (nothing more to learn, only time to lose).
                        _stalls += 1
                        if _stalls >= 3:
                            _budget_hit = True
                            logger.warning(
                                "Anomaly Probe: %d consecutive unanswered targets: "
                                "target appears to be dropping our connections; "
                                "stopping early.", _stalls)
                            break
                        continue
                    _stalls = 0
                    candidates.extend([{
                        "target": c.target, "category": c.category,
                        # vuln_type drives KB enrichment (CWE/OWASP/MITRE/CVSS-vector);
                        # without it the anomaly category resolved to no KB entry and
                        # the finding rendered with blank taxonomy columns.
                        "vuln_type": c.category,
                        "severity": c.severity, "description": c.description,
                        "confidence": c.confidence, "cwe": c.cwe_id,
                        "evidence": dict(c.evidence or {}),
                        "remediation": c.remediation,
                        "technique": c.technique,
                    } for c in found])
            result = {"candidates": candidates, "total": len(candidates)}
            if _budget_hit:
                # Time-starved sweep: flag PARTIAL coverage so the report does
                # not read a thin result as a clean target.
                result["budget_exhausted"] = True
                result["urls_requested"] = len(targets.get("urls", []))
                result["urls_audited"] = _audited
            return result
        except ImportError:
            return {}

    zday_id = orch.add_task(
        "Anomaly Probe", _anomaly_probe,
        phase=ScanPhase.VULN_SCAN, depends_on=[adapt_id],
        modes=WEBAPI_MODES,
        # Hard ceiling well under the old 600 s: the internal wall-budget (now
        # threaded INTO scan_endpoint so it preempts between params mid-URL, not
        # only between URLs) + the consecutive-stall breaker stop the probe long
        # before this. A single in-flight request still can't be interrupted
        # mid-flight, so keep a firm cap as the last backstop against one hung
        # sweep dominating the scan.
        timeout=300,
    )

    # ═══ Phase: ADVANCED ATTACKS ═══
    async def _advanced_attacks(**kw):
        try:
            from heaven.vulnscan.advanced_attacks import run_advanced_tests
            from heaven.vulnscan.url_surface import has_injectable_surface, origin_of
            import aiohttp
            import time
            findings = []
            # Build scan_data from completed recon results so JWT + race tests fire
            scan_data: dict = {"jwt_tokens": [], "critical_endpoints": []}

            def _endpoint(ep: Any, default_method: str = "GET") -> dict:
                # Recon emits endpoints in several shapes: a bare URL string, a
                # crawler dict ({"url": ..., "method": ...}) or a form dict
                # ({"action": ..., "method": ...}). The race tester needs a URL
                # string AND the method the endpoint was DISCOVERED with: force-
                # POSTing a navigational GET link turns an ordinary read into a
                # spurious "limit overrun" (a connection/worker timing artifact),
                # so carry the real verb through and let the detector skip GETs.
                # Coerce here so a dict can never reach ``.lower()`` and crash the
                # whole ADVANCED phase.
                if isinstance(ep, str):
                    return {"url": ep.strip(), "method": default_method}
                if isinstance(ep, dict):
                    return {
                        "url": str(ep.get("url") or ep.get("action") or "").strip(),
                        "method": str(ep.get("method") or default_method).upper(),
                    }
                return {"url": "", "method": default_method}

            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                scan_data["jwt_tokens"].extend(data.get("jwt_tokens", []))
                # Crawled navigational links are GET; forms carry their own method.
                for ep in data.get("endpoints", []):
                    e = _endpoint(ep, default_method="GET")
                    if e["url"]:
                        scan_data["critical_endpoints"].append(e)
                for ep in data.get("forms", []):
                    e = _endpoint(ep, default_method="GET")
                    if e["url"]:
                        scan_data["critical_endpoints"].append(e)
            # The per-URL battery (default-cred spray, race, CL.TE smuggling) is
            # the heaviest web task, so bound it two ways, mirroring the anomaly
            # probe: skip URLs with no injectable surface (a parameter-less
            # static .md/.pdf/.png can't carry any of these), and run the
            # origin-level smuggling probe once per origin (it stalls to its
            # timeout on a normal server, so paying that per-path dominated the
            # scan). A monotonic wall-budget is the final backstop so one slow
            # sweep can never run away, the phase deadline still bounds it above.
            _budget_s = 180.0
            _started = time.monotonic()
            _seen_origins: set[str] = set()
            _budget_hit = False
            _audited = 0
            async with _egress_cs(
                            timeout=aiohttp.ClientTimeout(total=25, connect=10)) as session:
                for url in targets.get("urls", []):
                    if time.monotonic() - _started > _budget_s:
                        _budget_hit = True
                        logger.warning(
                            "Advanced Exploitation: %.0fs wall-budget reached; "
                            "stopping the sweep early with %d finding(s).",
                            _budget_s, len(findings))
                        break
                    if not has_injectable_surface(url):
                        continue
                    origin = origin_of(url)
                    first_for_origin = origin not in _seen_origins
                    _seen_origins.add(origin)
                    _audited += 1
                    found = await run_advanced_tests(
                        session, url, scan_data=scan_data,
                        include_smuggling=first_for_origin)
                    findings.extend([{
                        "target": f.target, "vuln_type": f.vuln_type,
                        "severity": f.severity, "title": f.title,
                        "confidence": f.confidence,
                    } for f in found])
            result = {"findings": findings, "total": len(findings)}
            if _budget_hit:
                # Time-starved sweep: flag PARTIAL coverage so the report does
                # not read a thin result as a clean target.
                result["budget_exhausted"] = True
                result["urls_requested"] = len(targets.get("urls", []))
                result["urls_audited"] = _audited
            return result
        except ImportError:
            return {}

    adv_id = orch.add_task(
        "Advanced Exploitation Tests", _advanced_attacks,
        phase=ScanPhase.VULN_SCAN, depends_on=[adapt_id, deep_id],
        modes=WEBAPI_MODES,
        timeout=600,
    )

    # ═══ Phase: SCA, exposed dependency manifests → OSV.dev ═══
    async def _sca_probe(**kw):
        """Audit any dependency manifest the app exposes (requirements.txt,
        package-lock.json, composer.lock, go.sum, …) against OSV.dev. This
        catches known-vulnerable *dependencies*, the class NVD's CPE search
        and HEAVEN's inline CVE table cannot cover."""
        try:
            import aiohttp

            from heaven.vulnscan.sca_scanner import (
                SUPPORTED_MANIFEST_NAMES, scan_manifest_text,
            )
        except ImportError:
            return {}
        from urllib.parse import urlparse

        origins: set[str] = set()
        for url in targets.get("urls", []):
            p = urlparse(url)
            if p.scheme and p.netloc:
                origins.add(f"{p.scheme}://{p.netloc}")
        if not origins:
            return {}

        findings: list[dict] = []
        async with _egress_cs(
                        timeout=aiohttp.ClientTimeout(total=15, connect=8)) as session:
            for origin in origins:
                for name in SUPPORTED_MANIFEST_NAMES:
                    url = f"{origin}/{name}"
                    try:
                        async with session.get(url, allow_redirects=False) as resp:
                            if resp.status != 200:
                                continue
                            text = await resp.text()
                    except Exception:  # noqa: BLE001 - unreachable path, try next
                        logger.debug("suppressed non-fatal exception", exc_info=True)
                        continue
                    if text.strip():
                        findings.extend(
                            await scan_manifest_text(name, text, target=url))
        return {"findings": findings, "total": len(findings)}

    orch.add_task(
        "Dependency Audit (SCA/OSV)", _sca_probe,
        phase=ScanPhase.VULN_SCAN, depends_on=[deep_id],
        modes=frozenset({M.WEB, M.DEVSECOPS, M.CI}),
        timeout=300,
    )

    # ═══ Phase: AI HYPOTHESIS → VERIFY (LLM proposes, real detectors confirm) ═══
    # The "thinking → finding" link: the LLM reads the parsed tech stack +
    # endpoints and proposes which vuln classes are worth probing; HEAVEN then
    # verifies each with a genuine detector and reports only confirmed findings.
    # No-op without an LLM key (deterministic scanners already cover the surface).
    async def _ai_hypothesis(**kw):
        try:
            from heaven.ai.vuln_hypothesis import (
                VulnHypothesisAgent, verify_hypotheses,
            )
        except ImportError:
            return {"skipped": True, "reason": "heaven.ai not importable"}
        agent = VulnHypothesisAgent()
        if not agent.available:
            return {"skipped": True, "reason": "LLM gateway unavailable"}

        # Gather the AssetProfiles produced by AI_PARSE + discovered endpoints.
        profile: dict = {}
        endpoints: list[dict] = []
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for p in data.get("asset_profiles", []) or []:
                if isinstance(p, dict):
                    profile.setdefault("tech_stack", [])
                    profile["tech_stack"] += p.get("tech_stack", []) or []
                    if p.get("waf_detected"):
                        profile["waf_detected"] = p["waf_detected"]
            for ep in data.get("endpoints", []) or []:
                if isinstance(ep, dict) and ep.get("url"):
                    endpoints.append(ep)
        for u in targets.get("urls", []):
            endpoints.append({"url": u})
        if not endpoints:
            return {"skipped": True, "reason": "no endpoints to reason about"}

        out = await agent.propose(profile, endpoints, max_hypotheses=8)
        hyps = getattr(out, "hypotheses", []) or []
        if not hyps:
            return {"findings": [], "hypotheses": 0}
        # The scan already passed the authorization gate, so active verify is OK.
        res = await verify_hypotheses(hyps, authorized=True, oast=None)
        res["hypotheses"] = len(hyps)
        return res

    orch.add_task(
        "AI Hypothesis → Verify", _ai_hypothesis,
        phase=ScanPhase.VULN_SCAN, depends_on=[ai_parse_id, deep_id],
        modes=WEBAPI_MODES,
        timeout=600,
    )

    # ═══ Phase: NUCLEI SCAN ═══
    async def _nuclei_scan(**kw):
        try:
            from heaven.vulnscan.nuclei_scanner import scan_nuclei
        except ImportError:
            return {}
        urls = list(targets.get("urls", []))
        stealth = targets.get("stealth_level", "normal")
        # Enrich with crawler-discovered endpoints, BEST EFFORT. A malformed
        # task result (non-dict endpoints, missing keys, a result whose `.data`
        # is a string) must never raise and fail the whole Nuclei task; that's
        # what caused "Nuclei Scanner failed: 'str'". Guard every access.
        try:
            for _tid, res in orch.results.items():
                data = getattr(res, "data", None)
                if getattr(res, "state", None) == TaskState.COMPLETED and isinstance(data, dict):
                    eps = data.get("endpoints")
                    if not isinstance(eps, list):
                        continue
                    for ep in eps:
                        u = ep.get("url") if isinstance(ep, dict) else None
                        if u and u not in urls:
                            urls.append(u)
        except Exception as e:  # noqa: BLE001 - enrichment is optional
            logger.debug(f"nuclei URL enrichment skipped: {e}")
        # Nuclei self-salvages on its own timeout (it kills the process and parses
        # the partial JSONL), so this internal deadline is a soft cap, not a loss.
        # Bound it by _NUCLEI_TIMEOUT_S so Nuclei fires-and-salvages before the
        # orchestrator's hard cancel WITHOUT expanding to the whole scan budget
        # and starving the concurrent injection sweep (see _NUCLEI_TIMEOUT_S).
        return await scan_nuclei(
            urls, stealth_level=stealth,
            timeout=min(current_task_budget() or _NUCLEI_TIMEOUT_S, _NUCLEI_TIMEOUT_S),
        )

    nuclei_id = orch.add_task(
        "Nuclei Scanner", _nuclei_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[adv_id],
        modes=WEBNET_MODES,
        timeout=1800,
    )

    # ═══ Phase: SSL/TLS AUDIT ═══
    async def _ssl_scan(**kw):
        try:
            from heaven.vulnscan.ssl_scanner import scan_ssl_targets
            from urllib.parse import urlparse
            # Build "host:port" string list, scan_ssl_targets accepts list[str]
            ssl_targets: list[str] = []

            def _add_ssl_target(tgt: str) -> None:
                if tgt not in ssl_targets:
                    ssl_targets.append(tgt)

            for url in targets.get("urls", []):
                parsed = urlparse(url)
                host = parsed.hostname or ""
                # Only audit URLs actually served over TLS. A plain http:// URL was
                # fetched in cleartext, so its port (usually :80) has no TLS to
                # audit, scanning it yields nothing and, when a crawl produces many
                # same-host http URLs, floods this phase with duplicate :80 probes
                # that can exhaust its timeout. Real TLS ports found by the network
                # scan are added separately below.
                if host and parsed.scheme == "https":
                    _add_ssl_target(f"{host}:{parsed.port or 443}")
            # Also probe TLS ports found during network scan
            net_res = orch.results.get(orch.net_task_id or "")
            if net_res and net_res.data and isinstance(net_res.data, dict):
                for h in net_res.data.get("hosts", []):
                    ip = h.get("ip", "")
                    for port_info in h.get("open_ports", []):
                        port = port_info.get("port", 0)
                        svc = (port_info.get("service") or "").lower()
                        if port in (443, 8443) or "https" in svc or "ssl" in svc or "tls" in svc:
                            target_str = f"{ip}:{port}"
                            if target_str not in ssl_targets:
                                ssl_targets.append(target_str)
            if not ssl_targets:
                return {"skipped": True, "reason": "no HTTPS/TLS targets found"}
            # scan_ssl_targets returns {"findings": [...], "vulnerabilities": [...], "total": int, ...}
            return await scan_ssl_targets(ssl_targets,
                                          time_budget=current_task_budget())
        except ImportError:
            return {}

    ssl_id = orch.add_task(
        "SSL/TLS Audit", _ssl_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[net_id, web_id],
        modes=WEBNET_MODES,
        concurrency_group="network", timeout=300,
    )

    # ═══ Phase: NETWORK SERVICE EXPOSURE ═══
    # Turn the discovered port/service inventory into real findings for network
    # devices (routers/switches/firewalls) and hosts: cleartext management
    # protocols (Telnet/FTP/r-services/TFTP), SNMP exposure with an active
    # READ-ONLY default-community probe, and high-risk appliance planes
    # (Cisco Smart Install, IPMI). Without this a scan of a Cisco router produced
    # only an inventory and no findings. Runs wherever network recon runs.
    async def _net_exposure_scan(**kw):
        try:
            from heaven.recon.network_exposure import analyze_network_exposure
        except ImportError:
            return {}
        net_res = orch.results.get(orch.net_task_id or "")
        if not (net_res and net_res.data and isinstance(net_res.data, dict)):
            return {"skipped": True, "reason": "no network recon data"}
        # Active SNMP default-community probe is a plain read; keep it on unless a
        # very stealthy profile is selected (then passive detection only).
        active = str(targets.get("stealth_level", "normal")).lower() not in (
            "paranoid", "max", "maximum")
        return await analyze_network_exposure(net_res.data, active_snmp=active)

    orch.add_task(
        "Network Service Exposure", _net_exposure_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[net_id],
        modes=NET_MODES,
        concurrency_group="network", timeout=300,
    )

    # ═══ Phase: DoS / DDoS SUSCEPTIBILITY ═══
    # Reflection/amplification reflector detection (NTP monlist, open DNS
    # resolver, SSDP, memcached, CLDAP, chargen, QOTD, RIPv1, NetBIOS) with a
    # measured amplification factor, plus a single-connection slow-HTTP
    # (Slowloris) susceptibility check on discovered web endpoints. Every probe
    # is ONE benign, read-only packet/connection, never a flood. Answers the
    # CEH/CPENT "Denial-of-Service" domain honestly (susceptibility, not attack).
    async def _dos_scan(**kw):
        try:
            from heaven.vulnscan.dos_probe import scan_dos_targets
        except ImportError:
            return {}
        net_res = orch.results.get(orch.net_task_id or "")
        net_payload = net_res.data if (net_res and isinstance(net_res.data, dict)) else {}
        return await scan_dos_targets(
            net_data=net_payload,
            urls=targets.get("urls", []),
            targets=targets.get("ips", []),
        )

    orch.add_task(
        "DoS / DDoS Susceptibility", _dos_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[net_id],
        modes=frozenset({M.DOS}),
        concurrency_group="network", timeout=300,
    )

    # ═══ Phase: SNIFFING / INTERNAL MITM SUSCEPTIBILITY ═══
    # Name-poisoning attack surface for an internal engagement: NBT-NS (137),
    # LLMNR (5355) and mDNS (5353) responders that Responder/Inveigh abuse to
    # capture NetNTLM hashes, plus a mitm6 (dual-stack IPv6) posture flag. Each
    # check is ONE benign name-resolution query, nothing is poisoned or relayed.
    async def _mitm_scan(**kw):
        try:
            from heaven.recon.mitm_probe import scan_mitm_targets
        except ImportError:
            return {}
        net_res = orch.results.get(orch.net_task_id or "")
        net_payload = net_res.data if (net_res and isinstance(net_res.data, dict)) else {}
        return await scan_mitm_targets(
            net_data=net_payload,
            targets=targets.get("ips", []),
        )

    orch.add_task(
        "Sniffing / MITM Susceptibility", _mitm_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[net_id],
        modes=frozenset({M.SNIFF}),
        concurrency_group="network", timeout=300,
    )

    # ═══ Phase: MALWARE / BACKDOOR THREAT DETECTION ═══
    # Indicators of an already-compromised or deliberately-backdoored host:
    # known backdoor/RAT listener ports (Ingreslock, NetBus, Back Orifice…),
    # unauthenticated shell banners, trojaned service versions (vsftpd 2.3.4,
    # UnrealIRCd 3.2.8.1, ProFTPD 1.3.3c), and a webshell signature sweep on web
    # targets. Read-only banner reads + GETs, no payload is run, no command is
    # sent to a discovered shell.
    async def _malware_scan(**kw):
        try:
            from heaven.vulnscan.malware_scan import scan_malware_targets
        except ImportError:
            return {}
        net_res = orch.results.get(orch.net_task_id or "")
        net_payload = net_res.data if (net_res and isinstance(net_res.data, dict)) else {}
        return await scan_malware_targets(
            net_data=net_payload,
            urls=targets.get("urls", []),
            targets=targets.get("ips", []),
        )

    orch.add_task(
        "Malware / Backdoor Detection", _malware_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[net_id],
        modes=frozenset({M.MALWARE}),
        concurrency_group="network", timeout=300,
    )

    # ═══ Phase: UNSUPPORTED / END-OF-LIFE SOFTWARE ═══
    # Turn the discovered product/version/OS inventory into CWE-1104 findings for
    # software past its vendor end-of-life date. Deterministic and version-gated,
    # a finding fires only on a confirmed EOL match, with the vendor date attached.
    async def _eol_scan(**kw):
        try:
            from heaven.vulnscan.eol_scanner import scan_eol_from_net
        except ImportError:
            return {}
        net_res = orch.results.get(orch.net_task_id or "")
        if not (net_res and net_res.data and isinstance(net_res.data, dict)):
            return {"skipped": True, "reason": "no network recon data"}
        return await scan_eol_from_net(net_res.data)

    orch.add_task(
        "Unsupported Software Audit", _eol_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[net_id],
        modes=NET_MODES,
        concurrency_group="network", timeout=120,
    )

    # ═══ Phase: AUTH SCANNER ═══
    async def _auth_scan(**kw):
        try:
            from heaven.vulnscan.auth_scanner import scan_auth_targets
            # Gather URLs; build crawl_data keyed by URL (scan_auth_targets expects {url: {"forms":[...]}})
            urls = list(targets.get("urls", []))
            crawl_data: dict = {}
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                # Merge per-URL form data from crawler results
                for url_forms in data.get("url_forms", {}).items():
                    base_url, forms = url_forms
                    crawl_data.setdefault(base_url, {}).setdefault("forms", []).extend(forms)
                # Also collect extra endpoint URLs
                for ep in data.get("endpoints", []):
                    ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                    if ep_url and ep_url not in urls:
                        urls.append(ep_url)
            if not urls:
                return {"skipped": True, "reason": "no URLs to auth-scan"}
            # Soft-cap the fan-out at 90% of this task's effective (scope/stealth-
            # scaled) deadline so a throttling host with hundreds of crawled URLs
            # returns the findings gathered so far instead of being cancelled at
            # the hard timeout with total loss. Same soft-deadline pattern as the
            # injection sweep. Using the *effective* timeout (not the 600s base)
            # means an aggressive/full scan actually spends its scaled budget
            # before the deadline rather than stopping hundreds of seconds early.
            _auth_task = orch.tasks.get(auth_id)
            _eff = orch._effective_timeout(_auth_task) if _auth_task else 600.0
            # scan_auth_targets returns {"findings": [...], "vulnerabilities": [...], "total": int}
            return await scan_auth_targets(
                urls, crawl_data=crawl_data,
                time_budget=(_eff * 0.9) if _eff else None)
        except ImportError:
            return {}

    auth_id = orch.add_task(
        "Authentication Security Audit", _auth_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, adapt_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=600,
    )

    # ═══ Phase: OAUTH / OIDC / SAML FLOW ABUSE (account takeover) ═══
    # Deeper than the auth scanner's endpoint discovery: reads the provider's
    # discovery metadata for flow weaknesses (implicit flow, missing PKCE, ROPC)
    # and proves redirect_uri bypass / password-reset host-poisoning / SAML
    # signature-stripping on OBSERVED redirects and reflections only.
    async def _oauth_flow_scan(**kw):
        try:
            from heaven.vulnscan.oauth_scanner import scan_oauth_flows
        except ImportError:
            return {}
        urls = list(targets.get("urls", []))
        reset_urls: list[str] = []
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                if not ep_url:
                    continue
                if ep_url not in urls:
                    urls.append(ep_url)
                low = ep_url.lower()
                if any(h in low for h in ("reset", "forgot", "recover",
                                          "lostpassword", "password")):
                    reset_urls.append(ep_url)
        if not urls:
            return {"skipped": True, "reason": "no URLs for OAuth/SAML flow audit"}
        return await scan_oauth_flows(
            urls, reset_urls=reset_urls, oast=await orch.get_oast(),
            time_budget=current_task_budget())

    orch.add_task(
        "OAuth / OIDC / SAML Flow Audit", _oauth_flow_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, adapt_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=300,
    )

    # ═══ Phase: WEB FUZZER ═══
    async def _web_fuzz(**kw):
        try:
            from heaven.vulnscan.web_fuzzer import fuzz_targets
            urls = list(targets.get("urls", []))
            # Include endpoints discovered during deep recon
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                for ep in data.get("endpoints", []):
                    ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                    if ep_url and ep_url not in urls:
                        urls.append(ep_url)
            # Skip parameter-less static documents/assets: method fuzzing, CORS,
            # cache-poisoning and hidden-param probes have no server-side surface
            # to act on there, so a target that ships many static files (e.g. a
            # set of localized README.*.md) would otherwise stretch this task for
            # no finding. The origin root and every dynamic/extension-less route
            # are kept.
            from heaven.vulnscan.url_surface import has_injectable_surface
            urls = [u for u in urls if has_injectable_surface(u)]
            if not urls:
                return {"skipped": True, "reason": "no URLs to fuzz"}
            # Pass the stealth level through, fuzz_targets derives concurrency,
            # inter-request delay AND the parameter-discovery toggle from it, so
            # all four levels behave distinctly (not just a stealthy/loud binary).
            # fuzz_targets returns {"findings": [...], "vulnerabilities": [...], "total": int}
            return await fuzz_targets(urls, stealth_level=stealth,
                                      time_budget=current_task_budget())
        except ImportError:
            return {}

    fuzz_id = orch.add_task(
        "Web Application Fuzzing", _web_fuzz,
        phase=ScanPhase.VULN_SCAN, depends_on=[adapt_id, deep_id],
        modes=WEB_MODES,
        concurrency_group="web", timeout=600,
    )

    async def _h2c_smuggle(**kw):
        """Confirm h2c-smuggling access-control bypasses on web origins.

        Reduces the target URLs to unique origins and feeds the detector any
        path the scan already saw answer 403 (the proxy-guarded routes most
        worth testing through the tunnel), alongside its built-in guarded-path
        list. Reports only confirmed differentials (proxy-denied → tunnel-2xx).
        """
        try:
            from heaven.vulnscan.h2c_smuggling import (
                available, scan_h2c_smuggling,
            )
        except ImportError:
            return {}
        if not available():
            return {}
        from urllib.parse import urlparse

        origins: list[str] = []
        seen: set[str] = set()
        restricted: set[str] = set()
        # Harvest 403 paths the scan already observed (best-effort).
        for _tid, res in orch.results.items():
            data = res.data if (res.data and isinstance(res.data, dict)) else {}
            for f in data.get("findings", []) or []:
                if not isinstance(f, dict):
                    continue
                ev = f.get("evidence", {}) if isinstance(f.get("evidence"), dict) else {}
                if str(ev.get("status") or ev.get("status_code") or "") == "403":
                    u = ev.get("url") or f.get("target") or ""
                    path = urlparse(u).path if "://" in str(u) else ""
                    if path and path != "/":
                        restricted.add(path)
        for u in targets.get("urls", []):
            p = urlparse(u if "://" in u else f"http://{u}")
            if not p.hostname:
                continue
            origin = f"{p.scheme or 'http'}://{p.hostname}" + (
                f":{p.port}" if p.port else "")
            if origin not in seen:
                seen.add(origin)
                origins.append(origin)
        if not origins:
            return {"skipped": True, "reason": "no web origins"}
        findings = await scan_h2c_smuggling(
            origins, restricted_paths=sorted(restricted)[:8],
            timeout=min(10.0, max(4.0, current_task_budget() / max(1, len(origins)))))
        return {"findings": findings, "total": len(findings)}

    orch.add_task(
        "h2c Smuggling (access-control bypass)", _h2c_smuggle,
        phase=ScanPhase.VULN_SCAN, depends_on=[adapt_id, deep_id],
        modes=WEB_MODES, concurrency_group="web", timeout=180,
    )

    # ═══ Phase: WEB-TIER TECH FINGERPRINT (EOL + CVE from HTTP headers) ═══
    # nmap sees the front listener (Apache); the runtime stack behind it (PHP,
    # ASP.NET, the OpenSSL the server links) is disclosed only in HTTP response
    # headers. Extract those versioned components and run them through the SAME
    # EOL + CVE pipelines, so an end-of-life PHP 5.x named only in X-Powered-By is
    # surfaced as CWE-1104 + CVE-mapped, and listed in the host inventory.
    async def _web_tech(**kw):
        try:
            from heaven.recon.web_tech import scan_web_tech
        except ImportError:
            return {}
        urls = list(targets.get("urls", []))
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                if ep_url and ep_url not in urls:
                    urls.append(ep_url)
        if not urls:
            return {"skipped": True, "reason": "no URLs to fingerprint"}
        # Returns {findings, vulnerabilities, web_components, hosts, total}.
        # The emitted `hosts` carry web_components only (no ports), so the CVE-map
        # phase does not re-map them and the inventory gains no phantom ports.
        return await scan_web_tech(urls, time_budget=current_task_budget())

    web_tech_id = orch.add_task(
        "Web Technology Fingerprint (EOL + CVE)", _web_tech,
        phase=ScanPhase.VULN_SCAN, depends_on=[adapt_id, deep_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=120,
    )

    async def _edge_kev(**kw):
        """Active edge/VPN appliance KEV fingerprint (Citrix, Ivanti, FortiOS, PAN,
        Exchange, F5). Read-only login-surface probes; the #1 external entry point."""
        try:
            from heaven.vulnscan.edge_kev import scan_edge_appliances
        except ImportError:
            return {}
        urls = list(targets.get("urls", []))
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                if ep_url and ep_url not in urls:
                    urls.append(ep_url)
        if not urls:
            return {"skipped": True, "reason": "no URLs to fingerprint"}
        return await scan_edge_appliances(urls, time_budget=current_task_budget())

    edge_kev_id = orch.add_task(
        "Edge / VPN Appliance KEV Fingerprint", _edge_kev,
        phase=ScanPhase.VULN_SCAN, depends_on=[adapt_id, deep_id],
        modes=WEBNET_MODES,
        concurrency_group="web", timeout=120,
    )

    # ═══ Phase: MISCONFIG & OUT-OF-BAND (CORS/cookies/JWT/redirect/SSRF/XXE) ═══
    async def _misconfig_oob(**kw):
        try:
            from heaven.vulnscan.misconfig_scanner import scan_misconfig
            from heaven.vulnscan.oob_scanner import scan_oob
        except ImportError:
            return {}

        urls = list(targets.get("urls", []))
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                if ep_url and ep_url not in urls:
                    urls.append(ep_url)
        # OOB (SSRF/XXE/blind-cmdi) needs an injectable parameter and the in-band
        # misconfig checks add nothing on a parameter-less static document, so
        # skip those URLs rather than pay a per-URL probe on each localized
        # README / manual a target ships. Dynamic routes and the root are kept.
        from heaven.vulnscan.url_surface import has_injectable_surface
        urls = [u for u in urls if has_injectable_surface(u)]
        if not urls:
            return {"skipped": True, "reason": "no URLs for misconfig/OOB scan"}

        findings: list[dict] = []
        # Deterministic, in-band misconfiguration checks (no collaborator needed).
        mis = await scan_misconfig(urls, time_budget=current_task_budget())
        findings.extend(mis.get("findings", []))

        # Out-of-band SSRF / XXE / blind-cmdi proof needs a collaborator the
        # target can reach. Loopback by default (covers localhost/lab targets);
        # for a remote engagement you're authorized to receive callbacks from,
        # set HEAVEN_OAST_HOST=<routable-ip> (and optionally HEAVEN_OAST_BIND=
        # 0.0.0.0 / HEAVEN_OAST_PORT, plus HEAVEN_OAST_DNS_ZONE / PUBLIC_IP for a
        # DNS channel). A finding fires only on a real callback. The run shares
        # ONE collaborator (see ScanOrchestrator.get_oast) so the OOB and
        # injection tasks never collide on the DNS bind.
        oast = await orch.get_oast()
        if oast is not None:
            oob = await scan_oob(urls, oast=oast,
                                 time_budget=current_task_budget())
            findings.extend(oob.get("findings", []))
        else:
            logger.debug("OAST collaborator unavailable; skipping OOB probes")

        return {"findings": findings, "vulnerabilities": findings, "total": len(findings)}

    orch.add_task(
        "Misconfiguration & Out-of-Band Scan", _misconfig_oob,
        phase=ScanPhase.VULN_SCAN, depends_on=[adapt_id, deep_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=600,
    )

    # ═══ Phase: CLIENT-SIDE & SOURCE REVIEW ═══
    # Static analysis of the delivered HTML + inline/linked JS: source/comment
    # review (WSTG-INFO-05), DOM-XSS source→sink, insecure postMessage, sensitive
    # browser storage, XSSI, CSS injection, client resource manipulation, legacy
    # Flash. Read-only; fires only on real matches in the site's own content.
    async def _client_audit(**kw):
        try:
            from heaven.vulnscan.client_audit import scan_client_audit
        except ImportError:
            return {}
        urls = list(targets.get("urls", []))
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                if ep_url and ep_url not in urls:
                    urls.append(ep_url)
        if not urls:
            return {"skipped": True, "reason": "no URLs for client-side audit"}
        return await scan_client_audit(urls, time_budget=current_task_budget())

    orch.add_task(
        "Client-side & Source Review", _client_audit,
        phase=ScanPhase.VULN_SCAN, depends_on=[adapt_id, deep_id],
        modes=WEB_MODES,
        concurrency_group="web", timeout=420,
    )

    # ═══ Phase: CMS (WordPress) HARDENING ═══
    # WordPress-specific hardening failures that generic web detectors miss:
    # exposed admin panel, XML-RPC + pingback, version disclosure, username
    # enumeration. Read-only and fingerprint-gated, it no-ops on non-WordPress
    # sites, so it is safe to run for any web target.
    async def _cms_scan(**kw):
        try:
            from heaven.vulnscan.cms_scanner import scan_cms
        except ImportError:
            return {}
        urls = list(targets.get("urls", []))
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                if ep_url and ep_url not in urls:
                    urls.append(ep_url)
        if not urls:
            return {"skipped": True, "reason": "no URLs for CMS scan"}
        return await scan_cms(urls, time_budget=current_task_budget())

    orch.add_task(
        "CMS Security Scan", _cms_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, deep_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=300,
    )

    # ═══ Phase: INJECTION DISCOVERY (XSS + SQLi first-pass) ═══
    async def _injection_scan(**kw):
        try:
            from heaven.vulnscan.injection_scanner import (
                build_injection_targets,
                scan_for_injections,
            )
        except ImportError:
            return {}

        # Gather every crawler endpoint discovered by completed tasks, then let
        # build_injection_targets() (the single source of truth, also unit-tested)
        # convert the raw input vectors into concrete scan targets + POST forms.
        endpoints: list[dict] = []
        for _tid, res in orch.results.items():
            if getattr(res, "state", None) != TaskState.COMPLETED:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                if isinstance(ep, dict):
                    endpoints.append(ep)

        urls, forms_by_url = build_injection_targets(
            endpoints, seed_urls=list(targets.get("urls", []))
        )

        if not urls and not forms_by_url:
            return {"skipped": True, "reason": "no URLs for injection scanning"}
        # Soft-cap the sweep at 90% of the hard task timeout so a slow target
        # yields the findings gathered so far instead of being cancelled with
        # total loss (which would also skip the dependent IDOR scan).
        # The shared collaborator lets the SQLi path prove out-of-band DNS exfil
        # (zero-FP) when the DNS channel is active; harmless no-op otherwise.
        oast = await orch.get_oast()
        return await scan_for_injections(
            urls, forms_by_url=forms_by_url, stealth_level=stealth,
            time_budget=_INJECTION_TIMEOUT_S * 0.9, oast=oast,
        )

    inject_id = orch.add_task(
        "Injection Discovery (XSS/SQLi)", _injection_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, adapt_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=_INJECTION_TIMEOUT_S,
    )

    # ═══ Phase: BUSINESS-LOGIC ABUSE (numeric tampering + workflow step-skip) ═══
    async def _logic_scan(**kw):
        try:
            from heaven.vulnscan.injection_scanner import build_injection_targets
            from heaven.vulnscan.logic_scanner import scan_business_logic
        except ImportError:
            return {}
        endpoints: list[dict] = []
        for _tid, res in orch.results.items():
            if getattr(res, "state", None) != TaskState.COMPLETED:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                if isinstance(ep, dict):
                    endpoints.append(ep)
        urls, forms_by_url = build_injection_targets(
            endpoints, seed_urls=list(targets.get("urls", [])))
        if not urls and not forms_by_url:
            return {"skipped": True, "reason": "no URLs for business-logic scan"}
        return await scan_business_logic(
            urls, forms_by_url=forms_by_url, time_budget=current_task_budget())

    orch.add_task(
        "Business-Logic Abuse Scan", _logic_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, adapt_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=300,
    )

    # ═══ Phase: FILE-UPLOAD PROBE ═══
    async def _upload_scan(**kw):
        # Active but safe: uploads an inert marker file to any discovered upload
        # form and checks whether a server-executable type is accepted (CWE-434).
        try:
            from heaven.vulnscan.upload_scanner import scan_upload_forms
        except ImportError:
            return {}
        endpoints: list[dict] = []
        for _tid, res in orch.results.items():
            if getattr(res, "state", None) != TaskState.COMPLETED:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for ep in data.get("endpoints", []):
                if isinstance(ep, dict):
                    endpoints.append(ep)
        if not endpoints:
            return {"skipped": True, "reason": "no endpoints for upload probe"}
        # The scan pipeline runs under an established authorization (the CLI
        # `--i-have-authorization` gate has already passed), like the other
        # active web tasks; the probe writes only a benign inert marker file.
        return await scan_upload_forms(endpoints, authorized=True,
                                       time_budget=current_task_budget())

    orch.add_task(
        "File Upload Probe", _upload_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, adapt_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=300,
    )

    # ═══ Phase: DIRECTORY & FILE FUZZING ═══
    async def _dir_fuzz(**kw):
        try:
            from heaven.vulnscan.dir_fuzzer import fuzz_directories
            from urllib.parse import urlparse
            urls = list(targets.get("urls", []))
            # Strip query strings, we fuzz paths, not params
            base_urls: list[str] = []
            seen_bases: set[str] = set()
            for url in urls:
                p = urlparse(url)
                base = f"{p.scheme}://{p.netloc}"
                if base not in seen_bases:
                    seen_bases.add(base)
                    base_urls.append(base)
            if not base_urls:
                return {"skipped": True, "reason": "no base URLs for dir fuzzing"}
            # Collect tech hints from adaptive profile / crawler
            tech_hints: list[str] = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                for p in data.get("profiles", []):
                    tech_hints.extend(p.get("tech", []))
                tech_hints.extend(data.get("technologies", []))
            return await fuzz_directories(base_urls, stealth_level=stealth,
                                          tech_hints=tech_hints,
                                          time_budget=current_task_budget())
        except ImportError:
            return {}

    dir_fuzz_id = orch.add_task(
        "Directory & File Fuzzing", _dir_fuzz,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, adapt_id],
        modes=WEB_MODES,
        concurrency_group="web", timeout=900,
    )

    # ═══ Phase: EXPOSED FILE & SECRET DISCOVERY ═══
    # Content-verified disclosure checks (.git / .env / .htpasswd / source maps /
    # backup copies). Cheap, high-accuracy, and complementary to dir fuzzing,
    # every hit is confirmed against a strict artefact signature, so a soft-404
    # server can't produce a false positive.
    async def _exposure_scan(**kw):
        try:
            from heaven.vulnscan.exposure_scanner import scan_exposures
        except ImportError:
            return {}
        base_urls: list[str] = list(targets.get("urls", []))
        js_files: list[str] = []
        page_urls: list[str] = []
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not isinstance(res.data, dict):
                continue
            for ep in res.data.get("endpoints", []):
                if isinstance(ep, dict):
                    if ep.get("url"):
                        page_urls.append(ep["url"])
                    js_files.extend(ep.get("js_files", []) or [])
                elif isinstance(ep, str):
                    page_urls.append(ep)
        if not base_urls and not page_urls:
            return {"skipped": True, "reason": "no URLs for exposure scan"}
        return await scan_exposures(
            base_urls or page_urls, js_files=list(dict.fromkeys(js_files)),
            page_urls=list(dict.fromkeys(page_urls)), stealth_level=stealth,
            time_budget=current_task_budget(),
        )

    orch.add_task(
        "Exposed File & Secret Discovery", _exposure_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, dir_fuzz_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=600,
    )

    # ═══ Phase: IDOR SCANNING ═══
    async def _idor_scan(**kw):
        try:
            from heaven.vulnscan.idor_scanner import scan_for_idor
            urls = list(targets.get("urls", []))
            forms_by_url: dict = {}
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                for ep in data.get("endpoints", []):
                    ep_url = ep if isinstance(ep, str) else ep.get("url", "")
                    if ep_url and ep_url not in urls:
                        urls.append(ep_url)
                for url_str, forms in data.get("url_forms", {}).items():
                    forms_by_url.setdefault(url_str, []).extend(forms)
            if not urls:
                return {"skipped": True, "reason": "no URLs for IDOR scanning"}
            return await scan_for_idor(urls, forms_by_url=forms_by_url,
                                       stealth_level=stealth,
                                       time_budget=current_task_budget())
        except ImportError:
            return {}

    idor_id = orch.add_task(
        "IDOR & Privilege Escalation Scan", _idor_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, inject_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=600,
    )

    # ═══ Phase: ACCESS-CONTROL AUDIT (multi-role, OWASP A01) ═══
    # Replays privileged-session URLs as anonymous (and, if the operator loaded a
    # second --low-priv session, as that lower role) and raises a finding only on
    # a PROVEN differential, the app protects a resource yet a lower identity
    # still retrieves it. No privileged session ⇒ the task self-skips (nothing to
    # diff against). Crawler ran authenticated, so its endpoints are the
    # privileged-visible surface.
    async def _access_control(**kw):
        try:
            from heaven.vulnscan.access_control import scan_access_control
        except ImportError:
            return {}
        ac_urls: list[str] = list(targets.get("urls", []))
        for _tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not isinstance(res.data, dict):
                continue
            for ep in res.data.get("endpoints", []):
                ep_url = ep if isinstance(ep, str) else (ep.get("url", "") if isinstance(ep, dict) else "")
                if ep_url and ep_url not in ac_urls:
                    ac_urls.append(ep_url)
        if not ac_urls:
            return {"skipped": True, "reason": "no URLs for access-control audit"}
        return await scan_access_control(
            ac_urls, stealth_level=stealth, time_budget=current_task_budget())

    orch.add_task(
        "Access Control Audit (multi-role)", _access_control,
        phase=ScanPhase.VULN_SCAN, depends_on=[web_id, idor_id],
        modes=WEBAPI_MODES,
        concurrency_group="web", timeout=600,
    )

    # ═══ Phase: DNS RECONNAISSANCE ═══
    async def _dns_recon(**kw):
        try:
            from heaven.recon.dns_recon import dns_recon_targets
            # Domains from every target source that can carry a hostname,
            # crucially including the ips bucket, where the CLI/API place plain
            # hostname targets (so `--target example.com` actually enumerates DNS).
            domains: list[str] = _scan_domains(targets)
            # Also gather domains from subdomain enumeration results
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                for sub in data.get("subdomains", []):
                    sub_str = sub if isinstance(sub, str) else sub.get("value", "")
                    d = _registered_domain(sub_str)
                    if d and d not in domains:
                        domains.append(d)
            if not domains:
                return {"skipped": True, "reason": "no domains for DNS recon"}
            # DNS *records* (A/MX/NS/TXT/SOA, the target's own naming & mail
            # infra) are enumerated for every in-scope domain. The subdomain
            # brute-force, which discovers *other* hosts, runs only where the
            # operator authorised subdomain-wide scope, so an exact-host
            # engagement's DNS section lists records but no adjacent subdomains,
            # keeping "Subdomains discovered" consistent with the scan's scope.
            if orch.feedback is not None:
                sub_scope: "bool | set[str]" = {
                    d for d in domains if orch.feedback.scope.allows_subdomains(d)}
            else:
                sub_scope = True
            # dns_recon_targets returns {"findings": [...], "vulnerabilities": [...], "total": int}
            return await dns_recon_targets(domains, subdomains=sub_scope)
        except ImportError:
            return {}

    dns_id = orch.add_task(
        "DNS Security Reconnaissance", _dns_recon,
        phase=ScanPhase.VULN_SCAN, depends_on=[deep_id],
        modes=frozenset({M.WEB, M.NETWORK, M.EMAIL}),
        concurrency_group="network", timeout=300,
    )

    # ═══ Phase: CVE MAPPING (inline DB + NVD) ═══
    async def _cve_map(**kw):
        try:
            from heaven.vulnscan.cve_mapper import map_vulnerabilities
            from heaven.vulnscan.live_cve_feed import LiveCVEFeed
            host_results: list[dict] = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                host_results.extend(data.get("hosts", []))
            if not host_results:
                return {"skipped": True, "reason": "no host results for CVE mapping"}
            # Dynamic fallback: for any service NOT in the inline CVE DB, look it
            # up live (NVD + CIRCL). Degrades gracefully with no network/httpx.
            live_feed = LiveCVEFeed()
            vulns = await map_vulnerabilities(host_results, live_feed=live_feed)
            return {"vulnerabilities": vulns, "total": len(vulns)}
        except ImportError:
            return {}

    cve_map_id = orch.add_task(
        "CVE Mapping (Inline + NVD)", _cve_map,
        phase=ScanPhase.VULN_SCAN, depends_on=[net_id],
        timeout=120,
    )

    # ═══ Phase: VALIDATION ═══
    async def _validate_findings(**kw):
        try:
            from heaven.vulnscan.safe_validator import validate_findings
            # Collect findings
            findings = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                findings.extend(data.get("vulnerabilities", []))
                findings.extend(data.get("candidates", []))
                findings.extend(data.get("findings", []))
            return await validate_findings(scan_id=orch.scan_id, findings=findings)
        except ImportError:
            return {}

    val_id = orch.add_task(
        "PoC Validation", _validate_findings,
        phase=ScanPhase.VALIDATION,
        depends_on=[vuln_id, zday_id, adv_id, nuclei_id, ssl_id, auth_id, fuzz_id, web_tech_id, edge_kev_id, inject_id, dir_fuzz_id, idor_id, dns_id, cve_map_id],
    )

    # ═══ Phase: ACTIVE VERIFICATION (Potential → Confirmed) ═══
    # Gated by targets["verify"] (set by `heaven scan --verify`, implied by
    # --autonomous). Version-banner CVE matches are labelled Potential (the
    # backport problem). For a curated set of well-known CVEs, a SAFE read-only
    # behavioural probe (Apache path-traversal file read, Shellshock canary echo)
    # promotes the finding to Confirmed in place, a negative/absent probe never
    # deletes or downgrades a real finding. Mutates the shared finding dicts so
    # the promotion survives aggregation + dedup.
    async def _active_verify(**kw):
        if not targets.get("verify"):
            return {"skipped": True, "reason": "--verify flag not set"}
        try:
            from heaven.vulnscan.active_verifier import verify_findings
        except Exception as e:  # noqa: BLE001
            return {"skipped": True, "reason": f"active_verifier unimportable: {e}"}
        findings: list[dict] = []
        for tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            findings.extend(data.get("vulnerabilities", []))
            findings.extend(data.get("findings", []))
            findings.extend(data.get("validated_findings", []))
        return await verify_findings(findings=findings, authorized=True,
                                     scan_id=orch.scan_id)

    orch.add_task(
        "Active Verification", _active_verify,
        phase=ScanPhase.EXPLOIT_PROOF, depends_on=[val_id],
        timeout=600,
    )

    # ═══ Phase: AI_TRIAGE (Layer E, LLM borderline FP review) ═══
    # Reviews findings whose confidence sits in the 0.4-0.7 band.
    # No-op when LLM gateway is unavailable.
    async def _ai_triage(**kw):
        try:
            from heaven.ai.fp_review import review_borderline_findings
        except ImportError:
            return {"skipped": True, "reason": "heaven.ai not importable"}
        # Collect candidate findings produced upstream
        candidates: list[dict] = []
        for tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            candidates.extend(data.get("validated_findings", []))
            candidates.extend(data.get("findings", []))
            candidates.extend(data.get("candidates", []))
        if not candidates:
            return {"reviewed": 0, "skipped": True, "reason": "no findings"}
        reviewed = await review_borderline_findings(candidates)
        kept = sum(1 for f in reviewed if not f.get("suppressed"))
        return {"reviewed": len(reviewed), "kept": kept,
                "suppressed": len(reviewed) - kept}

    ai_triage_id = orch.add_task(
        "AI Triage (borderline FPs)", _ai_triage,
        phase=ScanPhase.AI_TRIAGE, depends_on=[val_id],
        timeout=300,
    )

    # ═══ Phase: AI_PLAN (Layer D, LLM attack-chain planner) ═══
    # Uses the AssetProfile records from AI_PARSE + confirmed findings
    # post-triage to propose chains. Wires through plan_to_killchain_findings
    # so the kill-chain analyzer can score the planner's output.
    async def _ai_plan(**kw):
        try:
            from heaven.ai.attack_chain_planner import (
                AttackChainPlanner, plan_to_killchain_findings,
            )
        except ImportError:
            return {"skipped": True, "reason": "heaven.ai not importable"}
        planner = AttackChainPlanner()
        if not planner.available:
            return {"skipped": True, "reason": "LLM gateway unavailable"}

        findings: list[dict] = []
        asset_profiles: list[dict] = []
        for tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            findings.extend(data.get("validated_findings", []))
            findings.extend(data.get("findings", []))
            asset_profiles.extend(data.get("asset_profiles", []))

        # Keep only findings that survived triage
        findings = [f for f in findings if not f.get("suppressed")]
        if not findings:
            return {"skipped": True, "reason": "no findings post-triage"}

        out = await planner.plan(findings=findings, assets=asset_profiles)
        plans_dump = []
        kill_chain_findings: list[dict] = []
        if hasattr(out, "plans"):
            for p in out.plans:
                plans_dump.append(p.model_dump() if hasattr(p, "model_dump") else p.__dict__)
                kill_chain_findings.extend(plan_to_killchain_findings(p))
        return {
            "plans": plans_dump,
            "no_chain_possible": getattr(out, "no_chain_possible", False),
            "reasoning": getattr(out, "reasoning", ""),
            # Surfaced as findings so the kill-chain analyzer picks them up
            "findings": kill_chain_findings,
        }

    # ai_plan_id intentionally unbound, no downstream task depends on it,
    # but the registration is what schedules the AI_PLAN phase.
    orch.add_task(
        "AI Attack-Chain Planning", _ai_plan,
        phase=ScanPhase.AI_PLAN, depends_on=[ai_triage_id, ai_parse_id],
        timeout=300,
    )

    # ═══ Phase: SQLMAP (confirmed SQLi targets only) ═══
    async def _sqlmap_scan(**kw):
        try:
            from heaven.vulnscan.sqlmap_runner import run_sqlmap_on_findings
            sqli_targets = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                for f in (data.get("findings", []) + data.get("candidates", [])
                          + data.get("validated_findings", [])):
                    vt = (f.get("vuln_type") or f.get("type") or "").lower()
                    sev = (f.get("severity") or "").lower()
                    if "sqli" in vt and sev in ("critical", "high"):
                        sqli_targets.append(f)
            if not sqli_targets:
                return {"skipped": True, "reason": "no confirmed SQLi candidates"}
            return await run_sqlmap_on_findings(sqli_targets)
        except ImportError:
            return {}

    orch.add_task(
        "SQLMap Exploitation", _sqlmap_scan,
        phase=ScanPhase.VALIDATION, depends_on=[val_id],
        modes=WEBAPI_MODES,
        timeout=600,
    )

    # ═══ Phase: EXPLOIT PROOF (Gap 4, auto-confirm high-confidence findings) ═══
    # Gated by targets["auto_prove"] flag (set by `heaven scan --auto-prove` or
    # implied by `--autonomous`). For each finding with confidence >= 0.8 and a
    # provable category (sqli / cmdi / ssrf / xss), automatically run the matching
    # prover to capture proof artifacts in evidence.exploit_proof[]. XSS is proven
    # by real JS execution in headless Chromium (Playwright), when available.
    async def _auto_exploit_proof(**kw):
        if not targets.get("auto_prove"):
            return {"skipped": True, "reason": "--auto-prove flag not set"}
        try:
            from heaven.vulnscan.exploit_proof import prove_finding, provable_category
        except Exception as e:
            return {"skipped": True, "reason": f"exploit_proof unimportable: {e}"}

        candidates = []
        for tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for f in (data.get("findings", [])
                      + data.get("vulnerabilities", [])
                      + data.get("validated_findings", [])):
                vt = (f.get("vuln_type") or f.get("type") or "").lower()
                conf = float(f.get("confidence") or 0)
                # Whole-token match (provable_category), not a raw substring, so a
                # finding whose type merely contains the letters "rce" (e.g.
                # resource_based_constrained_delegation) is never fed to the RCE
                # command-execution prover.
                if conf >= 0.8 and provable_category(vt):
                    candidates.append(f)
        if not candidates:
            return {"skipped": True, "reason": "no high-confidence findings to prove"}

        proved: list[dict] = []
        for f in candidates[:20]:  # cap to keep scan-time bounded
            try:
                out = await prove_finding(f, authorized=True)
                if (out.get("evidence") or {}).get("exploit_proof"):
                    proved.append(out)
            except Exception as e:
                logger.warning(f"auto-prove failed on {f.get('id', '?')}: {e}")
        return {"attempted": len(candidates), "proved_count": len(proved),
                "findings": proved}

    auto_prove_id = orch.add_task(
        "Exploit Proof", _auto_exploit_proof,
        phase=ScanPhase.EXPLOIT_PROOF, depends_on=[val_id],
        timeout=900,
    )

    # ═══ Phase: ACTIVE EXPLOITATION (gated, `-m exploit` or `--exploit`) ═══
    # Turns the discovered service inventory into CONFIRMED remote-compromise
    # findings by driving the real exploit path (heaven.vulnscan.exploit_engine)
    # against each host and capturing live command output from a benign proof
    # command (`id; uname -a`). Doubly gated so it NEVER fires implicitly under
    # FULL: the task body runs only when the operator picked the EXPLOIT mode or
    # passed --exploit (targets["active_exploit"]), and the engine itself requires
    # authorized=True. Safe by default, read-only proof, no persistence.
    async def _active_exploit(**kw):
        if not (targets.get("active_exploit")
                or orch.active_mode is ScanMode.EXPLOIT):
            return {"skipped": True,
                    "reason": "active exploitation not requested "
                              "(select the Exploit mode or pass --exploit)"}
        try:
            from heaven.vulnscan.exploit_engine import run_exploitation
        except Exception as e:  # noqa: BLE001
            return {"skipped": True, "reason": f"exploit_engine unimportable: {e}"}

        net_res = orch.results.get(orch.net_task_id or "")
        hosts = []
        if net_res and net_res.data and isinstance(net_res.data, dict):
            hosts = net_res.data.get("hosts", []) or []
        if not hosts:
            return {"skipped": True, "reason": "no hosts from network recon"}

        proof_cmd = str(targets.get("exploit_proof_command") or "id; uname -a")
        # HTTP ports the WEB layer already knows about, operator-supplied URLs
        # plus any origins bridged from discovered open HTTP ports. Network recon
        # can fail to fingerprint a minimal/embedded HTTP server on a non-standard
        # port (busybox httpd shows up as service 'unknown' with no banner), so a
        # web exploit like Shellshock would never be attempted against it. Marking
        # these ports as HTTP here restores that, the exploit's own marker/callback
        # gate keeps it false-positive-free regardless.
        from urllib.parse import urlparse as _urlparse_x
        http_ports_by_host: dict[str, set[int]] = {}
        for _u in (orch.scan_targets.get("urls") or []):
            try:
                _pu = _urlparse_x(_u if "://" in str(_u) else "http://" + str(_u))
                _h = (_pu.hostname or "").lower()
                _pt = _pu.port or (443 if _pu.scheme == "https" else 80)
                if _h:
                    http_ports_by_host.setdefault(_h, set()).add(int(_pt))
            except (ValueError, TypeError):
                # A malformed URL (bad port, unparseable authority) just yields no
                # hint, skip it. Narrow on purpose: an unexpected error must still
                # surface rather than be silently swallowed.
                continue

        all_findings: list[dict] = []
        all_outcomes: list[dict] = []
        attempted = proved = 0
        for host in hosts:
            hostname = host.get("ip") or host.get("host") or host.get("hostname")
            if not hostname:
                continue
            _known_http: set[int] = set()
            for _hk in {str(hostname).lower(), str(host.get("host") or "").lower(),
                        str(host.get("ip") or "").lower()}:
                _known_http |= http_ports_by_host.get(_hk, set())
            services = []
            for p in host.get("open_ports", []):
                if not p.get("port"):
                    continue
                banner = (p.get("banner") or p.get("service_version")
                          or p.get("product") or p.get("service") or "")
                # Tag a known-HTTP port so web-exploit applicability sees it even
                # when recon left the service 'unknown'.
                try:
                    if int(p.get("port")) in _known_http and "http" not in banner.lower():
                        banner = (banner + " http").strip()
                except (TypeError, ValueError):
                    pass
                services.append({"port": p.get("port"), "banner": banner})
            if not services:
                continue
            try:
                res = await run_exploitation(
                    authorized=True, target=str(hostname),
                    services=services, proof_command=proof_cmd)
            except PermissionError:
                return {"skipped": True, "reason": "engine authorization gate"}
            except Exception as e:  # noqa: BLE001
                logger.warning("active exploitation failed on %s: %s", hostname, e)
                continue
            all_findings.extend(res.get("findings", []))
            all_outcomes.extend(res.get("outcomes", []))
            attempted += int(res.get("attempted", 0))
            proved += int(res.get("proved", 0))
        logger.info("Active exploitation: %d attempt(s), %d confirmed RCE across "
                    "%d host(s)", attempted, proved, len(hosts))
        return {"findings": all_findings, "outcomes": all_outcomes,
                "attempted": attempted, "proved": proved}

    orch.add_task(
        "Active Exploitation", _active_exploit,
        phase=ScanPhase.EXPLOIT_PROOF, depends_on=[val_id],
        modes=frozenset({M.EXPLOIT}),
        concurrency_group="network", timeout=1200,
    )

    # ═══ Phase: POST-EXPLOITATION CHAIN (Gap 5, auto-chain after initial access) ═══
    # Gated by targets["autonomous"]. Walks completed findings looking for:
    #   - Discovered credentials → fan out cred_validator across known hosts
    #   - SSH access (proved) → run linpeas to enumerate privesc vectors
    # All postex modules already require authorized=True; this orchestrator
    # task is the operator's authorization to chain them autonomously.
    async def _auto_postex(**kw):
        if not targets.get("autonomous"):
            return {"skipped": True, "reason": "--autonomous flag not set"}

        discovered_hosts: set[str] = set()
        discovered_creds: list[tuple[str, str]] = []
        ssh_targets: list[dict] = []
        # (host, port, service) reuse targets built from the OPEN ports actually
        # found, so a Windows host gets SMB/WinRM cred-reuse, a Linux host SSH.
        svc_targets: list[tuple[str, int, str]] = []
        # LDAP/LDAPS simple-bind proves a discovered credential against a
        # directory (e.g. an AD DC). Kerberos (88) is deliberately excluded from
        # the automatic path: it needs the realm, which discovered creds rarely
        # carry, it stays available to explicit callers via service="kerberos".
        _PORT_SVC = {22: "ssh", 445: "smb", 5985: "winrm", 5986: "winrm",
                     389: "ldap", 636: "ldaps"}

        for tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}

            # Collect host inventory from recon
            for host_data in data.get("hosts", []):
                h = host_data.get("host")
                if h:
                    discovered_hosts.add(h)
                for port in host_data.get("open_ports", []):
                    pnum = int(port.get("port") or 0)
                    if pnum == 22:
                        ssh_targets.append({"host": h, "port": 22})
                    svc = _PORT_SVC.get(pnum)
                    if h and svc and (h, pnum, svc) not in svc_targets:
                        svc_targets.append((h, pnum, svc))

            # Collect credentials from credential-discovery scanners
            for cred in data.get("credentials", []):
                u, p = cred.get("username"), cred.get("password")
                if u and p:
                    discovered_creds.append((u, p))
            for s in data.get("secrets_list", []):
                if isinstance(s, dict) and s.get("username") and s.get("password"):
                    discovered_creds.append((s["username"], s["password"]))

        summary: dict[str, Any] = {
            "skipped": False,
            "hosts_in_scope": len(discovered_hosts),
            "creds_discovered": len(discovered_creds),
            "ssh_targets": len(ssh_targets),
            "reuse_targets": len(svc_targets),
            "cred_reuse": None, "linpeas": [],
        }

        # 1. Credential reuse across discovered hosts (only if we have creds)
        if discovered_creds and discovered_hosts:
            try:
                from heaven.postex import CredentialValidator
                v = CredentialValidator(authorized=True)
                # Prefer the concrete (host,port,service) targets from open ports
                # (SSH/SMB/WinRM); fall back to SSH-on-every-host if recon didn't
                # attach ports.
                tgt_tuples = svc_targets or [(h, 22, "ssh") for h in discovered_hosts]
                reuse = await v.validate(discovered_creds, tgt_tuples)
                summary["cred_reuse"] = {
                    "attempted": reuse.attempted,
                    "hit_count": len(reuse.hits),
                    "hits": [
                        {"host": h.host, "port": h.port, "service": h.service,
                         "username": h.username} for h in reuse.hits[:10]
                    ],
                }
            except Exception as e:
                summary["cred_reuse"] = {"error": str(e)}

        # 2. Full post-exploitation playbook on every host where we now have
        #    valid SSH creds: self-contained privesc enumeration + loot harvest +
        #    (LLM) prioritisation. Harvested credentials are fed back into a
        #    second cred-reuse round, the lateral-movement loop.
        summary["postex_hosts"] = []
        summary["findings"] = []
        looted_creds: list[tuple[str, str]] = []
        if summary.get("cred_reuse") and summary["cred_reuse"].get("hits"):
            try:
                from heaven.postex import PostExSession
                for hit in summary["cred_reuse"]["hits"][:5]:  # cap fan-out
                    creds_for_hit = next(
                        ((u, p) for (u, p) in discovered_creds if u == hit["username"]),
                        None,
                    )
                    if not creds_for_hit:
                        continue
                    try:
                        session = PostExSession(
                            hit["host"], creds_for_hit[0],
                            password=creds_for_hit[1], port=hit["port"],
                            authorized=True,
                        )
                        rep = await session.run_full_postex(
                            enable_loot=True,
                            ai_analysis=bool(targets.get("autonomous")),
                        )
                        summary["postex_hosts"].append({
                            "host": rep.host, "success": rep.success,
                            "error": rep.error, "facts": rep.facts,
                            "finding_count": len(rep.findings),
                            "harvested_credentials": rep.harvested_credentials,
                            "kill_chain": rep.kill_chain,
                            "ai_analysis": rep.ai_analysis,
                        })
                        # Harvest → findings land in the engagement DB via the
                        # normal `findings` key the orchestrator collects.
                        summary["findings"].extend(rep.findings)
                        # Reusable SSH creds feed the next lateral hop. These come
                        # from the in-memory `reusable_credentials` field, which is
                        # never serialised, plaintext stays out of the DB/report.
                        for pair in rep.reusable_credentials:
                            if pair not in looted_creds and pair not in discovered_creds:
                                looted_creds.append(pair)
                    except Exception as e:
                        summary["postex_hosts"].append({
                            "host": hit["host"], "success": False, "error": str(e),
                        })
            except Exception as e:
                summary["postex_error"] = str(e)

        # 3. Second cred-reuse round using anything harvested (bounded, no recursion)
        if looted_creds and discovered_hosts:
            try:
                from heaven.postex import CredentialValidator
                v2 = CredentialValidator(authorized=True)
                tgt2 = [(h, 22, "ssh") for h in discovered_hosts]
                reuse2 = await v2.validate(looted_creds, tgt2)
                summary["cred_reuse_round2"] = {
                    "attempted": reuse2.attempted,
                    "hit_count": len(reuse2.hits),
                    "hits": [
                        {"host": h.host, "port": h.port, "username": h.username}
                        for h in reuse2.hits[:10]
                    ],
                }
            except Exception as e:
                summary["cred_reuse_round2"] = {"error": str(e)}

        return summary

    orch.add_task(
        "Post-Exploitation Chain", _auto_postex,
        phase=ScanPhase.POST_EX, depends_on=[auto_prove_id],
        timeout=1800,  # 30 min cap for the whole chain
    )

    # ═══ Phase: ATTACK CHAIN ANALYSIS ═══
    async def _attack_chains(**kw):
        try:
            from heaven.vulnscan.attack_chain import AttackChainEngine
            engine = AttackChainEngine()
            # Collect findings from completed scan tasks
            collected_vulns = []
            collected_secrets = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                collected_vulns.extend(data.get("vulnerabilities", []))
                collected_vulns.extend(data.get("findings", []))
                collected_vulns.extend(data.get("candidates", []))
                collected_secrets.extend(data.get("secrets", []))
                collected_secrets.extend(data.get("secrets_list", []))
            engine.ingest_findings({"vulnerabilities": collected_vulns, "secrets": collected_secrets})
            engine.discover_chains()
            return engine.summary()
        except ImportError:
            return {}

    chain_id = orch.add_task(
        "Attack Chain Discovery", _attack_chains,
        phase=ScanPhase.VALIDATION, depends_on=[val_id],
    )

    # ═══ Phase: FINDING CORRELATION (combine 2+ findings → elevated risk) ═══
    # Distinct from attack-chain path discovery: this spots pairs/sets of
    # findings that individually rate lower but together form a materially worse
    # (often critical) issue, and recommends merging + re-rating them. Runs on
    # the deduped, post-triage finding set so the combinations reflect what the
    # report will actually show.
    async def _finding_correlation(**kw):
        try:
            from heaven.vulnscan.correlation import CorrelationEngine
        except ImportError:
            return {}
        collected: list[dict] = []
        seen_ids: set[str] = set()
        for tid, res in orch.results.items():
            if res.state != TaskState.COMPLETED or not res.data:
                continue
            data = res.data if isinstance(res.data, dict) else {}
            for f in (data.get("validated_findings", [])
                      + data.get("findings", [])
                      + data.get("vulnerabilities", [])
                      + data.get("candidates", [])):
                if not isinstance(f, dict):
                    continue
                fid = str(f.get("id") or "")
                if fid and fid in seen_ids:
                    continue
                if fid:
                    seen_ids.add(fid)
                collected.append(f)
        return CorrelationEngine().summary(collected)

    orch.add_task(
        "Finding Correlation", _finding_correlation,
        phase=ScanPhase.VALIDATION, depends_on=[val_id],
    )

    # ═══ Phase: AD RECON ═══
    async def _ad_scan(**kw):
        try:
            from heaven.recon.ad_scanner import scan_active_directory
            ad_cfg = (config or get_config()).ad
            return await scan_active_directory(
                domain=ad_cfg.domain or targets.get("ad_domain", ""),
                dc_host=ad_cfg.dc_host or targets.get("ad_dc", ""),
                username=ad_cfg.username, password=ad_cfg.password,
            )
        except ImportError:
            return {}

    orch.add_task(
        "Active Directory Scan", _ad_scan,
        phase=ScanPhase.AD_RECON, depends_on=[net_id],
        modes=frozenset({M.AD}),
        timeout=600,
    )

    # ═══ Phase: IOT SCAN (consumer / building automation) ═══
    async def _iot_scan(**kw):
        try:
            from heaven.recon.iot_scanner import scan_iot_targets
            return await scan_iot_targets(targets=targets.get("iot_targets", targets.get("ips", [])))
        except ImportError:
            return {}

    orch.add_task(
        "IoT/SCADA Scan", _iot_scan,
        phase=ScanPhase.IOT_SCAN, depends_on=[net_id],
        modes=frozenset({M.IOT}),
        timeout=600,
    )

    # ═══ Phase: OT/ICS SCAN (operational technology, industrial protocols) ═══
    # Distinct from the consumer/IoT sweep: focuses on ICS/SCADA protocols
    # (Modbus, S7comm, EtherNet/IP, DNP3, IEC-104, OPC-UA, BACnet) using
    # READ-ONLY handshakes, never writes to a PLC.
    async def _ot_scan(**kw):
        try:
            from heaven.recon.iot_scanner import scan_ot_targets
            return await scan_ot_targets(targets=targets.get("ot_targets", targets.get("ips", [])))
        except ImportError:
            return {}

    orch.add_task(
        "OT/ICS Scan", _ot_scan,
        phase=ScanPhase.IOT_SCAN, depends_on=[net_id],
        modes=frozenset({M.OT}),
        timeout=600,
    )

    # ═══ Phase: API SCAN ═══
    async def _api_scan(**kw):
        try:
            from heaven.vulnscan.api_scanner import scan_api_targets
            return await scan_api_targets(urls=targets.get("urls", []))
        except ImportError:
            return {}

    orch.add_task(
        "API Security Scan", _api_scan,
        phase=ScanPhase.API_SCAN, depends_on=[web_id, adapt_id],
        modes=frozenset({M.API}),
        timeout=600,
    )

    # ═══ Phase: CONTAINER SCAN ═══
    async def _container_scan(**kw):
        try:
            from heaven.recon.container_scanner import scan_containers
            return await scan_containers(hosts=targets.get("container_hosts", targets.get("ips", [])))
        except ImportError:
            return {}

    orch.add_task(
        "Container/K8s Scan", _container_scan,
        phase=ScanPhase.CONTAINER_SCAN, depends_on=[net_id],
        modes=frozenset({M.CONTAINER}),
        timeout=600,
    )

    # ═══ Phase: WIRELESS POSTURE (network-reachable config review) ═══
    # NOT RF scanning (needs local radio hardware), reviews the exposed
    # management plane of wireless infrastructure (AP/router/WLAN-controller
    # web admin panels) using READ-ONLY GETs.
    async def _wireless_scan(**kw):
        try:
            from heaven.recon.wireless_posture import scan_wireless_posture
            return await scan_wireless_posture(targets=targets.get("ips", []))
        except ImportError:
            return {}

    orch.add_task(
        "Wireless Posture Review", _wireless_scan,
        phase=ScanPhase.VULN_SCAN, depends_on=[net_id],
        modes=frozenset({M.WIRELESS}),
        timeout=300,
    )

    # ═══ Phase: EMAIL SCAN ═══
    async def _email_scan(**kw):
        try:
            from heaven.recon.email_scanner import (
                scan_email_domains, scan_smtp_endpoint,
            )
            from urllib.parse import urlparse
            # A mail DOMAIN (drives SPF/DKIM/DMARC/DNSSEC + MX-resolved SMTP) is
            # any hostname target with a registered domain; a bare IP has none.
            # Every explicit host (bare IP, or a hostname/URL host) is ALSO probed
            # as a raw SMTP endpoint, so `--mode email -t <ip>` audits a mail
            # server that publishes no MX record, exactly the way a full scan's
            # open-:25 injection does. Without this, email mode silently skipped
            # IP targets while `--mode full` caught the very same SMTP posture.
            domains: set[str] = set()
            host_targets: list[str] = []
            for url in targets.get("urls", []) or []:
                host = urlparse(url).hostname or ""
                dom = _registered_domain(host)
                if dom:
                    domains.add(dom)
                elif host:
                    host_targets.append(host)
            for t in targets.get("ips", []) or []:
                if not t or "/" in t:  # skip CIDRs, never a single mail host
                    continue
                dom = _registered_domain(t)
                if dom:
                    domains.add(dom)
                host_targets.append(t)
            if not domains and not host_targets:
                return {"skipped": True,
                        "reason": "no email domains or host targets"}

            findings: list = []
            if domains:
                dom_res = await scan_email_domains(domains=list(domains))
                findings.extend(dom_res.get("findings", []) or [])

            # De-duplicate and bound the direct-SMTP fan-out so a host list can
            # never blow up the probe budget; each probe fails fast on a closed
            # port and is non-intrusive (RSET before DATA, no mail is relayed).
            seen: set[str] = set()
            probe_hosts = [h for h in host_targets
                           if not (h in seen or seen.add(h))][:256]
            if probe_hosts:
                sem = asyncio.Semaphore(32)

                async def _probe(host: str) -> dict:
                    async with sem:
                        try:
                            return await scan_smtp_endpoint(host, 25)
                        except Exception:  # noqa: BLE001
                            return {}

                for res in await asyncio.gather(*[_probe(h) for h in probe_hosts]):
                    findings.extend(res.get("findings", []) or [])

            return {"total": len(findings), "findings": findings,
                    "domains": sorted(domains), "smtp_hosts": probe_hosts}
        except ImportError:
            return {}

    orch.add_task(
        "Email Security Scan", _email_scan,
        phase=ScanPhase.RECON, depends_on=[web_id],
        modes=frozenset({M.EMAIL}),
    )

    # ═══ Phase: ML SCORING ═══
    async def _score_vulnerabilities(**kw):
        try:
            from heaven.ml.risk_model import score_vulnerabilities
            findings = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                findings.extend(data.get("vulnerabilities", []))
                findings.extend(data.get("candidates", []))
                findings.extend(data.get("findings", []))
                findings.extend(data.get("validated_findings", []))
            return await score_vulnerabilities(scan_id=orch.scan_id, findings=findings)
        except ImportError:
            return {}

    ml_id = orch.add_task(
        "ML Risk Scoring", _score_vulnerabilities,
        phase=ScanPhase.ML_SCORING,
        depends_on=[val_id, chain_id],
        concurrency_group="ml",
    )

    # ═══ Phase: MITRE ATT&CK MAPPING + KILL CHAIN ═══
    async def _mitre_mapping(**kw):
        try:
            from heaven.mitre.attack_mapper import MITREAttackMapper
            from heaven.mitre.threat_intel import ThreatIntelEngine
            from heaven.mitre.kill_chain import KillChainAnalyzer
            mapper = MITREAttackMapper()
            intel = ThreatIntelEngine()
            kill_chain = KillChainAnalyzer()
            # Collect findings from all completed scan tasks
            findings = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                findings.extend(data.get("vulnerabilities", []))
                findings.extend(data.get("findings", []))
                findings.extend(data.get("candidates", []))
            mapper.map_all_findings(findings)
            intel.enrich_all_findings(findings)
            kill_chain.ingest(findings)
            return {
                "mitre": mapper.summary(),
                "threat_intel": intel.get_threat_landscape(),
                "kill_chain": kill_chain.report(),
                "kill_chain_path": kill_chain.attack_path_summary(),
            }
        except ImportError as e:
            logger.warning(f"MITRE mapping skipped: {e}")
            return {}

    mitre_id = orch.add_task(
        "MITRE ATT&CK Mapping", _mitre_mapping,
        phase=ScanPhase.MITRE_MAPPING, depends_on=[ml_id],
    )

    # ═══ Phase: PATCH GENERATION ═══
    async def _generate_patches(**kw):
        try:
            from heaven.vulnscan.patch_generator import PatchGenerator
            gen = PatchGenerator()
            # Collect vulnerability findings from completed tasks
            vulns = []
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                vulns.extend(data.get("vulnerabilities", []))
                vulns.extend(data.get("findings", []))
                vulns.extend(data.get("candidates", []))
            patches = gen.generate_all_patches(vulns)
            return {"patches": len(patches), "details": [{
                "vuln_id": p.vuln_id, "title": p.title, "severity": p.severity,
                "fix_type": p.fix_type, "language": p.language,
            } for p in patches]}
        except ImportError:
            return {}

    patch_id = orch.add_task(
        "Patch Generation", _generate_patches,
        phase=ScanPhase.REPORTING, depends_on=[ml_id],
    )

    # ═══ Phase: REPORTING ═══
    async def _generate_report(**kw):
        try:
            from heaven.devsecops.aggregator import generate_report
            from heaven.engagement import dedup_findings
            # Collect EVERYTHING for the report, using the SAME finding streams and
            # dedup as the run() summary so the exported report and the UI /
            # engagement store agree on exactly one finding set (raw candidate ->
            # validated -> scored collapses to one entry; suppressed/junk dropped).
            raw_vulns: list = []
            scan_data: dict = {"scan_id": orch.scan_id, "vulnerabilities": [],
                               "assets": [], "dns_records": [], "secrets_list": []}
            for tid, res in orch.results.items():
                if res.state != TaskState.COMPLETED or not res.data:
                    continue
                data = res.data if isinstance(res.data, dict) else {}
                raw_vulns.extend(data.get("vulnerabilities", []))
                raw_vulns.extend(data.get("findings", []))
                raw_vulns.extend(data.get("candidates", []))
                raw_vulns.extend(data.get("validated_findings", []))
                raw_vulns.extend(data.get("suppressed_findings", []))
                scan_data["assets"].extend(data.get("hosts", []))
                scan_data["assets"].extend(data.get("endpoints", []))
                scan_data["dns_records"].extend(data.get("dns_records", []))
                scan_data["secrets_list"].extend(data.get("secrets", []))
                scan_data["secrets_list"].extend(data.get("js_secrets", []))
            scan_data["vulnerabilities"] = dedup_findings(raw_vulns)
            return await generate_report(scan_id=orch.scan_id, scan_data=scan_data)
        except ImportError:
            return {}

    orch.add_task(
        "Report Generation", _generate_report,
        phase=ScanPhase.REPORTING,
        depends_on=[ml_id, git_id, patch_id, mitre_id],
    )

    return orch
