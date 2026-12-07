"""HEAVEN: unauthenticated cloud-misconfiguration scanner.

:mod:`heaven.recon.cloud_enum` audits a cloud account *from the inside*, it
needs the target's boto3/gcloud/azure credentials. That is the wrong tool for a
black-box engagement, where the tester has no such keys. This module closes that
gap with two self-contained, credential-free checks a real external pentester
runs first:

  1. **Public cloud-storage exposure.** Company data routinely leaks through
     world-readable S3 / GCS / Azure Blob buckets whose names are guessable from
     the target domain. :class:`CloudStorageScanner` derives candidate names,
     probes each provider, and, crucially, distinguishes a **listable** bucket
     (critical: contents are enumerable) from one that merely **exists but is
     private** (informational) from one that is **absent**, by parsing the
     provider's own XML/HTTP response. No guessing, no false "it's public".

  2. **Cloud instance-metadata SSRF.** If a target is vulnerable to SSRF, the
     highest-impact target is the link-local metadata service
     (169.254.169.254 / metadata.google.internal), which hands out temporary
     IAM credentials. :data:`CLOUD_METADATA_ENDPOINTS` catalogs the AWS/GCP/Azure
     endpoints (with the required headers and a success indicator) and
     :func:`classify_metadata_response` confirms a hit only on a real credential
     marker, so this plugs into HEAVEN's existing SSRF proof rather than
     guessing.

Everything degrades gracefully without ``aiohttp`` (returns no findings, never
raises) and every parser is pure and unit-tested against canned responses.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

from heaven.postex import mitre_attack as mitre
from heaven.utils.logger import get_logger

logger = get_logger("vulnscan.cloud")

# Common suffixes appended to a base name when hunting for storage buckets.
_BUCKET_AFFIXES = [
    "", "-assets", "-backup", "-backups", "-dev", "-test", "-staging", "-stage",
    "-prod", "-production", "-static", "-media", "-uploads", "-upload", "-data",
    "-logs", "-log", "-public", "-private", "-cdn", "-files", "-images", "-img",
    "-web", "-www", "-config", "-secrets", "-db", "-dump", "-archive", "-share",
]


# ── Cloud instance-metadata endpoints (SSRF targets) ─────────────────────────
@dataclass(frozen=True)
class MetadataEndpoint:
    provider: str
    url: str
    headers: dict[str, str]
    indicator: str   # substring proving a successful credential/metadata read
    note: str


CLOUD_METADATA_ENDPOINTS: list[MetadataEndpoint] = [
    MetadataEndpoint(
        "aws", "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        {}, "", "AWS IMDSv1 role list, append the role name for temporary keys"),
    MetadataEndpoint(
        "aws",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/{role}",
        {}, "AccessKeyId", "AWS instance-role temporary credentials"),
    MetadataEndpoint(
        "gcp",
        "http://metadata.google.internal/computeMetadata/v1/instance/"
        "service-accounts/default/token",
        {"Metadata-Flavor": "Google"}, "access_token",
        "GCP service-account OAuth token"),
    MetadataEndpoint(
        "azure",
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        {"Metadata": "true"}, "compute",
        "Azure instance metadata (subscription/resource identifiers)"),
    MetadataEndpoint(
        "azure",
        "http://169.254.169.254/metadata/identity/oauth2/token"
        "?api-version=2018-02-01&resource=https://management.azure.com/",
        {"Metadata": "true"}, "access_token",
        "Azure managed-identity access token"),
]


def metadata_ssrf_candidates() -> list[dict[str, Any]]:
    """URLs (+ headers) to feed an SSRF sink to reach cloud metadata."""
    return [
        {"provider": e.provider, "url": e.url, "headers": dict(e.headers),
         "indicator": e.indicator, "note": e.note}
        for e in CLOUD_METADATA_ENDPOINTS
    ]


def classify_metadata_response(provider: str, status: int, body: str) -> bool:
    """True iff an SSRF fetch of a metadata endpoint proves credential access."""
    if status != 200 or not body:
        return False
    low = body.lower()
    if provider == "aws":
        return "accesskeyid" in low or "secretaccesskey" in low
    if provider == "gcp":
        return "access_token" in low
    if provider == "azure":
        return "access_token" in low or '"compute"' in low or "subscriptionid" in low
    return False


def metadata_finding(provider: str, url: str, target: str) -> dict[str, Any]:
    """Build a HEAVEN finding for a confirmed metadata-SSRF credential read."""
    f: dict[str, Any] = {
        "target": target,
        "vuln_type": "ssrf_cloud_metadata",
        "title": f"SSRF reaches {provider.upper()} instance metadata (credential theft)",
        "severity": "critical",
        "confidence": 0.97,
        "evidence": {
            "source": "vulnscan.cloud_scanner",
            "provider": provider,
            "metadata_url": url,
            "impact": "Temporary cloud credentials are readable via the SSRF sink",
        },
    }
    mitre.tag(f, mitre.T_CLOUD_METADATA)
    return f


# ── Public storage-bucket exposure ──────────────────────────────────────────
@dataclass
class BucketResult:
    provider: str
    bucket: str
    url: str
    state: str          # "open" | "exists" | "absent" | "error"
    detail: str = ""


@dataclass
class CloudStorageResult:
    target: str
    success: bool
    candidates_tried: int = 0
    buckets: list[BucketResult] = field(default_factory=list)
    error: str = ""

    @property
    def open_buckets(self) -> list[BucketResult]:
        return [b for b in self.buckets if b.state == "open"]

    @property
    def existing_buckets(self) -> list[BucketResult]:
        return [b for b in self.buckets if b.state in ("open", "exists")]

    def to_findings(self) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for b in self.buckets:
            if b.state == "open":
                sev, conf, title = ("critical", 0.95,
                                    f"Public, listable {b.provider.upper()} bucket: {b.bucket}")
            elif b.state == "exists":
                sev, conf, title = ("info", 0.6,
                                    f"{b.provider.upper()} bucket exists (private): {b.bucket}")
            else:
                continue
            f: dict[str, Any] = {
                "target": self.target,
                "vuln_type": ("exposed_storage_bucket" if b.state == "open"
                              else "cloud_asset_discovery"),
                "title": title, "severity": sev, "confidence": conf,
                "evidence": {
                    "source": "vulnscan.cloud_scanner",
                    "provider": b.provider, "bucket": b.bucket, "url": b.url,
                    "state": b.state, "detail": b.detail,
                },
            }
            if b.state == "open":
                mitre.tag(f, mitre.T_LOCAL_DATA)
            findings.append(f)
        return findings

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target, "success": self.success,
            "candidates_tried": self.candidates_tried, "error": self.error,
            "open_count": len(self.open_buckets),
            "exists_count": len(self.existing_buckets),
            "buckets": [
                {"provider": b.provider, "bucket": b.bucket, "url": b.url,
                 "state": b.state, "detail": b.detail}
                for b in self.buckets
            ],
        }


# Two-part public suffixes where the registrable label is the 3rd-from-last.
_MULTI_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "co.in", "co.za", "com.br", "com.mx", "com.sg", "com.tr",
    "com.cn", "com.hk", "com.tw", "co.kr", "co.id", "com.ar",
}


# Registrable labels that are RFC 2606 / RFC 6761 reserved or otherwise
# non-distinctive: guessing "<label>-images" etc. from these can only ever hit a
# bucket owned by an unrelated party, so a match is a coincidence, not the
# target's asset. Skipping them avoids the mis-attributed critical FP (e.g.
# example.com → the unrelated public "example-images" bucket).
_RESERVED_BASE_NAMES = frozenset({
    "example", "test", "invalid", "localhost", "local",
})


def _sanitize_label(label: str) -> str:
    """Reduce a hostname label to a valid S3-style bucket token."""
    return re.sub(r"[^a-z0-9-]", "", label.lower().replace("_", "-")).strip("-")


def base_names_from_target(target: str) -> list[str]:
    """Derive plausible bucket base-names from a URL or hostname."""
    host = target.strip()
    if "://" in host:
        host = urlparse(host).netloc or host
    host = host.split("@")[-1]
    # Strip an IPv6 literal's brackets / port, else a trailing :port.
    if host.startswith("["):
        host = host[1:].split("]")[0]
    else:
        host = host.split(":")[0]
    host = host.strip().lower().rstrip(".")
    if not host:
        return []
    # A bare IP literal has no registrable domain label, deriving bucket names
    # from its octets ("192-assets", "0-backup") can only ever coincidentally hit
    # an unrelated third party's bucket and mis-attribute it to the target. Skip
    # it, for the same reason reserved base names are skipped.
    try:
        ipaddress.ip_address(host)
        return []
    except ValueError:
        pass
    labels = [x for x in host.split(".") if x]
    # Number of trailing labels that form the public suffix (1 normally, 2 for
    # co.uk / com.au / ... so the registrable label is picked correctly).
    tld_len = 2 if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_TLDS else 1
    bases: list[str] = []
    if labels:
        reg_idx = len(labels) - tld_len - 1  # index of the registrable label
        reg = labels[reg_idx] if reg_idx >= 0 else labels[0]
        bases.append(reg)
        if reg_idx > 0:  # there is a subdomain in front of the registrable label
            sub = labels[0]
            if sub != "www":
                bases.append(sub)
                bases.append(f"{sub}-{reg}")
        # full host minus the public suffix, dots stripped (e.g. appexample).
        bases.append("".join(labels[:len(labels) - tld_len]) or labels[0])
    out: list[str] = []
    for b in bases:
        s = _sanitize_label(b)
        if s and s not in out and s not in _RESERVED_BASE_NAMES:
            out.append(s)
    return out


def generate_bucket_candidates(target: str, extra: Optional[list[str]] = None,
                               limit: int = 60) -> list[str]:
    """All candidate bucket names for ``target`` (base names × common affixes)."""
    bases = base_names_from_target(target)
    for e in (extra or []):
        s = _sanitize_label(e)
        if s and s not in bases and s not in _RESERVED_BASE_NAMES:
            bases.append(s)
    seen: list[str] = []
    for base in bases:
        for affix in _BUCKET_AFFIXES:
            name = f"{base}{affix}"
            # S3 naming: 3-63 chars, lowercase, no leading/trailing hyphen.
            if 3 <= len(name) <= 63 and name not in seen and not name.endswith("-"):
                seen.append(name)
    return seen[:limit]


def _bucket_urls(bucket: str) -> dict[str, str]:
    return {
        "s3": f"https://{bucket}.s3.amazonaws.com/",
        "gcs": f"https://storage.googleapis.com/{bucket}/",
        "azure": f"https://{bucket}.blob.core.windows.net/?comp=list&restype=container",
    }


def classify_bucket_response(provider: str, status: int, body: str) -> tuple[str, str]:
    """Map an HTTP status + body to ``(state, detail)``.

    Pure and provider-aware: an open bucket is one whose *listing* is returned,
    proven by the provider's XML root element, never inferred from status alone.
    """
    body = body or ""
    low = body.lower()
    if provider in ("s3", "gcs"):
        if status == 200 and "<listbucketresult" in low:
            n = len(re.findall(r"<key>", low))
            return "open", f"public listing returned ({n} keys visible)"
        if status in (200, 403) and ("accessdenied" in low or "access denied" in low):
            return "exists", "bucket exists but listing is denied (private)"
        if status == 403:
            return "exists", "403, bucket exists but is private"
        if status == 404 or "nosuchbucket" in low or "does not exist" in low:
            return "absent", "no such bucket"
        return "error", f"unclassified status {status}"
    if provider == "azure":
        if status == 200 and "<enumerationresults" in low:
            n = len(re.findall(r"<blob>", low))
            return "open", f"public container listing returned ({n} blobs)"
        # Azure returns 404 PublicAccessNotPermitted / ContainerNotFound; a 400
        # "InvalidQueryParameterValue" means the *account* exists.
        if "publicaccessnotpermitted" in low or "resourcenotfound" in low:
            return "exists", "storage account exists; public access not permitted"
        if status == 400 and "invalidqueryparametervalue" in low:
            return "exists", "storage account exists"
        if status == 404 or "containernotfound" in low:
            return "absent", "container/account not found"
        return "error", f"unclassified status {status}"
    return "error", "unknown provider"


class CloudStorageScanner:
    """Probe guessable S3/GCS/Azure buckets for public exposure. No credentials.

    ``endpoint_url`` points the scanner at an S3-compatible object store instead
    of the public AWS/GCS/Azure hostnames. Real black-box engagements routinely
    turn up such endpoints, MinIO, Ceph RADOS Gateway, LocalStack, Wasabi,
    DigitalOcean Spaces, and a world-readable bucket there leaks data exactly
    like a public S3 bucket does. When set (directly or via the
    ``HEAVEN_S3_ENDPOINT`` environment variable) the scanner probes only the
    ``s3`` provider, path-style by default (``{endpoint}/{bucket}/``), which is
    what MinIO / Ceph / LocalStack serve.
    """

    def __init__(self, providers: Optional[list[str]] = None,
                 concurrency: int = 20, timeout: float = 8.0,
                 endpoint_url: Optional[str] = None, path_style: bool = True):
        import os
        self.endpoint_url = (
            (endpoint_url or os.environ.get("HEAVEN_S3_ENDPOINT") or "")
            .strip().rstrip("/") or None)
        self.path_style = path_style
        if self.endpoint_url:
            # A custom S3-compatible endpoint only makes sense for the s3 API.
            self.providers = ["s3"]
        else:
            self.providers = providers or ["s3", "gcs", "azure"]
        self.concurrency = concurrency
        self.timeout = timeout

    def _urls_for(self, bucket: str) -> dict[str, str]:
        """Candidate URL per provider for ``bucket``, honoring an S3-compatible
        ``endpoint_url`` when one is configured."""
        if self.endpoint_url:
            if self.path_style:
                return {"s3": f"{self.endpoint_url}/{bucket}/"}
            u = urlparse(self.endpoint_url)
            return {"s3": f"{u.scheme}://{bucket}.{u.netloc}/"}
        return _bucket_urls(bucket)

    async def scan(self, target: str, extra_names: Optional[list[str]] = None,
                   limit: int = 60) -> CloudStorageResult:
        from heaven.net.online import is_offline
        if is_offline():
            # Public-bucket enumeration probes provider endpoints on the internet;
            # with no network every probe would just burn its timeout. Skip cleanly
            # with an honest note instead of degrading to a slow empty result.
            return CloudStorageResult(target=target, success=False, candidates_tried=0,
                                      error="offline mode (HEAVEN_OFFLINE): cloud bucket "
                                            "enumeration needs internet access, skipped")
        try:
            import aiohttp  # type: ignore[import-not-found]
        except ImportError:
            return CloudStorageResult(target=target, success=False,
                                      error="aiohttp not installed")
        import asyncio

        candidates = generate_bucket_candidates(target, extra_names, limit=limit)
        if not candidates:
            return CloudStorageResult(target=target, success=True,
                                      candidates_tried=0)

        sem = asyncio.Semaphore(self.concurrency)
        buckets: list[BucketResult] = []
        timeout = aiohttp.ClientTimeout(total=self.timeout)

        # Providers whose endpoint answers a KNOWN-NONEXISTENT name with a bare
        # 403 "AccessDenied", i.e. a blanket deny that cannot distinguish an
        # existing-private bucket from an absent one. MinIO and some S3-compatible
        # / account-level-deny endpoints do this, so a 403-only "exists" there is
        # a false "bucket exists (private)". For such a provider we report ONLY
        # what we can prove (a listable/open bucket), never a speculative "exists".
        blanket_deny: set[str] = set()

        async def calibrate(session: Any, provider: str, url: str) -> None:
            async with sem:
                try:
                    async with session.get(url, allow_redirects=True) as resp:
                        text = await resp.text(errors="replace")
                        state, _ = classify_bucket_response(
                            provider, resp.status, text[:20000])
                    if state == "exists":
                        # A random, definitely-absent name came back "exists" →
                        # the endpoint denies everything; 403 is not a hit here.
                        blanket_deny.add(provider)
                        logger.debug("cloud calibrate: %s treats a nonexistent "
                                     "bucket as 'exists': suppressing 403-only "
                                     "existence findings", provider)
                except Exception as e:
                    logger.debug("bucket calibrate %s failed: %s", url, e)

        async def probe(session: Any, provider: str, bucket: str, url: str) -> None:
            async with sem:
                try:
                    async with session.get(url, allow_redirects=True) as resp:
                        text = await resp.text(errors="replace")
                        state, detail = classify_bucket_response(
                            provider, resp.status, text[:20000])
                except Exception as e:
                    state, detail = "error", f"{type(e).__name__}"
                    logger.debug("bucket probe %s failed: %s", url, e)
            # A listable bucket is always reported (its state is PROVEN by the XML
            # root, not inferred from status). A private "exists" is reported only
            # when the endpoint actually distinguishes existence, never on a
            # blanket-deny endpoint, where it would be a fabricated discovery.
            if state == "open":
                buckets.append(BucketResult(provider, bucket, url, state, detail))
            elif state == "exists" and provider not in blanket_deny:
                buckets.append(BucketResult(provider, bucket, url, state, detail))

        async with aiohttp.ClientSession(timeout=timeout) as session:
            # Calibrate every provider first (one random absent name each), so the
            # main probes know which providers' 403s are trustworthy.
            ctrl_name = f"heaven-absent-{secrets.token_hex(8)}"
            ctrl_urls = self._urls_for(ctrl_name)
            await asyncio.gather(*[
                calibrate(session, provider, ctrl_urls[provider])
                for provider in self.providers if provider in ctrl_urls
            ], return_exceptions=True)

            tasks = [
                probe(session, provider, bucket, self._urls_for(bucket)[provider])
                for bucket in candidates
                for provider in self.providers
                if provider in self._urls_for(bucket)
            ]
            await asyncio.gather(*tasks, return_exceptions=True)

        buckets.sort(key=lambda b: (b.state != "open", b.provider, b.bucket))
        logger.info("cloud storage scan %s: %d/%d candidates exposed (%d open)",
                    target, len(buckets), len(candidates),
                    sum(1 for b in buckets if b.state == "open"))
        return CloudStorageResult(
            target=target, success=True, candidates_tried=len(candidates),
            buckets=buckets)


__all__ = [
    "CloudStorageScanner", "CloudStorageResult", "BucketResult",
    "generate_bucket_candidates", "base_names_from_target",
    "classify_bucket_response",
    "CLOUD_METADATA_ENDPOINTS", "MetadataEndpoint", "metadata_ssrf_candidates",
    "classify_metadata_response", "metadata_finding",
]
