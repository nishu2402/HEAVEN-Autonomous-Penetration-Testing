# ☠️ HEAVEN: AUTONOMOUS PENETRATION-TESTING FRAMEWORK

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/heaven-poster.svg"/>
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/heaven-poster-light.svg"/>
  <img src="docs/assets/heaven-poster.svg" width="100%" alt="HEAVEN: Autonomous Penetration-Testing Framework · Recon → ML Risk Scoring → Verified Exploitation → Reporting · 4165 tests · 71 CLI commands · 113 API routes · 33 UI pages · 15 scan modes · hybrid CVSS ML predictor R²=0.99 · LLM observe→plan→act with deterministic fallback (no API key required)"/>
</picture>
</p>

---

<div align="center">

  <p>
    <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.11+-FF36AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+"/></a>
    <a href="#api"><img src="https://img.shields.io/badge/API-FastAPI_113_Routes-7400B8?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI"/></a>
    <a href="https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/nishu2402/HEAVEN-Autonomous-Penetration-Testing/ci.yml?style=for-the-badge&logo=pytest&logoColor=black&label=Tests" alt="CI status"/></a>
    <a href="https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/releases/latest"><img src="https://img.shields.io/github/v/release/nishu2402/HEAVEN-Autonomous-Penetration-Testing?style=for-the-badge&logo=github&logoColor=white&label=Release&color=B8FF00" alt="Latest release"/></a>
    <a href="#api-keys"><img src="https://img.shields.io/badge/LLM-Anthropic_%7C_OpenAI_%7C_Gemini-FF6E00?style=for-the-badge&logo=openai&logoColor=white" alt="LLM providers"/></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-00D2FF?style=for-the-badge&logo=opensourceinitiative&logoColor=black" alt="MIT License"/></a>
  </p>

  <p>
    <a href="#structure"><img src="https://img.shields.io/badge/Modules-254-FF36AB?style=flat-square&logo=python&logoColor=white" alt="Modules"/></a>
    <a href="#cli"><img src="https://img.shields.io/badge/CLI_Commands-71-7400B8?style=flat-square&logo=gnubash&logoColor=white" alt="CLI"/></a>
    <a href="#web-ui"><img src="https://img.shields.io/badge/UI_Pages-33-B8FF00?style=flat-square&logo=react&logoColor=black" alt="UI"/></a>
    <a href="#architecture"><img src="https://img.shields.io/badge/DB-PostgreSQL_%2B_SQLite-00D2FF?style=flat-square&logo=postgresql&logoColor=black" alt="DB"/></a>
    <a href="#risk-scoring"><img src="https://img.shields.io/badge/CVSS_Predictor-R²%3D0.99-FF6E00?style=flat-square&logo=databricks&logoColor=white" alt="CVSS"/></a>
  </p>

  <p>
    <a href="https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing"><img src="https://img.shields.io/badge/Stars-★_Give_a_Star-FF36AB?style=flat-square&logo=github&logoColor=white" alt="Give a star"/></a>
    <a href="https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/fork"><img src="https://img.shields.io/badge/Forks-Share_This_Project-7400B8?style=flat-square&logo=git&logoColor=white" alt="Fork the project"/></a>
    <a href="https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/issues/new/choose"><img src="https://img.shields.io/badge/Issues-Report_a_Bug-B8FF00?style=flat-square&logo=quicklook&logoColor=black" alt="Report a bug"/></a>
    <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-Welcome-00D2FF?style=flat-square&logo=github&logoColor=white" alt="PRs welcome"/></a>
  </p>

</div>

---

<a id="authors"></a>
## 👾 Authors

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:7400B8,50:FF6E00,100:FF36AB"/>
</p>

### Nisarg Chasmawala · Alias: **HEAVEN**

<div align="center">

| | Detail |
|---|---|
| 🔗 **LinkedIn** | [linkedin.com/in/nisarg-chasmawala](https://www.linkedin.com/in/nisarg-chasmawala) |
| 🐙 **GitHub** | [github.com/nishu2402](https://github.com/nishu2402) |
| 🎯 **Role** | Offensive Security Engineer · Penetration Tester |

</div>

---

## 📋 Table of Contents

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF6E00,50:FF36AB,100:7400B8"/>
</p>

- [👾 Authors](#authors)
- [🧠 What is HEAVEN?](#what-is-heaven)
- [📊 Project Summary](#project-summary)
- [⚡ Capabilities](#capabilities)
- [⚙️ Architecture](#architecture)
- [🚀 Quick Start](#quick-start)
- [🔑 API Keys & Configuration](#api-keys)
- [⌨️ CLI Reference](#cli)
- [🖥️ Web UI](#web-ui)
- [🌐 REST API](#api)
- [📄 Reports & Export](#reports)
- [🔌 Integrations](#integrations)
- [📊 Risk Scoring (ML)](#risk-scoring)
- [🔒 Security Controls](#security)
- [📁 Project Structure](#structure)
- [🛠️ Development](#development)
- [📚 Documentation](#docs)
- [⚠️ Legal & Disclaimer](#legal)

---

<a id="what-is-heaven"></a>
## 🧠 What is HEAVEN?

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF36AB,50:7400B8,100:B8FF00"/>
</p>

HEAVEN is an **offensive-security platform** that automates the repeatable, time-consuming parts of a professional engagement (reconnaissance, vulnerability detection, exploitation proof, risk triage, and reporting) so the operator can focus on the judgment work only a human can do.

One `--profile` switch points the **same deep engine** at either job: `pentest` (the default) for a full internal/external assessment, or `bugbounty` for scope-constrained, internet-facing programs · polite adaptive rate limiting, routable HTTP + DNS out-of-band callbacks, program-scope import, active OAuth/SAML flow abuse, single-packet race, reciprocal-proof BOLA, and a submission-ready per-finding report. See [🎯 Bug Bounty Mode](#capabilities).

It runs three ways from the **same engagement dataset**:

- **CLI**: 71 commands for scriptable, CI-friendly workflows.
- **Web UI**: a 33-page React command centre (scan launcher, live findings, combined risk, kill-chain, reports).
- **REST + WebSocket API**: 113 RBAC-protected routes for automation and integration.

<div align="center">
<img width="760" alt="HEAVEN: Autonomous Penetration Testing Platform v5.0.1" src="docs/screenshots/Heaven_Autonomous_Penetration_Testing_Platform.png" />
</div>

---

<a id="project-summary"></a>
## 📊 Project Summary

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:B8FF00,50:FF36AB,100:00D2FF"/>
</p>

<div align="center">

| Metric | Value |
|---|---|
| 🧪 **Tests** | 4165 tests (pytest matrix: Python 3.11 / 3.12) |
| 📈 **Benchmark** | Verified against **live DVWA**: autonomous authenticated SQLi/LFI/cmdi detection → [**Results**](docs/BENCHMARK_RESULTS.md) |
| 🧩 **Modules** | 254 |
| ⌨️ **CLI Commands** | 71 |
| 🌐 **API Routes** | 113 RBAC-protected routes |
| 🖥️ **UI Pages** | 33 (React + Vite, dark glassmorphic) |
| 🗄️ **Database** | PostgreSQL (async, 29-table schema) + zero-config SQLite fallback |
| 🤖 **AI / LLM** | Observe→plan→act loop · recon agent · attack-chain planner · **vuln-hypothesis agent (LLM proposes, real detectors verify)** · FP review · knowledge graph |
| 🧠 **LLM Providers** | Anthropic · OpenAI · Gemini · DeepSeek · local (Ollama / any OpenAI-compatible server) · **deterministic fallback (no API key needed)** |
| 📊 **CVSS Predictor** | Hybrid: ExtraTrees vector model (R²=0.99, 13 features, 304k CVEs) + TF-IDF word 1-3 gram text description model trained on 304k real NVD CVEs (a ranking aid for scoreless findings: on the findings it actually scores it orders them by true severity at Spearman ρ=0.81 and lands the right severity band 99% within one level; exact-score R²=0.65) |
| 🗺️ **Threat Intel** | MITRE ATT&CK mapping · Lockheed Kill Chain · TAXII feed |
| 📄 **Report Formats** | 10 (PDF · HTML · Markdown · CSV · JSON · SARIF · JUnit XML · Burp XML · proxy-JSONL · bug-bounty submission) |
| 🔒 **Security** | JWT RBAC · AES-256-GCM vault · HMAC-signed audit log · LLM credential redaction |
| 📦 **Install** | One command · `./scripts/install.sh` (macOS/Linux) · `scripts\install.ps1` (Windows) |
| 🐳 **Container** | `docker compose up` (bundles PostgreSQL) |
| 🔁 **CI** | ruff · mypy · pytest · pip-audit · Bandit · self-audit · Docker smoke-test |

</div>

---

<a id="capabilities"></a>
## ⚡ Capabilities

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:7400B8,50:FF6E00,100:FF36AB"/>
</p>

<div align="center">

| Area | What It Does |
|---|---|
| 🔍 **Reconnaissance** | nmap · web crawling · DNS brute-force · cert transparency · Shodan · AD enumeration · cloud (AWS/GCP/Azure) · containers & Kubernetes (Docker socket / K8s API / RBAC) · IoT/SCADA · Git secrets · email OSINT · honeypot detection · firewall / IDS-IPS / WAF detection + adaptive evasion re-probe (`--evade`) |
| 🎯 **Vuln Detection** | SQLi (error/boolean/UNION/time-blind) · XSS · LFI/RFI · command injection · SSRF · XXE · CORS (reflected-origin + credentials) · CRLF · open redirect (canary-confirmed) · IDOR · mass assignment · dir/file fuzzing · JWT attacks (alg:none · weak-secret crack) · insecure session cookies · race conditions (incl. **true single-packet last-byte-sync** limit-overrun, reproduce-first) · **business-logic abuse** (numeric/quantity tampering · workflow step-skip · mass-assignment binding · password-reset host poisoning, each evidence-first with a control comparison) · request smuggling (incl. **HTTP/2 cleartext h2c** access-control bypass, proven differential) · GraphQL introspection · default creds · subdomain takeover · Nuclei templates |
| 🗝️ **Active Directory & Identity** | authenticated LDAP assessment (Kerberoasting · AS-REP roasting via LDAP *and* credential-free Kerberos pre-auth · DCSync rights · unconstrained/constrained delegation · SMB-signing / SMBv1 / NTLMv1 · anonymous LDAP) · **AD CS certificate-template abuse (ESC1 to ESC4 · ESC8 web-enrolment relay)** · **NTLM coercion surface (PetitPotam · PrinterBug · DFSCoerce, bind-only, never triggers coercion)** · Kerberos pre-auth username enumeration · BloodHound-style path analysis · SSO & OAuth/OIDC/SAML flow abuse (redirect_uri off-origin bypass proven from an observed `Location` · password-reset host-header poisoning from a reflected marker · implicit-flow / ROPC / PKCE-not-advertised read from OIDC discovery metadata · **SAML** assertion-signing not enforced · RelayState open redirect) |
| 🌐 **Network & Threat** | cleartext/legacy protocols · SNMP/IPMI/NFS/VNC exposure · Cisco Smart Install · SMB-signing → NTLM-relay · **internet-facing edge/VPN appliance KEV fingerprint** (Citrix NetScaler · Ivanti Connect Secure · FortiOS SSL-VPN · PAN GlobalProtect · Exchange · F5 BIG-IP → actively-exploited CVEs) · **DoS/DDoS susceptibility**: amplification-reflector detection with a *measured* factor (NTP monlist · open DNS · memcached · SSDP · CLDAP · chargen · RIPv1 · NetBIOS) + Slowloris slow-HTTP (`-m dos`, one benign probe, never a flood) · **sniffing / internal MITM**: LLMNR / NBT-NS / mDNS name-poisoning + mitm6 dual-stack susceptibility (`-m sniff`) · **malware / backdoor**: Ingreslock/NetBus/Back-Orifice listeners · unauthenticated-shell banners · trojaned vsftpd 2.3.4 / UnrealIRCd / ProFTPD · webshell signature sweep (`-m malware`) |
| 📱 **Offline & Mobile Analysis** | `heaven analyze` / `heaven mobile`: binary (ELF/PE/Mach-O hardening) · firmware carving · pcap · steganography · documents/archives · audio/video media · hash/crypto · **mobile apps: Android APK + iOS IPA scored vs OWASP Mobile Top 10** (embedded secrets · cleartext/ATS · permissions · debuggable/allowBackup · URL schemes) |
| 🧬 **API Security** | OWASP API Top 10: BOLA/IDOR (**cross-identity BOLA proven by a reciprocal ground-truth read**: A reads B's object *and* B reads A's, two distinct access-controlled objects, anon denied both) · broken auth · mass assignment · excessive data exposure (REST + GraphQL) · authenticated via cookie, **bearer token, or JSON/API login with mid-scan token refresh** for SPAs and token-based APIs |
| 🧾 **CVE Intelligence** | Curated **offline** inline CVE DB (~150 CVEs, version-range matched) **+ dynamic live fallback**: any product/version *not* in the local DB is looked up in real time against **NVD + CIRCL**, merged/de-duped, version-confirmed, **KEV-flagged, EPSS-scored (real-world exploitation probability) and Exploit-DB-correlated (public PoC link)**, and disk-cached (7-day TTL) · degrades gracefully offline · `heaven cve <product> [version] [--engagement]` |
| 💥 **Verified Exploitation** | Active proof, not guesses: sqlmap SQLi dump · RCE canary file drop/read · **in-house HTTP + DNS OAST collaborator** proving SSRF · XXE · **blind command injection** · **blind SQLi** out-of-band, each requiring an observed callback (zero false positive · no Burp Collaborator / interactsh dependency · run it on a public box with `heaven oast` so internet targets can call back) · **confirm-first safe active verification** promotes version-banner CVEs Potential→Confirmed with a benign read-only oracle only (Apache path-traversal file read · Shellshock · PHPUnit eval-stdin · Struts2 OGNL arithmetic echo, never a destructive payload) |
| 🔓 **Post-Exploitation** | **self-contained privesc engines for Linux _and_ Windows**. Linux: GTFOBins-scored SUID/sudo/caps · docker/lxd escape · writable `/etc/passwd` · cron/PATH hijack; Windows: unquoted service paths · writable service binaries · `SeImpersonate`/`SeBackup` token privileges · AlwaysInstallElevated · autologon/registry creds · UAC posture, no linPEAS/WinPEAS download · **loot harvester** (SSH keys · AWS/GCP/Azure creds · kubeconfig · `.env`/`.netrc`/`.pgpass`/history; secrets redacted, plaintext never persisted) · **credential-reuse loop** feeding SSH/SMB/PsExec lateral movement + pass-the-hash · **ATT&CK-tagged kill-chain** · optional LLM path prioritisation · BloodHound AD collection. Run `heaven postex {enum,loot,full}` (`--os windows` / auto-detected) |
| ☁️ **Cloud Misconfiguration** | **credential-free** public storage-bucket exposure (S3 / GCS / Azure Blob, listable vs private proven from the provider's own response, not guessed) · cloud-metadata SSRF catalog (AWS IMDS / GCP / Azure) that turns an SSRF into confirmed credential theft · plus **authenticated** account audit (EC2/S3 public ACL & policy & encryption · security-group `0.0.0.0/0` on sensitive ports · public RDS · IAM admin policies) · read-only **IAM privilege audit** of the *authenticated identity*: over-privileged principals (`*`/`*`) · console users without MFA · stale/unrotated & root access keys · weak password policy (`heaven cloud iam`, secret never read/logged). Run `heaven cloud storage <target>` |
| 🤖 **Autonomous AI** | LLM observe→plan→act loop · recon agent · attack-chain planner · LLM FP review · AI remediation (`heaven remediate`) · cross-engagement knowledge graph · provider-agnostic (Anthropic / OpenAI / Gemini / DeepSeek / local) · **deterministic fallback needs no API key** |
| 📊 **Risk Scoring** | CVSS v4.0 (current standard) scored alongside CVSS v3.1 · the score a client sees is computed **exactly** from each finding's CVSS vector via the reference formula; the hybrid ML predictor (13-feature ExtraTrees vector model R²=0.99 + TF-IDF word 1-3 gram text description/type model on 304k real NVD CVEs, Spearman ρ=0.81 and right band 99% within one level on the findings it actually scores, exact-score R²=0.65) only ranks findings with no published score · EPSS · CISA KEV · asset-criticality multiplier · empirical Bayesian priors |
| 🗺️ **Threat Mapping** | Every finding mapped to MITRE ATT&CK techniques + Lockheed Cyber Kill Chain phases · TAXII threat-intel feed |
| 🔗 **Combined Risk** | Correlates individually-rated findings into materially worse combined issues, then chains them into end-to-end attack paths where each step yields a capability the next one uses · ranks the single "break the chain" fixes that collapse the most paths · OWASP Top 10:2025 crosswalk · rendered in the web UI, the CLI, and the PDF/HTML reports |
| 🔁 **DevSecOps** | Scheduled re-scans with differential alerts (`watch`) · Semgrep SAST · **SCA: dependency audit against OSV.dev + dependency-confusion check (`heaven sca`)** · CycloneDX SBOM (`heaven sbom`) · Jira / Linear ticketing · Splunk / Elastic SIEM forwarding |
| 📄 **Reporting** | 10 formats from CLI and web UI: PDF · HTML · compliance HTML (OWASP/NIST) · Markdown · CSV · JSON · SARIF · JUnit XML · Burp XML · proxy-JSONL · bug-bounty submission (H1/Bugcrowd/Intigriti) · every finding **SHA-256 evidence-integrity hashed** for chain of custody (verifiable, tamper-evident, manifest in the report) · **remediation roadmap is risk×effort** with a quick-wins view (fix the cheap high-impact items first) · **authorization record** (operator · time · acknowledgement method · scope · intrusive capabilities enabled) |
| 🔇 **FP Suppression + Calibration** | Two-stage confirmation pass · source-weighted **confidence calibration** (a validated proof scores high, a version-only CVE match scores honestly low) · a substantiated signal below the finding bar becomes a **lead** for a human, never a silent drop · optional LLM second opinion |
| 🎯 **Bug Bounty Mode** | `heaven scan --profile bugbounty` overlays the same deep core for scope-constrained, internet-facing programs: polite adaptive rate limiting · **program-scope import** (`heaven scope import <file> --program`: HackerOne/Bugcrowd JSON, out-of-scope subtraction, `*.wildcard` entries) feeds the runtime scope guard · **routable HTTP + DNS out-of-band** collaborator (`heaven oast`) · active **OAuth/OIDC/SAML flow abuse** · **true single-packet race** · **business-logic abuse** · **reciprocal-proof BOLA** · **submission-ready per-finding report** (`heaven export --format bugbounty --platform hackerone\|bugcrowd\|intigriti`, also one click in the web UI) |

</div>

---

<a id="architecture"></a>
## ⚙️ Architecture

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:00D2FF,50:B8FF00,100:7400B8"/>
</p>

```
            ┌───────────────────────────────────────────────────────┐
  CLI ──────┤   ORCHESTRATOR  (async dependency-aware task graph)   │
  Web UI ───┤                resumable · checkpointed               │
  REST API ─┤                   stealth timing 1-5                  │
            └───────────────────────────┬───────────────────────────┘
                                        │
   ┌─────────────┬──────────────┬───────┴──────┬──────────────┬──────────────┐
   │   RECON     │ VULN DETECT  │ EXPLOIT/POST │   AI / ML    │  REPORTING   │
   │ nmap · web  │ SQLi/XSS/    │ sqlmap proof │ CVSS model   │ PDF · HTML   │
   │ DNS · cloud │ SSRF/IDOR    │ RCE canary   │ recon agent  │ SARIF · Burp │
   │ AD · K8s    │ fuzz · API   │ privesc · BH │ attack plan  │ compliance   │
   │ IoT · OSINT │ Nuclei · FP  │ lateral move │ knowledge gr │ ticketing    │
   └─────────────┴──────────────┴───────┬──────┴──────────────┴──────────────┘
                                        │
   ┌────────────────────────────────────┴────────────────────────────────────────┐
   │  STORAGE - PostgreSQL (async, 29-table schema, partitioned audit log)       │
   │  with a zero-config SQLite fallback (same interface, file = one engagement) │
   │  SECURITY - JWT RBAC · AES-256-GCM credential vault · HMAC-signed audit log │
   └─────────────────────────────────────────────────────────────────────────────┘
```

---

<a id="quick-start"></a>
## 🚀 Quick Start

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF36AB,50:00D2FF,100:B8FF00"/>
</p>

### Requirements

- **Python 3.11+** (3.11 to 3.13 recommended; the installer prefers a tested line,
  because a brand-new major such as 3.14 can leave native security libraries ABI-unstable)
  · `git` · works on **macOS, Linux, and Windows**
- External scanner binaries (`nmap` · `nuclei` · `sqlmap` · `ffuf` · `searchsploit`
  · `semgrep` · `docker`), installed for you automatically by the one-command
  installer (see below), using your OS package manager. Each has an in-house
  fallback, so HEAVEN runs without them; installing them unlocks full power.

### Install

**One command sets up everything**: it clones the repo (if needed), builds a
virtualenv, installs every runtime dependency (full power by default), the
external scanner tools, and the web UI, and writes a ready-to-use `.env`. Pick
your OS:

```bash
# macOS / Linux: one line, no clone needed (git is the only prerequisite)
curl -fsSL https://raw.githubusercontent.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/main/scripts/install.sh | bash
```

```powershell
# Windows (PowerShell, no admin needed)
irm https://raw.githubusercontent.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/main/scripts/install.ps1 | iex
```

The one-liner clones into `./HEAVEN-Autonomous-Penetration-Testing` (override with
`HEAVEN_DIR`). Prefer to clone yourself first? That works too:

```bash
# macOS / Linux
git clone https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing.git
cd HEAVEN-Autonomous-Penetration-Testing
chmod +x scripts/install.sh && ./scripts/install.sh
```

```powershell
# Windows (PowerShell, no admin needed)
git clone https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing.git
cd HEAVEN-Autonomous-Penetration-Testing
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

The installer is **fully unattended**: the external-tool step never blocks on a
password prompt and every download is bounded by a timeout
(`HEAVEN_TOOL_INSTALL_TIMEOUT`, default 900s), so it can't hang. Tools install
with your package manager: **brew** (macOS), **apt / dnf / pacman / zypper / apk**
(Linux), or **winget / choco / scoop** (Windows), falling back to **pip / go**. Each has an
in-house fallback, so nothing is mandatory; they just unlock full power. The same
step also fetches the Playwright browser bundle and the **SecLists** wordlists
(the big content-discovery lists the directory fuzzer sweeps when you scan with
`HEAVEN_WORDLIST=auto`), so there is no separate clone or `playwright install` to
remember. Nothing is global: SecLists lands in `~/.seclists` (no sudo).

Env toggles: `HEAVEN_SKIP_TOOLS=1` skips the external tools, `HEAVEN_CORE_ONLY=1`
skips the optional feature packs, `HEAVEN_SKIP_SECLISTS=1` skips just the SecLists
download (`-SkipTools` / `-CoreOnly` / `-SkipUI` on Windows). To uninstall:
`./scripts/uninstall.sh` (or `scripts\uninstall.ps1`).

**Updating:** once installed, `heaven update` brings HEAVEN itself up to the
latest released version: a fast-forward `git pull` (the install is an editable
checkout, so the new code is live on your next command), a `pip install -e .`
only if dependencies changed, and a web-UI rebuild only if the frontend changed,
then a refresh of the Nuclei/NVD/ExploitDB detection feeds. It never touches
uncommitted local changes (use `--force` to auto-stash). Check first with
`heaven update --check`; narrow with `--code-only` / `--data-only`. If GitHub is
unreachable (offline, firewall/VPN, or a proxy in the way) it says so in a few
seconds with the cause and what to try, rather than hanging; set `HTTPS_PROXY`
behind a proxy, or tune the pre-flight budget with `HEAVEN_UPDATE_CONNECT_TIMEOUT`
(seconds).

Prefer to do it by hand? The base `pip` install already includes every runtime
capability; only the external binaries are a separate, idempotent step:

```bash
pip install -e .              # everything runtime: CLI, API, web UI, scanning, recon,
                              # reports, lateral, cloud, scheduling, ML, AI SDK, SQLite, auth
heaven install-tools          # scanner binaries (nmap, sqlmap, ffuf, …) + browser + SecLists
```

`heaven install-tools` is idempotent (skips what's already present), can target
specific tools (`heaven install-tools sqlmap ffuf`, or `heaven install-tools
seclists` for just the wordlists) or preview with `--dry-run`, and `heaven
doctor` shows what's missing. The only remaining opt-ins are dev
tooling and alternate LLM providers (`pip install -e ".[anthropic]"` /
`".[openai]"`). Gemini ships by default. The old feature extras (`.[recon]`,
`.[reports]`, …) still resolve as backward-compatible aliases.

### 🔌 Air-gapped / offline install

Need HEAVEN on a machine with no internet? Carry a complete, pre-staged package
onto it and run with zero network. Build the bundle on a connected host of the
same OS, copy it across, and install it there:

```bash
# on a connected build host (same OS/arch as the target)
scripts/build_offline_bundle.sh          # build_offline_bundle.ps1 on Windows

# on the air-gapped target (no network: pip runs --no-index)
cd heaven-offline-*/ && ./offline_install.sh
```

A Linux Docker image works too (`scripts/build_offline_docker.sh` then `docker
load`). The target needs nothing pre-installed, not even Python: the bundle
stages a portable CPython and builds its virtualenv from that. Everything else
ships in the package too: the Python wheels, the web UI, the CVSS model, the scanner
toolchain, the Playwright browser and SecLists. The Ollama runtime for the AI
layers is bundled as well (on macOS by default, and with `--with-ollama` on
Linux/Windows); only the model weights need a one-time online pull, or you can
fold your local model store into the bundle with `--with-ollama-model`. HEAVEN
still runs fully without any of that; the AI features just stay off. Offline mode is an
option, not a different build: the single switch `HEAVEN_OFFLINE=1` makes HEAVEN
attempt no outbound network and pins the AI to a local Ollama, and `heaven doctor`
shows the posture. Full guide: **[docs/OFFLINE.md](docs/OFFLINE.md)**.

### See it in 60 seconds

<p align="center">
<img src="docs/assets/demo.gif" alt="A tour of the HEAVEN web UI on sample data: the dashboard and its live risk topology, launching a scan, findings ranked by confidence, the cyber kill chain, and client-ready reports." width="860"/>
<br/>
<sub><em>The HEAVEN web UI on sample data · Dashboard → Scans → Findings → Kill Chain → Reports</em></sub>
</p>

One command takes a fresh clone to a populated dashboard, and **nothing is scanned**:

```bash
heaven quickstart    # ensures .env + loads sample data (a critical→info spread)
heaven serve         # opens http://localhost:8443 in your browser · dashboard now populated
# or in one step:  heaven quickstart --serve
```

In the web UI you can also click **Load sample data** on the dashboard, watch a
**Run demo scan** play the full loop on the Scans page, and open **System
Health** (under *System*) to see which tools and API keys are active, the web
equivalent of `heaven doctor`.

> Every frame above is the real web UI on sample data, captured from a running
> `heaven serve`.

### Configure

The friendliest path is the interactive wizard: it prompts for the admin
password and any API keys you want, then writes a `.env` for you:

```bash
heaven init
```

Prefer to do it by hand? Only the admin password is needed to start:

```bash
# Web UI login (admin/admin on first run → forced change). Set this to skip that.
export HEAVEN_ADMIN_PASSWORD="your-strong-password"

# Optional: turn on the AI layers (Gemini has a generous free tier). The Gemini
# SDK already ships in the base install, so a key is all you need:
export GEMINI_API_KEY="your-gemini-key"     # from https://aistudio.google.com/apikey
```

> **No LLM key needed.** Every AI feature falls back to a deterministic
> heuristic, or pass `--no-llm`:
> `heaven autonomous -t 10.0.0.5 --no-llm --i-have-authorization`

### 🖥️ Local AI: no API key, no rate limits, private

Prefer a model on your own machine? One command sets it up, with no key, no quotas,
and your findings never leaving the host (great under NDA):

```bash
heaven ai setup        # installs Ollama + pulls qwen2.5:7b, then wires .env
heaven chat            # talk to the engagement-grounded AI assistant
```

Prefer clicking? **Settings → AI / LLM → Local AI** in the web app is a full
point-and-click wizard: detect Ollama, pull a model with a live progress bar,
and one click to go live, no terminal needed.

That points HEAVEN's **entire** AI layer (FP triage, remediation, attack-chain
planning, coverage, the chatbot) at a local model. Any OpenAI-compatible server
works too (LM Studio / llama.cpp / vLLM): set `HEAVEN_LLM_PROVIDER=local` +
`HEAVEN_LLM_BASE_URL`. Keep a cloud key as an automatic safety net with
`HEAVEN_LLM_FALLBACK_PROVIDER=gemini`. Full guide: **[docs/LOCAL_AI.md](docs/LOCAL_AI.md)**.

👉 Full key reference (Gemini / Anthropic / OpenAI / NVD / Shodan, and the three
ways to set them) is in **[API Keys & Configuration](#api-keys)** below.

### Scan

```bash
heaven --version
heaven engage init my-engagement
heaven use my-engagement                # set it active, no more --engagement
heaven scan -u https://target.example.com -m web --i-have-authorization
heaven scan -t 10.0.0.0/24 -m network --i-have-authorization
heaven serve            # opens http://localhost:8443 in your browser
```

---

<a id="api-keys"></a>
## 🔑 API Keys & Configuration

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF36AB,50:7400B8,100:B8FF00"/>
</p>

**HEAVEN runs with zero API keys.** Scanning, the web UI, reports, and ML risk
scoring all work offline. Keys only unlock *optional* enrichments, most
importantly the AI layers (autonomous mode, AI attack plans, LLM
false-positive review). Add only what you want.

### Every supported key

| Env var | Unlocks | Required? | Where to get it |
|---|---|---|---|
| `GEMINI_API_KEY` | AI layers via Google Gemini (**free tier**) | Optional | <https://aistudio.google.com/apikey> |
| `ANTHROPIC_API_KEY` | AI layers via Claude | Optional | <https://console.anthropic.com> |
| `OPENAI_API_KEY` | AI layers via GPT | Optional | <https://platform.openai.com/api-keys> |
| `DEEPSEEK_API_KEY` | AI layers via DeepSeek (OpenAI-compatible, no SDK) | Optional | <https://platform.deepseek.com/api_keys> |
| `NVD_API_KEY` | 30× faster CVE-feed ingestion | Optional | <https://nvd.nist.gov/developers/request-an-api-key> |
| `SHODAN_API_KEY` | Passive recon (exposed-host intel) | Optional | <https://account.shodan.io> |
| `WEBHOOK_URL` | Slack / Teams / Discord alerts | Optional | Your workspace's incoming-webhook URL |
| `HEAVEN_ADMIN_USERNAME` | Web UI login name (shown in the header badge) | Optional (defaults to `admin`) | You choose it |
| `HEAVEN_ADMIN_PASSWORD` | Web UI login (skips the admin/admin forced-change) | Recommended | You choose it |

> You only need **one** LLM key. HEAVEN auto-detects whichever is set
> (Anthropic → OpenAI → Gemini → DeepSeek), or pin one with `HEAVEN_LLM_PROVIDER`.

### Add a Gemini key (free): 3 steps

1. **Get the key**: open <https://aistudio.google.com/apikey>, sign in with a
   Google account, click **Create API key**, and copy it.
2. **Install the Gemini SDK:**
   ```bash
   pip install -e ".[gemini]"        # or:  pip install google-genai
   ```
3. **Give it to HEAVEN** (pick one):
   ```bash
   heaven init                                   # a) wizard, writes .env for you
   echo 'GEMINI_API_KEY=your-key' >> .env        # b) .env file
   export GEMINI_API_KEY="your-key"              # c) shell (this session only)
   ```

Confirm it's active:

```bash
heaven doctor        # shows  ✓ LLM  gemini (gemini-flash-latest)  when working
```

### Five ways to set any key

| Method | How | Best for |
|---|---|---|
| **Web UI** | **Settings** page → paste key → **Save** | Easiest: no terminal; persists to `.env`, live immediately |
| **CLI** | `heaven config set GEMINI_API_KEY` | Scriptable; same keys as the Settings page |
| **Wizard** | `heaven init` | First-time setup: prompts for everything, writes `.env` |
| **`.env` file** | copy [`.env.example`](.env.example) → `.env`, edit | Persistent local / dev |
| **Shell export** | `export GEMINI_API_KEY=…` | One-off / CI |

The **Web UI**, **CLI** and **wizard** all write the **same `.env`**, so a key
set in any one is live for the CLI, the API and the web UI at once. Set it
once, it works everywhere and survives a restart. The web UI's **Settings**
page lists every key with a *"how to get it"* link and shows which are already
configured (secrets masked). HEAVEN auto-loads `.env` from the working
directory. **Never commit `.env`**: it's already in `.gitignore`.

### Add a DeepSeek key: no SDK needed

DeepSeek is an OpenAI-compatible cloud API, so HEAVEN talks to it over the
built-in HTTP client. There is **no extra package to install**.

1. **Get the key**: open <https://platform.deepseek.com/api_keys> and create one.
2. **Give it to HEAVEN** (pick one) and select the provider + model:
   ```bash
   export HEAVEN_LLM_PROVIDER=deepseek
   export DEEPSEEK_API_KEY="your-key"
   export HEAVEN_LLM_MODEL=deepseek-chat        # or deepseek-reasoner
   # optional: point at a proxy/self-hosted gateway
   # export DEEPSEEK_BASE_URL=https://api.deepseek.com
   ```

### Pinning a provider / model (optional)

```bash
export HEAVEN_LLM_PROVIDER=gemini        # force a provider (else auto-detected)
export HEAVEN_LLM_MODEL=gemini-pro-latest # override the default model
```

Default models: Claude `claude-sonnet-5` · OpenAI `gpt-4o` · Gemini
`gemini-flash-latest` · DeepSeek `deepseek-chat`. With no key set anywhere, every
AI feature falls back to a deterministic heuristic (or pass `--no-llm`).

---

<a id="cli"></a>
## ⌨️ CLI Reference

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:B8FF00,33:7400B8,66:FF36AB,100:FF6E00"/>
</p>

71 commands. Run `heaven <command> --help` for full options.

<div align="center">
<img width="820" alt="heaven CLI dashboard: module status + live command reference (v5.0.1)" src="docs/screenshots/Heaven_cli.png" />
</div>

<div align="center">

| Command | Purpose |
|---|---|
| `scan` | Launch a vulnerability scan (`-m web\|network\|full`, `--profile pentest\|bugbounty`, `--stealth 1-5`, `--auto-prove`, `--autonomous`) |
| `serve` | Start the API server + web UI (optional native TLS: `--tls-cert`/`--tls-key` serves HTTPS without a reverse proxy) |
| `engage` · `scope` · `use` | Manage engagements · in-scope targets · select the active engagement (stops repeating `--engagement`) · `scope import <file> --program` ingests a HackerOne/Bugcrowd program scope (in-scope `*.wildcard` + out-of-scope subtraction) |
| `findings` · `show` · `mark` · `remediate` | List findings · full detail · set triage status · AI-assisted remediation |
| `leads` | **Honest leads**: substantiated signals that did not reach the finding bar, kept for a human to review · never counted as findings, never given a severity · `--promote` / `--dismiss` to triage |
| `export` · `report` · `sbom` | Export findings (10 formats, incl. `--format bugbounty --platform`) · compliance HTML/PDF · CycloneDX SBOM |
| `oast` | Run the out-of-band collaborator standalone (**HTTP + DNS**) on a public box and print callbacks live, so internet targets can prove blind SSRF / XXE / command injection / SQLi |
| `kill-chain` · `coverage` | Kill-chain phase coverage · OWASP coverage grade |
| `autonomous` | LLM-driven observe→plan→act loop (bounded budget) |
| `fleet` | **Agent Fleet**: default-on multi-agent engine (a superset of the pipeline; revert a process with `HEAVEN_AGENT_FLEET=0`) · one lead per scan mode + recon/strategy/hypothesis/FP-critic/coverage roles · agents PROPOSE, real oracles VERIFY (no agent ever writes a finding) · runs at full strength with **no API key** (`-m` focuses one mode, `--i-have-authorization` arms the exploit lead) |
| `watch` | Continuous monitoring: diffs each run, alerts only on change |
| `diff` | Compare two scans (new / resolved / regressed / unchanged) |
| `sast` | Semgrep static analysis + curated OWASP rule pack |
| `sca` | Software Composition Analysis: dependency manifests vs. OSV.dev advisories |
| `cve <product> [version]` | **Dynamic live CVE lookup**: query NVD + CIRCL for any product/version *not* in the local DB (merged, de-duped, version-confirmed, EPSS-scored, Exploit-DB-correlated; `--engagement` persists them) |
| `dns <domain>` | **DNS enumeration**: A/AAAA/MX/NS/TXT/SOA/CNAME records, resolvable subdomains, mail servers, DNSSEC & wildcard, plus DNS security posture; surfaces in the **Assets** view and reports (`--engagement` persists them) |
| `ssh <host>` · `vpn <host>` | **Direct crypto probes, at parity with `dns`**: `ssh` audits the SSH transport (weak host-key / KEX / cipher / MAC algorithms) · `vpn` checks an OpenVPN control channel for missing tls-auth/tls-crypt (`--engagement` persists them) |
| `postex enum/loot/full` | Post-exploitation: privesc enumeration (Linux + Windows via `--os`) · loot harvest · full playbook (kill-chain + AI) |
| `cloud storage` | Credential-free public S3/GCS/Azure bucket-exposure scan derived from a target domain |
| `cloud iam` | Read-only IAM privilege audit of the authenticated AWS identity (over-privileged principals · missing MFA · stale/root keys · weak password policy) |
| `lateral` · `knowledge` | Lateral movement · cross-engagement knowledge graph |
| `exploitdb` · `mitre-report` | Exploit-DB lookup · ATT&CK Navigator layer |
| `mitre` | Refresh & query live MITRE ATT&CK data (TAXII 2.1): `mitre refresh` · `mitre technique <ID>` |
| `tickets` | Push findings to Jira / Linear |
| `pause` · `resume` · `replay` | Pause · resume · deterministically replay a scan |
| `download-model` · `train-model` · `train-priors` | Fetch the pre-trained CVSS model · retrain it · learn Bayesian priors |
| `quickstart` · `demo` | Zero→ready in one command · load sample data to explore |
| `init` · `init-db` · `update` | Setup wizard · PostgreSQL schema · self-update HEAVEN to the latest version + refresh CVE/Nuclei feeds |
| `config` · `vault` | Manage API keys & integrations (same keys as the web Settings page) · encrypted AES-256-GCM credential store, an alternative to a plaintext `.env` |
| `self-audit` · `doctor` · `info` | Security self-audit · deployment health check · platform info |
| `completion` | Tab-completion for the `heaven` command, installed automatically by the installer, or one-command `heaven completion --install` (bash / zsh / fish / PowerShell) |

</div>

```bash
# Verified exploitation + autonomous LLM loop
heaven scan -u https://app.example.com --auto-prove --i-have-authorization
heaven autonomous -t 10.0.0.5 --engagement test --i-have-authorization

# Fully deterministic, no API key required
heaven autonomous -t 10.0.0.5 --no-llm --i-have-authorization

# Agent Fleet: many role-scoped agents over the whole engagement, zero keys.
# Read-only by default; agents propose, real oracles verify, only confirmed
# findings persist. `--mode` focuses one mode; omit it to run every mode lead.
heaven fleet -t 10.0.0.5 -u https://app.example.com --engagement test
heaven fleet -u https://app.example.com --mode web --engagement test

# Biggest targets: opt into cross-process scale-out (workers share the engagement
# DB). Single-process is the default; --workers N is only for very large surfaces.
heaven fleet -t 10.0.0.0/24 --engagement test --workers 4
```

**Agent Fleet · how it stays honest and keyless.** The fleet wraps the existing
pipeline; it does not replace it, so classic `heaven scan` and the UI are
unchanged. It registers one agent lead per backend scan mode (network · web · api
· cloud · container · iot · ot · ad · email · wireless · dos · sniff · malware ·
exploit · devsecops · ci) plus recon, strategy, hypothesis, FP-critic and coverage
roles. A role only ever **proposes** a task; the same deterministic detectors that
power `heaven scan` **verify** it, and only their confirmed output becomes a
finding · no agent can mint one. The intelligence ladder auto-selects the best
brain that is already present (Tier 0 deterministic → local Ollama → cloud key),
requires none, and never blocks or downloads anything, so the whole fleet runs at
full strength on a fresh install with no keys. Run `heaven doctor` to see the
active tier. The fleet is **on by default**: it is a superset of the pipeline (it
runs the same verify oracles as `heaven scan`, then fans out onto the surface it
discovers), so it can only add coverage, never drop a finding. Classic `heaven
scan` stays byte-for-byte the same, and you can revert the default for a process
with a single flag, `HEAVEN_AGENT_FLEET=0`. It scales the same way HEAVEN scans do · a single process
by default (bounded async concurrency over the orchestrator's own semaphores),
with an opt-in cross-process worker pool (`--workers N` / `HEAVEN_FLEET_WORKERS`)
for the very biggest engagements, where scan tasks fan out across processes that
share one engagement DB and persist the identical findings a single process would.

**Stealth levels:**

| Level | Description |
|---|---|
| 1 · Ghost | Maximum evasion · randomised timing · slowest |
| 2 · Cautious | Slow · randomised · honeypot avoidance |
| 3 · Normal | Balanced speed/stealth |
| 4 · Aggressive | Faster · minimal evasion |
| 5 · Loud | Full speed · no evasion (lab / CTF only) |

---

<a id="web-ui"></a>
## 🖥️ Web UI

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF6E00,50:FF36AB,100:7400B8"/>
</p>

`heaven serve` **auto-opens `http://localhost:8443`** in your default browser once the server is up (pass `--no-open` to skip). A dark, glassmorphic React console (Inter + JetBrains Mono) with a command palette (⌘K), live log streaming, and a 3D network-topology view.

<div align="center">
<img width="900" alt="HEAVEN web UI Dashboard: 3D attack-surface topology, severity distribution, and Fix-This-First priorities" src="docs/screenshots/web-app_dashboard.png" />
</div>

**33 pages:**

<div align="center">

| Page | Description |
|---|---|
| **Dashboard** | Severity distribution · MITRE ATT&CK heat-map |
| **Engagement** | Active engagement · in-scope targets · asset criticality |
| **Assets** | Host & service inventory: open ports · service versions · OS fingerprint · device name · device type · MAC address (same-subnet, when observed) |
| **Scans** | Launch · history · live progress |
| **Findings** | Filter · triage · **download report** |
| **Finding Detail** | Description · impact · remediation · CWE/OWASP/MITRE · evidence · curl repro |
| **Leads** | Substantiated signals below the finding bar, kept for a human · never counted as findings, never given a severity · promote / dismiss |
| **Reports** | Severity snapshot · one-click download in all 10 formats · **bug-bounty submission pack** (platform-shaped: HackerOne / Bugcrowd / Intigriti) |
| **Combined Risk** | Correlates two or more findings into a single higher-severity issue · chains them into end-to-end attack paths (each step yields a capability the next uses) · ranks the single "break the chain" fixes with the most leverage · OWASP Top 10:2025 crosswalk |
| **Kill Chain** | Lockheed phase coverage · attack-path summary |
| **Watch** | Continuous monitoring · differential alert feed |
| **Scan Diff** | New / resolved / regressed / unchanged findings |
| **SAST** | Semgrep results + OWASP rule pack |
| **SCA · Deps** | Dependency audit vs. OSV.dev: vulnerable packages + fix versions |
| **CVE Lookup** | Dynamic live CVE search (NVD + CIRCL) for any product/version: version-confirmed, KEV-flagged, EPSS-scored, Exploit-DB PoC links |
| **Analyze** | Offline artifact analysis: pcap · firmware · binary · documents · archives · audio/video · steganography · mobile apps (Android APK / iOS IPA vs OWASP Mobile Top 10) |
| **Autonomous** | LLM observe→plan→act loop with bounded budget |
| **Agent Fleet** | Default-on multi-agent engine: one lead per scan mode + recon/strategy/hypothesis/FP-critic/coverage roles · agents propose, real oracles verify · runs keyless |
| **AI Plans** | Saved attack plans from autonomous sessions |
| **Assistant** | Engagement-grounded AI chat assistant (also a floating widget on every page) |
| **Coverage** | OWASP coverage grade per engagement |
| **Compliance** | Live control-by-control coverage per framework, downloadable per framework (maps evidence of gaps to controls, not an attestation) |
| **Exploit** | Authorized active exploitation: confirms RCE with a benign proof command · read-only, no persistence · admin-gated |
| **Post-Ex** | Self-contained privesc enum (Linux GTFOBins + Windows) · loot harvest · BloodHound AD collection |
| **Lateral** | SSH/SMB/PsExec lateral movement paths |
| **Pivot** | Tunnel through an authorized SSH foothold to connect-scan subnets your host cannot route to · double-pivot chaining · read-only |
| **Knowledge** | Cross-engagement knowledge graph |
| **Tickets** | Jira / Linear sync status |
| **Benchmark** | DVWA precision/recall numbers |
| **Methodology** | Live coverage vs OWASP WSTG · NIST 800-115 · PTES + Cyber Essentials · ISO 27001 · PCI DSS · CIS v8 · NIST CSF · SOC 2 |
| **System Health** | `doctor` in the browser: tools / keys / module status + install hints |
| **Bin** | Recycle Bin for deleted scans and engagements · review · restore · permanently remove · auto-purge after the retention window |
| **Settings** | API keys & integrations: paste keys, masked state, how-to-get links |

</div>

<div align="center">
<table>
<tr>
<td align="center" width="50%"><img alt="Findings: triage table with severity, confidence, status and report download" src="docs/screenshots/findings_dashboard.png" /><br/><sub><b>Findings</b>: filter · triage · download report</sub></td>
<td align="center" width="50%"><img alt="Kill Chain: Lockheed Martin 7-phase coverage with chained attack path" src="docs/screenshots/kill_chain_dashboard.png" /><br/><sub><b>Kill Chain</b>: phase coverage · chained attack path</sub></td>
</tr>
<tr>
<td align="center" width="50%"><img alt="Scans page: guided scan launcher with authorization gate + CLI reference" src="docs/screenshots/scanning_dashboard.png" /><br/><sub><b>Scans</b>: guided launcher · authorization gate</sub></td>
<td align="center" width="50%"><img alt="Reports: client-ready PDF/HTML and 10 export formats incl. bug-bounty submission + CycloneDX SBOM" src="docs/screenshots/reports_dashboard.png" /><br/><sub><b>Reports</b>: client-ready PDF/HTML · 10 export formats</sub></td>
</tr>
</table>
</div>

> **First login:** ships with `admin/admin` and **forces a password change** on first sign-in. Set `HEAVEN_ADMIN_PASSWORD` (and optionally `HEAVEN_ADMIN_USERNAME`) beforehand to skip the prompt. A password changed in the Web UI is **persisted to `.env`**, so it survives a server restart (`.env` is the source of truth that `heaven serve` re-reads on boot). JWTs are held in memory only, never `localStorage`.

---

<a id="api"></a>
## 🌐 REST API

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:7400B8,50:00D2FF,100:B8FF00"/>
</p>

113 RBAC-protected routes on port 8443. Interactive docs at `/docs`.

```bash
# Health (no auth)
curl http://localhost:8443/api/health

# Login → JWT
curl -X POST http://localhost:8443/api/auth/login \
     -H "Content-Type: application/json" \
     -d '{"username":"admin","password":"your-password"}'

# Use the token
curl http://localhost:8443/api/engagement/findings \
     -H "Authorization: Bearer <token>"
```

<div align="center">

| Endpoint | Permission | Purpose |
|---|---|---|
| `POST /api/scans` · `GET /api/scans` | `scan.create` / `scan.view` | Launch / list scans |
| `GET /api/engagement/findings` | `vuln.view` | Findings (filterable) |
| `GET /api/engagement/findings/{id}/evidence` | `vuln.view` | Full evidence package |
| `POST /api/findings/{id}/prove` | `vuln.validate` | Verified exploitation proof |
| `POST /api/autonomous/run` | `scan.create` | Iterative LLM pen-test loop |
| `GET /api/scans/{id}/diff?baseline=…` | `scan.view` | Differential scan |
| `POST /api/sast/scan` | `scan.create` | Semgrep SAST |
| `POST /api/sca` | `vuln.validate` | Dependency audit vs. OSV.dev |
| `POST /api/cloud/storage` | `vuln.validate` | Credential-free public bucket-exposure scan |
| `POST /api/cve/lookup` | `vuln.view` | Dynamic live CVE lookup (NVD + CIRCL) for products not in the local DB |
| `POST /api/lateral/run` · `/api/postex/{module}/run` | admin | Lateral / post-ex modules (`enum`, `win-enum`, `loot`, `full`, …) |
| `GET /api/report/export?format=…` | `report.view` | **Download report** (10 formats, incl. `format=bugbounty&platform=…`) |
| `POST /api/auth/change-password` | session | Change password |
| `GET` · `POST /api/settings` | `config.modify` | **API keys & integrations** (secrets masked) |
| `GET /api/engagement/top-findings` | `vuln.view` | **"Fix this first"**: highest-risk findings + remediation |
| `GET /api/engagement/leads` · `PUT …/leads/{id}/status` | `vuln.view` / `vuln.update` | **Honest leads**: sub-threshold substantiated signals · promote / dismiss (promoting never mints a finding) |
| `GET /api/system/health` | `scan.view` | System health (tools / keys / modules): web `doctor` |
| `POST /api/demo/seed` · `/api/demo/scan` | `scan.create` | Load sample data · run an animated demo scan |
| `GET /api/ws/logs` · `/api/ws/scan/{id}` | token (query) | WebSocket live streams |

</div>

---

<a id="reports"></a>
## 📄 Reports & Export

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF36AB,50:FF6E00,100:B8FF00"/>
</p>

Generate from the **CLI** or the **web UI** (Findings → *Download report*, or the **Reports** page). Identical output, ten formats:

<div align="center">

| Format | Use Case |
|---|---|
| **PDF** | Client / executive deliverable (requires `reportlab`) |
| **HTML** | Self-contained · compliance-mapped (OWASP Top 10:2025 / NIST CSF) |
| **Markdown** | Wiki / Git |
| **CSV** | Spreadsheet / bulk triage |
| **JSON** | Automation / re-import |
| **SARIF** | GitHub code scanning |
| **JUnit XML** | CI build gate (fails the build on `--fail-on <severity>`) |
| **Burp XML** | Import into Burp Suite |
| **proxy-JSONL** | Replay via mitmproxy / Caido |
| **Bug-bounty submission** | Per-finding H1 / Bugcrowd / Intigriti report: CVSS 3.1 + 4.0, CWE/OWASP, curl + raw request, OAST callback proof, honest Confirmed/Potential (`--platform`) |

</div>

```bash
heaven export -o report.sarif --format sarif
heaven export -o submission.md --format bugbounty --platform hackerone
heaven report --framework OWASP_TOP10 -o compliance.html
heaven report --framework NIST_CSF    -o nist.html
```

The PDF and HTML client deliverables also carry a **Combined Risk & Attack Paths** section: findings that combine into a materially worse issue, the end-to-end attack-path narrative, and the single "break the chain" fixes that collapse the most paths.

Every finding carries a defensible **evidence package**: request/response, copy-pasteable curl repro, detection rationale, remediation, and CWE/OWASP/MITRE references sourced from the built-in vulnerability knowledge base.

Report footers and the **"Generated"** timestamp render in the operator's own timezone: a report produced in India reads **IST**, one in the UK reads **GMT/BST**, automatically, with no configuration. Pin an explicit zone for a client abroad with `HEAVEN_REPORT_TZ=Asia/Kolkata` (any IANA name), or `HEAVEN_REPORT_TZ=UTC` to keep UTC footers. Stored timestamps stay UTC regardless. The web UI clock follows the viewer's own browser zone.

---

<a id="integrations"></a>
## 🔌 Integrations

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:00D2FF,50:7400B8,100:FF36AB"/>
</p>

<div align="center">

| Tool | How |
|---|---|
| **Nuclei** | Auto-run when on `PATH` · `nuclei -update-templates` |
| **sqlmap** | Auto-runs on confirmed SQLi candidates |
| **searchsploit / Exploit-DB** | CVE → PoC · product/version → PoC lookup |
| **Shodan** | `export SHODAN_API_KEY=…` → merged into recon |
| **Jira / Linear** | `HEAVEN_JIRA_*` / `HEAVEN_LINEAR_*` env → `heaven tickets` |
| **Splunk / Elastic** | SIEM forwarding via `HEAVEN_SPLUNK_HEC_*` / `HEAVEN_ELASTIC_*` |

</div>

---

<a id="risk-scoring"></a>
## 📊 Risk Scoring (ML)

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:B8FF00,50:FF6E00,100:7400B8"/>
</p>

HEAVEN scores every finding with **CVSS v4.0**, the current standard, and shows its **CVSS v3.1** score alongside (the calibrated score that drives the severity band). Published CVE scores come straight from NVD / OSV, preferring v4.0 when the advisory carries it; for a finding with no published score HEAVEN predicts a base score with a **hybrid model**: a 13-feature `ExtraTreesRegressor` (5-fold CV **R²=0.99** on 304,430 real NVD CVEs, temporal holdout on the unseen newest year **R²=0.97**) when the finding carries CVSS metrics, and a TF-IDF text model (`TfidfVectorizer` word 1-3 grams + `Ridge`) trained on the real-finding population of the dataset (**304,356 CVEs with a non-zero CVSS score**) that reads the finding's own vulnerability type and description when it does not. The vector model reverse-engineers the CVSS calculator, so a large, dense sample of real CVEs recovers the base-score formula almost exactly. The client-facing badge is still the exact formula, and this model only orders findings. This text model is a ranking aid for scoreless findings and never sets the badge, so the metrics that match its job are how well it **orders** findings by true severity (Spearman **ρ=0.81**) and whether it lands the right severity band (**99% within one level**, 73% exact), both measured on the population HEAVEN actually routes to it (findings carrying a real vuln-type signal). Exact-score cross-validation is **R²=0.65**, MAE **0.68** (R² is a harsh lens here, since the same vuln class spans a wide score range in the NVD data, and it can only be pushed higher by leaking the CVSS formula's own sub-scores). The ordering even holds on CVEs from a year the model never trained on (temporal holdout: ρ=0.70, 98% within one band). The severity a report shows is always reconciled to the exact CVSS-vector computation; the text model is a secondary ranking signal pinned to that authoritative severity, never the badge. HEAVEN then layers on:

- **EPSS** exploit-probability and **CISA KEV** membership
- An **asset-criticality** multiplier (`scope add --criticality crown_jewel`)
- Empirical **Bayesian priors** learned from your past engagements (`heaven train-priors`)

The models (~6 MB vector + ~2 MB description) aren't bundled in the wheel or git, so fetch them once (SHA-256 verified) with **`heaven download-model`**, or train your own with `heaven train-model`. Without them, CVSS gracefully falls back to each finding's own base score. Model provenance and caveats are documented in [`data/models/NVD_model.MODEL_CARD.md`](data/models/NVD_model.MODEL_CARD.md).

---

<a id="security"></a>
## 🔒 Security Controls

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF36AB,50:7400B8,100:00D2FF"/>
</p>

<div align="center">

| Control | Implementation |
|---|---|
| **JWT RBAC** | `admin` / `operator` / `viewer` / `auditor` roles · brute-force lockout with exponential backoff |
| **Default-credential protection** | `admin/admin` seed forces password change on first login · `self-audit` flags it as critical until changed |
| **AES-256-GCM vault** | All stored secrets encrypted at rest |
| **Owner-only on disk** | Engagement databases, `.env`, and the `data/` tree are created with restrictive permissions (0600 files · 0700 dirs) so other local users on a shared host can't read captured secrets |
| **HMAC-signed audit log** | Append-only · every operator action recorded |
| **LLM credential redaction** | Operator credentials scrubbed before any prompt reaches a third-party LLM endpoint |
| **Authorization gate** | Destructive actions refuse to run without `--i-have-authorization` |
| **Self-audit** | `heaven self-audit` scores your own installation and surfaces misconfigurations |

</div>

---

<a id="structure"></a>
## 📁 Project Structure

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:7400B8,50:B8FF00,100:FF6E00"/>
</p>

```
heaven/                   ← Python package (254 modules)
├── recon/                network · web · DNS · cloud · containers/K8s · AD · IoT · Git · email
├── vulnscan/             injection · IDOR · API · misconfig (CORS/JWT/cookies) · OOB SSRF/XXE · OAST collaborator · SSL · Nuclei · exploit-proof · exploitdb · SAST · FP-suppress
├── postex/               privesc enum engines - Linux (GTFOBins) + Windows (services/privileges/AIE) · loot harvester · session/kill-chain · BloodHound · lateral movement · credential reuse
├── ai/                   LLM gateway · recon agent · attack-chain planner · FP review · knowledge graph
├── ml/                   CVSS model · feature engine · Bayesian priors · training pipeline
├── mitre/                ATT&CK mapping · kill chain · TAXII threat-intel
├── devsecops/            PDF/compliance reports · vuln KB · SBOM · diff · alerting · ticketing
├── db/                   PostgreSQL (async ORM, 29-table schema) + SQLite fallback
├── security/             JWT RBAC · AES-256-GCM vault · HMAC audit log
├── api/                  FastAPI server + WebSocket (113 routes)
└── cli/                  Click CLI - one module per command group (71 commands)

heaven-ui/                React + Vite web console (33 pages)
tests/                    4165 pytest tests + native & DVWA benchmark suites
docs/                     QUICKSTART · methodology (OWASP/NIST/PTES + CE/ISO27001/PCI/CIS/CSF/SOC2)
data/models/              NVD_model.pkl · MODEL_CARD.md
scripts/                  install.sh · uninstall.sh · install.ps1 · uninstall.ps1 (Windows)
```

---

<a id="development"></a>
## 🛠️ Development

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:00D2FF,50:FF36AB,100:7400B8"/>
</p>

```bash
pip install -e ".[dev]"
ruff check heaven/ tests/      # lint
mypy heaven/                   # type-check
pytest tests/                  # full suite, ~3.5 min (4165 tests)
heaven self-audit              # security self-check
```

**CI pipeline** (every push to `main`):

1. `ruff` lint
2. `mypy` type-check
3. `pytest` matrix (Python 3.11 / 3.12)
4. `pip-audit` dependency CVE scan
5. `bandit` SAST
6. `heaven self-audit`
7. Docker image build + smoke-test

See [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

---

<a id="docs"></a>
## 📚 Documentation

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF6E00,50:B8FF00,100:FF36AB"/>
</p>

<div align="center">

| Document | Purpose |
|---|---|
| [`docs/QUICKSTART.md`](docs/QUICKSTART.md) | 5-minute end-to-end walkthrough |
| [`docs/LOCAL_AI.md`](docs/LOCAL_AI.md) | Run the AI loop locally: no API key, no rate limits, private |
| [`docs/FAQ.md`](docs/FAQ.md) | FAQ & troubleshooting: common fixes |
| [`docs/BENCHMARK_HOWTO.md`](docs/BENCHMARK_HOWTO.md) | Reproduce DVWA precision/recall numbers |
| [`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md) | Benchmark scorecards: live DVWA / Metasploitable2 / API tiers |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Head-to-head vs Burp Suite / ZAP / Nessus / sqlmap |
| [`docs/methodology/`](docs/methodology/) | Live coverage maps: OWASP WSTG · NIST 800-115 · PTES · Cyber Essentials (+Plus) · ISO 27001 · PCI DSS · CIS v8.1 · NIST CSF 2.0 · SOC 2 |
| [`CHANGELOG.md`](CHANGELOG.md) | Full version history |
| [`SECURITY.md`](SECURITY.md) | Responsible disclosure policy |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | How to contribute |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Community conduct |
| [`SUPPORT.md`](SUPPORT.md) | Where to get help and how to route a request |

</div>

---

<a id="legal"></a>
## ⚠️ Legal & Disclaimer

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=rect&height=4&color=0:FF36AB,50:FF6E00,100:FF36AB"/>
</p>

> **HEAVEN is intended for authorized security testing and education only.**
>
> Running it against systems you do not own or lack **explicit written permission** to test is illegal in most jurisdictions and may carry criminal penalties.

- Every destructive action requires the `--i-have-authorization` flag.
- All scan activity is logged to an HMAC-signed, append-only audit trail.
- The authors accept **no liability** for misuse or damage.

By using HEAVEN you agree you are solely responsible for ensuring you have proper authorization before running any scan. Licensed under [MIT](LICENSE).

---

<p align="center">
<img src="https://capsule-render.vercel.app/api?type=waving&height=200&color=0:05070F,20:0A0210,40:150020,60:550080,80:FF36AB,100:05070F&section=footer&text=Made%20with%20%F0%9F%94%90%20by%20Nisarg%20Chasmawala%20(HEAVEN)&fontSize=22&fontAlignY=65&fontColor=FF36AB&animation=twinkling"/>
</p>

<p align="center">
<strong>4165 tests · 254 modules · 71 CLI commands · 113 API routes · 33 UI pages · PostgreSQL + SQLite · MIT</strong>
</p>

<p align="center">
<a href="https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/stargazers"><img src="https://img.shields.io/github/stars/nishu2402/HEAVEN-Autonomous-Penetration-Testing?style=social&v=1" alt="Stars"/></a>
<a href="https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/network/members"><img src="https://img.shields.io/github/forks/nishu2402/HEAVEN-Autonomous-Penetration-Testing?style=social&v=1" alt="Forks"/></a>
<a href="https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing/watchers"><img src="https://img.shields.io/github/watchers/nishu2402/HEAVEN-Autonomous-Penetration-Testing?style=social&v=1" alt="Watchers"/></a>
</p>
