# Air-gapped / offline install

HEAVEN runs fully on a machine with no internet. You stage a complete package on
a connected build host, carry it to the air-gapped box, and install it there with
zero network. Offline mode is an **option**, not a different build: the same
HEAVEN runs online by default and goes air-gapped only when you ask it to, so you
keep both.

There are two ways to deliver it:

1. a **native bundle** per operating system (Linux x86_64, Linux arm64, macOS
   Apple Silicon, Windows x86_64), and
2. a **Linux Docker image** saved as a loadable tarball.

Both carry everything HEAVEN needs: a portable Python runtime (so the target needs
no system Python), the Python packages, the built web UI, the CVSS model, the
scanner toolchain (nuclei, ffuf, sqlmap, searchsploit, semgrep), the Playwright
browser and the SecLists wordlists. The native bundle optionally carries the Ollama
runtime (and even a model) for the AI layers.

## What the target needs (almost nothing)

The bundle ships its own portable Python, so the air-gapped target needs **nothing
pre-installed** to run HEAVEN: not even Python, and no Node or pip downloads.
Extract the bundle and run the installer. This is the "download from GitHub, carry
it over on a USB stick, run it on a machine that has never seen the internet" path,
and it works end to end.

Two things sit outside that, and only for the optional AI layers or a fuller scan:

- **A local model for Ollama.** HEAVEN's AI layers (finding review, the chatbot,
  attack planning) run on a local Ollama model in offline mode. The Ollama
  **runtime** is bundled on macOS by default, and is a one-flag add on Linux and
  Windows (`--with-ollama`, where it is ~1.6 GB because it carries the GPU stacks).
  The model **weights** are large and owned by Ollama, so you either pull one once
  while online (it then lives in Ollama's store and travels with the box) or bundle
  your local model store at build time with `--with-ollama-model`. HEAVEN runs
  fully without any of this; the AI features just stay off and every scan falls
  back to its deterministic engine.

- **nmap** (optional), from your operating system's own offline package media. With
  it you get full port and service detection; without it HEAVEN uses its built-in
  TCP connect scanner. `heaven doctor` tells you which is active.

## The `HEAVEN_OFFLINE` switch

Everything hinges on one environment variable:

```bash
export HEAVEN_OFFLINE=1
```

When it is set, HEAVEN attempts no outbound network at all. Every external lookup
is skipped instantly instead of waiting on a timeout:

- vulnerability enrichment: NVD, OSV, EPSS, the live CVE feed, endoflife.date, the
  ExploitDB CSV mirror and the dependency-confusion registry probe;
- threat intel: MITRE TAXII, CISA KEV, Shodan (the bundled MITRE dataset and KEV
  snapshot keep working);
- cloud and identity: public cloud bucket enumeration, the AWS / GCP / Azure IAM
  audits (an AWS audit against a **local** LocalStack endpoint still runs), and
  Azure AD / M365 tenant recon;
- egress / OPSEC: the public-IP confirmation echo;
- maintenance: the self-update check, the NVD model re-training fetch and the
  on-demand Playwright browser download.

The AI layer is pinned to your local Ollama, and a cloud provider is never
contacted even if a key is in the environment. Anything target-directed still runs
(HEAVEN scans the authorized target you point it at, local or not), so scanning,
scoring, reporting and the web UI all work from the bundled CVSS model, the MITRE
offline dataset and the CISA KEV snapshot.

The installers below set `HEAVEN_OFFLINE=1` for you. If you installed HEAVEN
normally and only want to run one session air-gapped, set the variable yourself:

```bash
HEAVEN_OFFLINE=1 heaven scan -u http://10.0.0.5 --i-have-authorization
```

Confirm the posture any time with `heaven doctor`: the top line reports whether
offline mode is on and whether the model, UI, wordlists, browser and Ollama are
present.

## Setting up local AI (Ollama), the easy way

HEAVEN's AI layers (finding review, the chatbot, attack planning) run on a local
Ollama model in offline mode, so nothing leaves the box and there are no API keys
or rate limits. HEAVEN makes this as hands-off as it can.

The Ollama **runtime** is bundled on macOS by default (and with `--with-ollama` on
Linux/Windows), so on those bundles you do not install Ollama at all. Only the
**model weights** need a one-time online step, because model downloads cannot
happen air-gapped.

**One-time, while a machine still has internet:**

1. Install Ollama only if your bundle did not include it (the MANIFEST's `ollama:`
   line says): `https://ollama.com/download`, or `brew install ollama`,
   `winget install Ollama.Ollama`, or `curl -fsSL https://ollama.com/install.sh | sh`.
2. Pull a model. The default is a fast, accurate 7B:
   ```bash
   ollama pull qwen2.5:7b
   ```
   On a lighter machine use `llama3.2:3b`; with a GPU or 32 GB+ RAM try
   `qwen2.5:14b`. The weights live in Ollama's own store and travel with the box.
   To fold the model straight into the bundle, build with
   `scripts/build_offline_bundle.sh --with-ollama-model` (it copies your local
   Ollama model store; this can be many GB, so it is off by default).

**On the air-gapped box, HEAVEN does the rest:**

- The offline installer uses the bundled Ollama runtime when present, clears the
  macOS quarantine / Windows Mark-of-the-Web on the vendored binaries so they run
  without prompts, and prints exactly what (if anything) is missing: not installed,
  installed-but-not-running, running-but-no-model, or ready.
- You do not need to run `ollama serve` yourself. The first time a scan needs the
  AI layer, HEAVEN starts the Ollama server automatically (set
  `HEAVEN_OLLAMA_AUTOSTART=0` to manage it yourself). A bundled model store is
  wired via `OLLAMA_MODELS`, so it is used the moment the server starts.
- `heaven ai setup` wires it in and runs a one-line live test. Offline it never
  tries to download: it adopts a model you already pulled, or tells you plainly to
  pull one while connected.
- `heaven doctor` shows the local-AI status and the exact next step if a piece is
  missing.

If your Ollama runs elsewhere, point HEAVEN at it:
`export HEAVEN_OLLAMA_HOST=http://<host>:11434`. Without Ollama, HEAVEN still runs
every scan; only the AI review, chatbot and attack planning stay off, each falling
back to the deterministic engine.

## Option 1: native bundle

### Build it (on a connected host of the same OS and architecture)

The bundle is per operating system, per CPU architecture and per Python version,
because Python wheels and the scanner binaries cannot be universal. Build it on a
machine that matches the target (or let CI build all four, see below). You need
Python 3.12, Node.js 22 and git on the build host.

```bash
# macOS / Linux
scripts/build_offline_bundle.sh
```

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File scripts\build_offline_bundle.ps1
```

The builder also stages a **portable CPython** (from the python-build-standalone
project) for the target platform, so the installed bundle carries its own Python
and the target needs none. Useful flags:

- `--with-ollama` / `--no-ollama`: include the Ollama runtime (default: on for
  macOS, off for Linux/Windows where it is ~1.6 GB). `--with-ollama-model` also
  copies your local Ollama model store so a model ships in the bundle.
- `--skip-browser`, `--skip-seclists`: leave out the Playwright browser or the
  SecLists corpus to shrink the bundle.

The result lands in `dist/heaven-offline-<os>-<arch>-py312/` with a `MANIFEST`
(which lists what was staged, including `python-runtime:` and `ollama:`) and
`SHA256SUMS`. Copy that directory (or a `.tar.gz` / `.zip` of it) onto the
air-gapped target.

### Install it (on the air-gapped target, no network)

```bash
# macOS / Linux
cd heaven-offline-<os>-<arch>-py312
./offline_install.sh
```

```powershell
# Windows
cd heaven-offline-windows-x86_64-py312
powershell -ExecutionPolicy Bypass -File offline_install.ps1
```

The installer builds a virtualenv from the **bundled portable Python** (falling
back to a system Python only if the bundle shipped without one) and the bundled
wheelhouse (`pip --no-index`, so it never reaches the network). It clears the macOS
quarantine / Windows Mark-of-the-Web on the vendored binaries, wires in the UI,
model, tools, Ollama, browser and wordlists, writes a `.env`, and creates a
`heaven` launcher that turns offline mode on and points at every bundled asset. It
finishes with `heaven --version` and `heaven doctor` as a smoke test. Run HEAVEN
through the launcher it created:

```bash
./heaven doctor                                   # confirm the offline posture
./heaven scan -u http://10.0.0.5 --i-have-authorization
./heaven serve                                    # web dashboard at http://127.0.0.1:8443
```

```powershell
.\heaven.cmd doctor
.\heaven.cmd serve
```

If your Ollama is not on `http://localhost:11434`, point HEAVEN at it:
`export HEAVEN_OLLAMA_HOST=http://<host>:11434`.

## Option 2: Linux Docker image

Build the image and save it as a tarball on a connected host:

```bash
scripts/build_offline_docker.sh
# -> dist/heaven-offline-docker-<arch>.tar.gz
```

Carry the tarball to the air-gapped host and load it:

```bash
gunzip -c heaven-offline-docker-<arch>.tar.gz | docker load

docker run --rm -p 8443:8443 \
  --add-host=host.docker.internal:host-gateway \
  -e HEAVEN_OLLAMA_HOST=http://host.docker.internal:11434 \
  heaven-offline:<arch>
```

`HEAVEN_OFFLINE=1` is baked into the image. The `--add-host` flag lets the
container reach the Ollama running on the host. The web UI and API come up on
`http://localhost:8443`.

For a fully self-contained image that carries its own Ollama runtime (no host
Ollama), build with `scripts/build_offline_docker.sh --with-ollama` (it adds the
~1.6 GB Linux runtime). At run time, point HEAVEN at the in-container server and
mount a model store:

```bash
docker run --rm -p 8443:8443 \
  -e HEAVEN_OLLAMA_HOST=http://127.0.0.1:11434 \
  -v "$HOME/.ollama:/home/heaven/.ollama" \
  heaven-offline:<arch>
```

## Per-OS notes (stated honestly)

- **semgrep** has no supported native-Windows build, so the Windows bundle leaves
  it out and HEAVEN uses its in-house SAST engine. Linux and macOS bundles include
  it.
- **searchsploit** is a bash tool, so the Windows bundle leaves it out and HEAVEN
  uses its live CVE and exploit mapping. Linux and macOS bundles include it.
- **nmap** is not bundled on any platform (there is no clean portable build).
  Install it from your operating system's offline package media for full scans;
  otherwise HEAVEN's TCP connect scanner is the fallback.
- The **Playwright browser** is bundled and wired in through
  `PLAYWRIGHT_BROWSERS_PATH`, so the headless-browser XSS proof and the
  JS-rendered crawl work offline.

## Building all platforms in CI

The `offline-bundle.yml` workflow builds every native bundle (Linux x86_64 and
arm64, macOS arm64, Windows x86_64) and both Linux Docker tarballs on a version
tag, runs the offline installer against each as a smoke test, and attaches the
finished packages to that version's GitHub Release. Trigger it with a `v*` tag
(alongside the normal release) or run it manually from the Actions tab for a dry
run that uploads the bundles as workflow artifacts.
