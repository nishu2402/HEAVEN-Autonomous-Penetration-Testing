<#
.SYNOPSIS
  HEAVEN offline installer (Windows x86_64) -- runs with ZERO network.

.DESCRIPTION
  Installs HEAVEN from the pre-staged bundle produced by build_offline_bundle.ps1
  on an air-gapped Windows host: a venv from the local wheelhouse, the web UI, the
  CVSS model, the Windows scanner binaries, the Playwright browser and SecLists,
  then writes a .env and a heaven launcher (heaven.cmd / heaven.ps1) that turns
  offline mode on and wires every bundled asset in. Finishes with a smoke test.

  Never touches the network: pip runs --no-index and nothing is downloaded.

  Prerequisites on the target: NONE for the core tool. The bundle ships its own
  portable Python, so the target needs nothing pre-installed (not even Python).
  For the optional AI layers: a bundled Ollama runtime (the MANIFEST says if it is
  present) or one installed on the target, plus a model pulled once WHILE ONLINE
  (or bundled with -WithOllamaModel). nmap from nmap.org is optional (TCP connect
  fallback otherwise). semgrep and searchsploit are not available on Windows;
  HEAVEN uses its in-house SAST and live CVE/exploit mapping instead.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File offline_install.ps1
#>
param(
  [string]$Venv = "",
  [switch]$NoSeclists,
  [switch]$NoSmoke
)
$ErrorActionPreference = "Stop"
$Bundle = $PSScriptRoot
if (-not $Venv) { $Venv = Join-Path $Bundle "venv" }

function Log  ($m) { Write-Host "[install] $m" -ForegroundColor Cyan }
function Warn ($m) { Write-Host "[install] WARN: $m" -ForegroundColor Yellow }
function Die  ($m) { Write-Host "[install] ERROR: $m" -ForegroundColor Red; exit 1 }

if (-not (Test-Path (Join-Path $Bundle "wheelhouse"))) { Die "no wheelhouse\ next to this script: run from inside the extracted bundle" }

# Files delivered by download or USB carry a Mark-of-the-Web zone tag that
# SmartScreen uses to warn on the vendored binaries. Clear it across the bundle so
# they run without prompts. Best effort, no network.
Get-ChildItem -Recurse -File $Bundle -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue

# Never let pip reach the network, not even for its own version self-check.
$env:PIP_DISABLE_PIP_VERSION_CHECK = "1"; $env:PIP_NO_INPUT = "1"

# Prefer the bundled portable Python so the target needs NO system Python. Fall
# back to a system Python only when this bundle shipped without one.
$bundledPy = Join-Path $Bundle "python\python.exe"
if (Test-Path $bundledPy) {
  $PYEXE = $bundledPy; $PYARGS = @()
  Log "using the bundled portable Python ($(& $PYEXE -V 2>&1)); no system Python required"
} elseif (Get-Command "py" -ErrorAction SilentlyContinue) {
  $PYEXE = "py"; $PYARGS = @("-3.12")
  Log "using system $(& cmd /c "py -3.12 -V" 2>&1) (this bundle shipped without a portable Python)"
} elseif (Get-Command "python" -ErrorAction SilentlyContinue) {
  $PYEXE = "python"; $PYARGS = @()
  Log "using system $(& python -V 2>&1) (this bundle shipped without a portable Python)"
} else {
  Die "this bundle shipped no portable Python and none is on PATH; rebuild it on a connected host (it stages a portable Python), or install Python 3.12"
}

# ── 1. venv + offline pip install ─────────────────────────────────────────────
Log "1/6 creating venv at $Venv"
& $PYEXE @PYARGS -m venv $Venv
$VPIP = Join-Path $Venv "Scripts\pip.exe"
$VHEAVEN = Join-Path $Venv "Scripts\heaven.exe"
& $VPIP install --no-index --find-links "$Bundle\wheelhouse" --upgrade pip setuptools wheel 2>$null
Log "2/6 installing HEAVEN + all extras from the local wheelhouse (no network)"
& $VPIP install --no-index --find-links "$Bundle\wheelhouse" "heaven-pentest[all]"
if ($LASTEXITCODE -ne 0) { Die "offline pip install failed (wheelhouse incomplete for this Python?)" }
& $VPIP install --no-index --find-links "$Bundle\wheelhouse" sqlmap 2>$null

# ── 2. wire bundled assets (only those present) ───────────────────────────────
Log "3/6 wiring bundled assets"
$envlines = @("HEAVEN_OFFLINE=1","HEAVEN_LLM_PROVIDER=ollama")

if (Test-Path (Join-Path $Bundle "heaven-ui-dist\index.html")) { $envlines += "HEAVEN_UI_DIST=$Bundle\heaven-ui-dist" }
else { Warn "no web UI in the bundle; the API serves a placeholder at '/'" }

if (Test-Path (Join-Path $Bundle "models\NVD_model.pkl")) { $envlines += "HEAVEN_MODEL_PATH=$Bundle\models\NVD_model.pkl" }
else { Warn "no CVSS model in the bundle; CVSS falls back to each finding's base score" }

if ((Test-Path (Join-Path $Bundle "tools")) -and (Get-ChildItem (Join-Path $Bundle "tools") -ErrorAction SilentlyContinue)) {
  $envlines += "HEAVEN_TOOLS_DIR=$Bundle\tools"
}
if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) { Warn "nmap not on PATH; install from nmap.org for full scans (TCP connect fallback otherwise)" }

# A bundled Ollama model store (opt-in at build) means the first AI call has a
# model with zero network: point Ollama at it so `ollama serve` finds it.
if ((Test-Path (Join-Path $Bundle "ollama-models")) -and (Get-ChildItem (Join-Path $Bundle "ollama-models") -ErrorAction SilentlyContinue)) {
  $envlines += "OLLAMA_MODELS=$Bundle\ollama-models"
}

if (Test-Path (Join-Path $Bundle "ms-playwright")) { $envlines += "PLAYWRIGHT_BROWSERS_PATH=$Bundle\ms-playwright" }
else { Warn "no Playwright browser in the bundle; the headless-browser XSS proof is unavailable" }

if (-not $NoSeclists -and (Test-Path (Join-Path $Bundle "seclists\Discovery"))) {
  $dest = Join-Path $env:USERPROFILE ".seclists"
  if (-not (Test-Path (Join-Path $dest "Discovery"))) {
    New-Item -ItemType Directory -Force $dest | Out-Null
    Copy-Item -Recurse -Force (Join-Path $Bundle "seclists\*") $dest
    Log "    SecLists installed to $dest"
  } else { Log "    SecLists already present at $dest; leaving it" }
}

# ── 3. .env + launcher (heaven.cmd / heaven.ps1) ──────────────────────────────
Log "4/6 writing .env and the heaven launchers"
Set-Content -Path (Join-Path $Bundle ".env") -Value $envlines

$cmdLines = @("@echo off","REM HEAVEN offline launcher: set air-gap env then run the venv CLI.")
foreach ($l in $envlines) { $k,$v = $l -split '=',2; $cmdLines += "set `"$k=$v`"" }
$cmdLines += "`"$VHEAVEN`" %*"
Set-Content -Path (Join-Path $Bundle "heaven.cmd") -Value $cmdLines

$ps1Lines = @("# HEAVEN offline launcher (PowerShell).")
foreach ($l in $envlines) { $k,$v = $l -split '=',2; $ps1Lines += "`$env:$k = '$v'" }
$ps1Lines += "& '$VHEAVEN' @args"
Set-Content -Path (Join-Path $Bundle "heaven.ps1") -Value $ps1Lines

# ── 4. local AI runtime (Ollama) readiness, honest + actionable ───────────────
# Ollama + model weights are a prerequisite, never bundled. Reuse HEAVEN's own
# tested local_status() so this never drifts from `heaven doctor`. Non-fatal.
Log "5/6 checking the local AI runtime (Ollama)"
if (Test-Path (Join-Path $Bundle "tools\ollama.cmd")) { Log "    using the bundled Ollama runtime (tools\ollama.cmd)" }
$VPY = Join-Path $Venv "Scripts\python.exe"
$aiPy = @'
try:
    from heaven.ai import local_llm as l
    s = l.local_status()
    if not s["installed"]:
        print("WARN|Ollama is not installed and this bundle did not include it. HEAVEN runs fully without it (AI review and chat stay off). To add local AI, rebuild with -WithOllama, or install Ollama and pull a model WHILE ONLINE.")
    elif not s["reachable"]:
        print("INFO|Ollama is installed but not running. HEAVEN starts it automatically on the first AI call (or run: ollama serve).")
    elif not s["models"]:
        print("WARN|Ollama is running but no model is pulled. Pull one WHILE ONLINE (e.g. ollama pull %s); it then works offline. AI review/chat stays off until then." % l.DEFAULT_OLLAMA_MODEL)
    else:
        print("OK|Ollama ready with models: %s" % ", ".join(s["models"]))
except Exception as e:
    print("SKIP|could not determine Ollama status (%s); run heaven doctor." % e)
'@
# Run the probe with the tools dir on PATH (so the bundled ollama shim resolves)
# and OLLAMA_MODELS pointed at any bundled store, exactly as the launcher will.
$oldPath = $env:PATH; $oldModels = $env:OLLAMA_MODELS
$env:PATH = "$Bundle\tools;$env:PATH"
if (Test-Path (Join-Path $Bundle "ollama-models")) { $env:OLLAMA_MODELS = "$Bundle\ollama-models" }
$aiLine = ($aiPy | & $VPY - 2>$null)
$env:PATH = $oldPath; $env:OLLAMA_MODELS = $oldModels
if ($aiLine) {
  $kind, $msg = "$aiLine" -split '\|', 2
  switch ($kind) {
    "WARN"  { Warn "$msg" }
    default { Log  "    $msg" }
  }
}
if ((Test-Path (Join-Path $Bundle "ollama-models")) -and (Get-ChildItem (Join-Path $Bundle "ollama-models") -ErrorAction SilentlyContinue)) {
  Log "    a local model store is bundled (OLLAMA_MODELS); it is used the moment Ollama starts"
}

# ── 5. smoke test ──────────────────────────────────────────────────────────────
if (-not $NoSmoke) {
  Log "6/6 smoke test"
  & (Join-Path $Bundle "heaven.cmd") --version
  & (Join-Path $Bundle "heaven.cmd") doctor
} else { Log "6/6 smoke test skipped (-NoSmoke)" }

Write-Host ""
Write-Host "[install] HEAVEN is installed, offline. Run it with the launcher:" -ForegroundColor Green
Write-Host "    $Bundle\heaven.cmd scan -u http://TARGET --i-have-authorization"
Write-Host "    $Bundle\heaven.cmd serve     # web dashboard at http://127.0.0.1:8443"
Write-Host "    $Bundle\heaven.cmd doctor    # confirm the offline posture"
Write-Host "  Point HEAVEN_OLLAMA_HOST at your Ollama if not on http://localhost:11434."
