<#
.SYNOPSIS
  HEAVEN offline bundle builder (Windows x86_64).

.DESCRIPTION
  Runs on an internet-connected Windows build host (or windows-latest in CI) and
  stages everything HEAVEN needs to install and run with ZERO network on an
  air-gapped Windows box: Python wheels, the built web UI, the CVSS model, the
  Windows scanner binaries, the Playwright browser and SecLists. The matching
  target installer is offline_install.ps1 (copied into the bundle).

  A portable Python runtime is bundled too, so the air-gapped target needs NOTHING
  pre-installed, not even Python.

  Honest Windows degradations (no pretending):
    * semgrep has no supported native-Windows wheel -> NOT bundled; HEAVEN uses
      its in-house SAST engine.
    * searchsploit is a bash tool -> NOT bundled; HEAVEN uses its live CVE/exploit
      mapping instead.
    * nmap is not bundled; install it from nmap.org on the target for full
      port/service detection (TCP connect fallback otherwise).
    * The Ollama runtime is ~1.6 GB on Windows (it carries the GPU stacks), so it
      is OPT-IN here: pass -WithOllama to bundle it. Either way a model is pulled
      once while online, or bundled with -WithOllamaModel. HEAVEN runs fully
      without it; only the AI layers stay off.

.PARAMETER Out
  Output directory. Default: dist\heaven-offline-windows-x86_64-py312

.PARAMETER WithOllama
  Bundle the Ollama runtime (~1.6 GB on Windows). Off by default.

.PARAMETER WithOllamaModel
  Also copy your local Ollama model store (can be many GB). Implies -WithOllama.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\build_offline_bundle.ps1
#>
param(
  [string]$Out = "",
  [switch]$SkipBrowser,
  [switch]$SkipSeclists,
  [switch]$WithOllama,
  [switch]$NoOllama,
  [switch]$WithOllamaModel
)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

function Log  ($m) { Write-Host "[bundle] $m" -ForegroundColor Cyan }
function Warn ($m) { Write-Host "[bundle] WARN: $m" -ForegroundColor Yellow }
function Die  ($m) { Write-Host "[bundle] ERROR: $m" -ForegroundColor Red; exit 1 }

# Ollama runtime is opt-in on Windows (its runtime is ~1.6 GB). Resolve from the
# flags or HEAVEN_BUNDLE_OLLAMA / HEAVEN_BUNDLE_OLLAMA_MODEL.
$bundleOllama = $false
if ($env:HEAVEN_BUNDLE_OLLAMA -match '^(1|true|yes|on)$') { $bundleOllama = $true }
if ($WithOllama) { $bundleOllama = $true }
if ($NoOllama)   { $bundleOllama = $false }
$bundleOllamaModel = $false
if ($env:HEAVEN_BUNDLE_OLLAMA_MODEL -match '^(1|true|yes|on)$') { $bundleOllamaModel = $true }
if ($WithOllamaModel) { $bundleOllama = $true; $bundleOllamaModel = $true }

# ── python (must be 3.12 for wheel compatibility) ─────────────────────────────
$PY = "python"
if (Get-Command "py" -ErrorAction SilentlyContinue) { $PY = "py -3.12" }
$pyver = (& cmd /c "$PY -c ""import sys;print('%d.%d'%sys.version_info[:2])""").Trim()
if ($pyver -ne "3.12") { Warn "building with Python $pyver, not 3.12; the target must run $pyver too" }

if (-not $Out) { $Out = Join-Path $RepoRoot ("dist\heaven-offline-windows-x86_64-py" + ($pyver -replace '\.','')) }
Log "building offline bundle for windows/x86_64 (Python $pyver)"
Log "output: $Out"
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
foreach ($d in "wheelhouse","heaven-ui-dist","models","tools","seclists") { New-Item -ItemType Directory -Force (Join-Path $Out $d) | Out-Null }

# ── 1. Python wheelhouse ──────────────────────────────────────────────────────
Log "1/8 building the Python wheelhouse -> wheelhouse\"
# pip wheel builds a COMPLETE wheelhouse (the heaven-pentest wheel + every dep)
# from the local project + [all] extras, which the target installs with --no-index.
& cmd /c "$PY -m pip wheel --wheel-dir ""$Out\wheelhouse"" pip setuptools wheel "".[all]"""
if ($LASTEXITCODE -ne 0) { Die "building the wheelhouse for heaven-pentest[all] failed (missing a build dep for windows/py$pyver?)" }
# sqlmap is pure-python; semgrep has no Windows wheel (skip it).
& cmd /c "$PY -m pip download --dest ""$Out\wheelhouse"" sqlmap" 2>$null
if ($LASTEXITCODE -ne 0) { Warn "sqlmap not fetched (HEAVEN uses its in-house SQLi engine)" }
Warn "semgrep skipped on Windows (no native wheel); HEAVEN uses its in-house SAST"

# ── 2. Web UI ─────────────────────────────────────────────────────────────────
Log "2/8 building the web UI -> heaven-ui-dist\"
if (Get-Command npm -ErrorAction SilentlyContinue) {
  Push-Location heaven-ui
  try { & npm ci --legacy-peer-deps } catch { & npm install --legacy-peer-deps }
  & npm run build
  Pop-Location
  if (Test-Path "heaven-ui\dist\index.html") { Copy-Item -Recurse -Force "heaven-ui\dist\*" (Join-Path $Out "heaven-ui-dist") }
  else { Warn "npm build produced no dist\index.html; UI will serve the built-in placeholder" }
} elseif (Test-Path "heaven-ui\dist\index.html") {
  Warn "npm not on PATH; shipping the prebuilt heaven-ui\dist from the repo"
  Copy-Item -Recurse -Force "heaven-ui\dist\*" (Join-Path $Out "heaven-ui-dist")
} else { Warn "npm not on PATH and no prebuilt heaven-ui\dist; the API serves a placeholder at '/'" }

# ── 3. CVSS model(s) ──────────────────────────────────────────────────────────
Log "3/8 staging the CVSS model(s) -> models\"
if (Test-Path "data\models\NVD_model.pkl") {
  Copy-Item "data\models\NVD_model.pkl" (Join-Path $Out "models")
  foreach ($e in "cvss_text_model.joblib","cvss_text_model.meta.json") {
    if (Test-Path "data\models\$e") { Copy-Item "data\models\$e" (Join-Path $Out "models") }
  }
} else { Warn "data\models\NVD_model.pkl absent; run 'heaven download-model' or 'heaven train-model' first" }

# ── 4. scanner toolchain (Windows binaries) ───────────────────────────────────
Log "4/8 fetching the scanner toolchain -> tools\"
$Tools = Join-Path $Out "tools"
function Latest-Tag ($repo, $fallback) {
  try {
    $r = Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri "https://github.com/$repo/releases/latest" -ErrorAction Stop
  } catch { $r = $_.Exception.Response }
  $loc = $null
  try { $loc = $r.Headers.Location } catch {}
  if ($loc) { return ($loc -split '/tag/')[-1] }
  return $fallback
}
# nuclei (nuclei_<ver>_windows_amd64.zip)
$nuTag = if ($env:NUCLEI_VERSION) { $env:NUCLEI_VERSION } else { Latest-Tag "projectdiscovery/nuclei" "v3.3.9" }
$nuVer = $nuTag.TrimStart('v')
try {
  Invoke-WebRequest -UseBasicParsing "https://github.com/projectdiscovery/nuclei/releases/download/$nuTag/nuclei_${nuVer}_windows_amd64.zip" -OutFile "$Tools\nuclei.zip"
  Expand-Archive -Force "$Tools\nuclei.zip" "$Tools\nuclei_tmp"
  Copy-Item "$Tools\nuclei_tmp\nuclei.exe" "$Tools\nuclei.exe"
  Remove-Item -Recurse -Force "$Tools\nuclei.zip","$Tools\nuclei_tmp"
  Log "    nuclei $nuVer staged"
} catch { Warn "could not fetch nuclei (HEAVEN's own detectors still run)" }
# ffuf (ffuf_<ver>_windows_amd64.zip)
$ffTag = if ($env:FFUF_VERSION) { $env:FFUF_VERSION } else { Latest-Tag "ffuf/ffuf" "v2.1.0" }
$ffVer = $ffTag.TrimStart('v')
try {
  Invoke-WebRequest -UseBasicParsing "https://github.com/ffuf/ffuf/releases/download/$ffTag/ffuf_${ffVer}_windows_amd64.zip" -OutFile "$Tools\ffuf.zip"
  Expand-Archive -Force "$Tools\ffuf.zip" "$Tools\ffuf_tmp"
  Copy-Item "$Tools\ffuf_tmp\ffuf.exe" "$Tools\ffuf.exe"
  Remove-Item -Recurse -Force "$Tools\ffuf.zip","$Tools\ffuf_tmp"
  Log "    ffuf $ffVer staged"
} catch { Warn "could not fetch ffuf (HEAVEN's own dir-fuzzer still runs)" }
Warn "searchsploit skipped on Windows (bash tool); HEAVEN uses its live CVE/exploit mapping"

# Ollama runtime (opt-in on Windows; ~1.6 GB). Extracted here, run via a tools\ollama.cmd
# shim that shutil.which('ollama') resolves (its sibling lib\ stays intact).
if ($bundleOllama) {
  Log "    fetching the Ollama runtime -> tools\ollama-runtime\"
  $olTag = if ($env:OLLAMA_VERSION) { $env:OLLAMA_VERSION } else { Latest-Tag "ollama/ollama" "v0.40.21" }
  $olRuntime = Join-Path $Tools "ollama-runtime"
  New-Item -ItemType Directory -Force $olRuntime | Out-Null
  try {
    Invoke-WebRequest -UseBasicParsing "https://github.com/ollama/ollama/releases/download/$olTag/ollama-windows-amd64.zip" -OutFile "$Tools\ollama.zip"
    Expand-Archive -Force "$Tools\ollama.zip" $olRuntime
    Remove-Item -Force "$Tools\ollama.zip"
    if (Test-Path (Join-Path $olRuntime "ollama.exe")) {
      Set-Content -Path (Join-Path $Tools "ollama.cmd") -Value "@echo off`r`n`"%~dp0ollama-runtime\ollama.exe`" %*"
      Log "    Ollama $($olTag.TrimStart('v')) runtime staged (tools\ollama.cmd)"
    } else { Warn "Ollama runtime extracted but ollama.exe not found; skipping"; Remove-Item -Recurse -Force $olRuntime -ErrorAction SilentlyContinue }
  } catch { Warn "could not fetch the Ollama runtime; install Ollama on the target instead" }
  if ($bundleOllamaModel) {
    $olSrc = if ($env:OLLAMA_MODELS) { $env:OLLAMA_MODELS } else { Join-Path $env:USERPROFILE ".ollama\models" }
    if (Test-Path $olSrc) {
      Log "    copying the local Ollama model store from $olSrc (may be large)"
      $dest = Join-Path $Out "ollama-models"; New-Item -ItemType Directory -Force $dest | Out-Null
      Copy-Item -Recurse -Force (Join-Path $olSrc "*") $dest
      Log "    Ollama model store staged -> ollama-models\"
    } else { Warn "-WithOllamaModel set but no model store at $olSrc (pull one first: ollama pull ...)" }
  }
} else {
  Log "    Ollama runtime not bundled (default off on Windows: ~1.6 GB; pass -WithOllama to include it)"
}

# ── 5. portable Python runtime (so the air-gapped target needs NO system Python)
Log "5/8 staging a portable Python runtime -> python\ (target needs no system Python)"
$pbsTriple = "x86_64-pc-windows-msvc"
$pbsWant = if ($env:PYSTANDALONE_PYVER) { $env:PYSTANDALONE_PYVER } else { $pyver }
$pbsUrl = ""
try {
  $hdr = @{ "User-Agent" = "heaven-offline-bundle" }
  if ($env:GITHUB_TOKEN) { $hdr["Authorization"] = "Bearer $($env:GITHUB_TOKEN)" }
  elseif ($env:GH_TOKEN) { $hdr["Authorization"] = "Bearer $($env:GH_TOKEN)" }
  $rel = Invoke-RestMethod -UseBasicParsing -Headers $hdr "https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest"
  $best = $null; $bestv = [version]"0.0.0"
  foreach ($a in $rel.assets) {
    if ($a.name -match "^cpython-(\d+)\.(\d+)\.(\d+)\+\d+-$([regex]::Escape($pbsTriple))-install_only\.tar\.gz$") {
      $v = [version]("{0}.{1}.{2}" -f $matches[1],$matches[2],$matches[3])
      $mm = "{0}.{1}" -f $matches[1],$matches[2]
      if ((($v.ToString() -eq $pbsWant) -or ($mm -eq $pbsWant)) -and ($v -gt $bestv)) { $bestv = $v; $best = $a.browser_download_url }
    }
  }
  $pbsUrl = $best
} catch { Warn "GitHub API lookup for the portable Python failed: $_" }
if (-not $pbsUrl) {
  $pbsTag = if ($env:PYSTANDALONE_TAG) { $env:PYSTANDALONE_TAG } else { "20261201" }
  $pbsFull = if ($env:PYSTANDALONE_PYVER -match '^\d+\.\d+\.\d+$') { $env:PYSTANDALONE_PYVER } else { "3.12.16" }
  $pbsUrl = "https://github.com/astral-sh/python-build-standalone/releases/download/$pbsTag/cpython-$pbsFull+$pbsTag-$pbsTriple-install_only.tar.gz"
  Warn "GitHub API gave no portable-Python asset; falling back to the pin $pbsFull+$pbsTag"
}
try {
  Invoke-WebRequest -UseBasicParsing $pbsUrl -OutFile "$Out\python.tar.gz"
  & tar -xzf "$Out\python.tar.gz" -C "$Out"
  Remove-Item -Force "$Out\python.tar.gz"
  if (Test-Path (Join-Path $Out "python\python.exe")) {
    $bv = (& cmd /c "`"$Out\python\python.exe`" -V") 2>&1
    Log "    portable $bv staged (target needs no system Python)"
  } else { Warn "portable Python extracted but python.exe missing; the target will need system Python $pyver"; Remove-Item -Recurse -Force (Join-Path $Out 'python') -ErrorAction SilentlyContinue }
} catch { Warn "could not fetch a portable Python ($pbsUrl); the target must have Python $pyver" }

# ── 6. Playwright browser ─────────────────────────────────────────────────────
if ($SkipBrowser) { Log "6/8 skipping Playwright browser (-SkipBrowser)" }
else {
  Log "6/8 staging the Playwright Chromium bundle -> ms-playwright\"
  $bvenv = Join-Path $env:TEMP ("heaven-bvenv-" + [guid]::NewGuid().ToString('N'))
  & cmd /c "$PY -m venv ""$bvenv"""
  & "$bvenv\Scripts\pip.exe" install --no-index --find-links "$Out\wheelhouse" playwright 2>$null
  if ($LASTEXITCODE -eq 0) {
    $env:PLAYWRIGHT_BROWSERS_PATH = (Join-Path $Out "ms-playwright")
    & "$bvenv\Scripts\python.exe" -m playwright install chromium
    if ($LASTEXITCODE -eq 0) { Log "    Chromium staged" } else { Warn "playwright install failed; headless-browser XSS proof unavailable offline" }
    Remove-Item Env:\PLAYWRIGHT_BROWSERS_PATH
  } else { Warn "playwright not in wheelhouse; skipping browser bundle" }
  Remove-Item -Recurse -Force $bvenv -ErrorAction SilentlyContinue
}

# ── 7. SecLists ────────────────────────────────────────────────────────────────
if ($SkipSeclists) { Log "7/8 skipping SecLists (-SkipSeclists)" }
else {
  Log "7/8 staging SecLists (sparse Discovery/Web-Content) -> seclists\"
  $sltmp = Join-Path $env:TEMP ("SecLists-" + [guid]::NewGuid().ToString('N'))
  try {
    & git clone --depth 1 --filter=blob:none --sparse https://github.com/danielmiessler/SecLists.git $sltmp
    Push-Location $sltmp; & git sparse-checkout set Discovery/Web-Content; Pop-Location
    Remove-Item -Recurse -Force (Join-Path $sltmp ".git")
    Copy-Item -Recurse -Force "$sltmp\*" (Join-Path $Out "seclists")
    Log "    SecLists Discovery\Web-Content staged"
  } catch { Warn "could not fetch SecLists (HEAVEN ships its own 4.3k wordlist regardless)" }
  Remove-Item -Recurse -Force $sltmp -ErrorAction SilentlyContinue
}

# ── 8. installer + manifest + checksums ───────────────────────────────────────
Log "8/8 writing installer, manifest and checksums"
Copy-Item "$RepoRoot\scripts\offline_install.ps1" (Join-Path $Out "offline_install.ps1") -ErrorAction SilentlyContinue
Copy-Item "$RepoRoot\scripts\offline_install.sh"  (Join-Path $Out "offline_install.sh")  -ErrorAction SilentlyContinue

$ver = (& cmd /c "$PY -c ""import re,pathlib;print(re.search(r'__version__\s*=\s*[\x27\""]([^\x27\""]+)',pathlib.Path('heaven/__init__.py').read_text()).group(1))""" 2>$null)
$pyRuntime = if (Test-Path (Join-Path $Out 'python\python.exe')) { 'present' } else { 'absent' }
$manifest = @"
HEAVEN offline bundle
version:        $ver
platform:       windows/x86_64
wheel-abi:      CPython $pyver
python-runtime: $pyRuntime
built:          $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))
ui:             $(if (Test-Path (Join-Path $Out 'heaven-ui-dist\index.html')) {'present'} else {'absent'})
model:          $(if (Test-Path (Join-Path $Out 'models\NVD_model.pkl')) {'present'} else {'absent'})
nuclei:         $(if (Test-Path (Join-Path $Out 'tools\nuclei.exe')) {'present'} else {'absent'})
ffuf:           $(if (Test-Path (Join-Path $Out 'tools\ffuf.exe')) {'present'} else {'absent'})
ollama:         $(if (Test-Path (Join-Path $Out 'tools\ollama.cmd')) {'present'} else {'absent'})
ollama-model:   $(if (Test-Path (Join-Path $Out 'ollama-models')) {'present'} else {'absent'})
browser:        $(if (Test-Path (Join-Path $Out 'ms-playwright')) {'present'} else {'absent'})
seclists:       $(if (Test-Path (Join-Path $Out 'seclists\Discovery')) {'present'} else {'absent'})
semgrep:        absent (no Windows wheel; in-house SAST)
searchsploit:   absent (bash tool; live CVE/exploit mapping)

Install on the air-gapped target:  powershell -ExecutionPolicy Bypass -File offline_install.ps1
The bundled portable Python means the target needs NOTHING pre-installed. For the
AI layers: a bundled Ollama runtime (present above) or one installed on the target,
plus a model pulled once while online (or bundled via -WithOllamaModel). nmap from
nmap.org is optional (TCP connect fallback otherwise).
"@
Set-Content -Path (Join-Path $Out "MANIFEST") -Value $manifest
Get-ChildItem -Recurse -File $Out | Where-Object { $_.Name -ne "SHA256SUMS" } |
  Get-FileHash -Algorithm SHA256 | ForEach-Object { "{0}  {1}" -f $_.Hash,$_.Path } |
  Set-Content -Path (Join-Path $Out "SHA256SUMS")

Log "done. bundle at: $Out"
Get-Content (Join-Path $Out "MANIFEST")
