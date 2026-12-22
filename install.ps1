# Nova installer for Windows.
#
#   irm https://raw.githubusercontent.com/masterofrar/nova/main/install.ps1 | iex
#
# It sets up what Nova needs (Python 3, the Visual Studio C++ build tools, Rust), puts Nova in
# %LOCALAPPDATA%\Nova with a `nova` command on your PATH, compiles Nova's runtime once so your
# first build is quick, and adds the VS Code extension if VS Code is installed. Running it again
# updates Nova.
#
# Options (when saved as a file):  .\install.ps1 [-NoWarmup] [-NoVSCode] [-Uninstall] [-Version vX.Y.Z]
# Environment: NOVA_HOME (default %LOCALAPPDATA%\Nova), NOVA_SOURCE (a local folder or .zip
# instead of downloading; used by Nova's own tests).
param([switch]$NoWarmup, [switch]$NoVSCode, [switch]$Uninstall, [string]$Version = "")

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$Repo = "masterofrar/nova"
$NovaHome = if ($env:NOVA_HOME) { $env:NOVA_HOME } else { Join-Path $env:LOCALAPPDATA "Nova" }
$Bin = Join-Path $NovaHome "bin"

function Say($text) { Write-Host $text }
function Step($text) { Write-Host ""; Write-Host "== $text" -ForegroundColor Cyan }
function Fail($text) { throw "nova install: $text" }      # not exit: with `irm | iex` that would close the window
function Has($cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }
function Refresh-Path {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:Path = "$machine;$user;$env:USERPROFILE\.cargo\bin;$env:Path"
}
function Set-UserPath($add, $remove) {
    $parts = @(([Environment]::GetEnvironmentVariable("Path", "User") -split ";") | Where-Object { $_ -and $_ -ne $remove -and $_ -ne $add })
    if ($add) { $parts = @($add) + $parts }
    [Environment]::SetEnvironmentVariable("Path", ($parts -join ";"), "User")
}

if ($Uninstall) {
    if (Test-Path $NovaHome) { Remove-Item -Recurse -Force $NovaHome }
    Set-UserPath $null $Bin
    if (Has code) { & code --uninstall-extension nova.nova-lang *> $null }
    Say "Nova is uninstalled. (Rust and Python were left in place.)"
    return
}

Say "Installing Nova into $NovaHome"
Refresh-Path
$winget = Has winget

# ---------------------------------------------------------------- Python 3
Step "Python 3"
function Find-Python {
    foreach ($c in @("python", "py")) {
        if (Has $c) {
            $v = & $c -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
            if ($LASTEXITCODE -eq 0 -and $v -and [version]$v -ge [version]"3.10") { return (Get-Command $c).Source }
        }
    }
    return $null
}
$python = Find-Python
if (-not $python) {
    if (-not $winget) { Fail "please install Python 3.10 or newer from https://www.python.org, then run this again" }
    Say "Installing Python 3.12..."
    winget install -e --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements | Out-Host
    Refresh-Path
    $env:Path = "$env:LOCALAPPDATA\Programs\Python\Python312;$env:Path"
    $python = Find-Python
    if (-not $python) { Fail "Python was installed but isn't on PATH yet; open a new PowerShell window and run this again" }
}
Say (& $python --version)

# ---------------------------------------------------------------- C++ build tools (the linker Rust uses)
Step "Visual Studio C++ build tools"
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$hasTools = $false
if (Test-Path $vswhere) {
    $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if (-not $found) { $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.ARM64 -property installationPath 2>$null }
    $hasTools = [bool]$found
}
if (-not $hasTools) {
    if (-not $winget) { Fail "please install the Visual Studio Build Tools with the C++ workload, then run this again" }
    Say "Installing the C++ build tools Rust needs (10-20 minutes)..."
    winget install -e --id Microsoft.VisualStudio.2022.BuildTools --accept-package-agreements --accept-source-agreements `
        --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended" | Out-Host
} else {
    Say "found"
}

# ---------------------------------------------------------------- Rust
Step "Rust"
if (-not (Has cargo)) {
    Say "Installing Rust with rustup..."
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64" } else { "x86_64" }
    $init = Join-Path $env:TEMP "rustup-init.exe"
    Invoke-WebRequest "https://static.rust-lang.org/rustup/dist/$arch-pc-windows-msvc/rustup-init.exe" -OutFile $init -UseBasicParsing
    & $init -y --profile minimal | Out-Host
    Refresh-Path
    if (-not (Has cargo)) { Fail "Rust was installed but isn't on PATH yet; open a new PowerShell window and run this again" }
}
Say (& cargo --version)

# ---------------------------------------------------------------- Nova itself
Step "Nova"
$tmp = Join-Path $env:TEMP ("nova-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    if ($env:NOVA_SOURCE) {
        if (Test-Path $env:NOVA_SOURCE -PathType Container) { $src = $env:NOVA_SOURCE }
        else {
            Expand-Archive -Path $env:NOVA_SOURCE -DestinationPath (Join-Path $tmp "x")
            $src = (Get-ChildItem (Join-Path $tmp "x") -Recurse -Filter "driver.py" | Select-Object -First 1).Directory.Parent.FullName
        }
    } else {
        if (-not $Version) {
            try { $Version = (Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -UseBasicParsing).tag_name } catch { $Version = "" }
        }
        $url = if ($Version) { "https://github.com/$Repo/archive/refs/tags/$Version.zip" } else { "https://github.com/$Repo/archive/refs/heads/main.zip" }
        Say "Downloading $url"
        $zip = Join-Path $tmp "nova.zip"
        Invoke-WebRequest $url -OutFile $zip -UseBasicParsing
        Expand-Archive -Path $zip -DestinationPath (Join-Path $tmp "x")
        $src = (Get-ChildItem (Join-Path $tmp "x") -Directory | Select-Object -First 1).FullName
    }
    if (-not $src -or -not (Test-Path (Join-Path $src "compiler\driver.py"))) { Fail "the Nova files weren't found in the download" }

    # replace the old copy (the build cache lives elsewhere, in %USERPROFILE%\.cache\nova)
    New-Item -ItemType Directory -Force -Path $NovaHome | Out-Null
    Get-ChildItem $NovaHome -Force | Where-Object { $_.Name -ne "bin" } | Remove-Item -Recurse -Force
    Get-ChildItem $src -Force | Where-Object { $_.Name -notin @(".git", "__pycache__", "target", "site") } |
        Copy-Item -Destination $NovaHome -Recurse -Force
    New-Item -ItemType Directory -Force -Path $Bin | Out-Null
    $launcher = "@echo off`r`n`"$python`" `"$NovaHome\nova`" %*`r`n"
    Set-Content -Path (Join-Path $Bin "nova.cmd") -Value $launcher -Encoding ASCII -NoNewline
    Say (& (Join-Path $Bin "nova.cmd") version)

    # ------------------------------------------------------------ PATH
    Step "PATH"
    Set-UserPath $Bin $null
    $env:Path = "$Bin;$env:Path"
    Say "nova is on your PATH in new terminals ($Bin)"

    # ------------------------------------------------------------ runtime warm-up
    if (-not $NoWarmup) {
        Step "Compiling Nova's runtime (once; a minute or two)"
        & (Join-Path $Bin "nova.cmd") warmup
        if ($LASTEXITCODE -ne 0) { Say "(the warm-up failed; your first build will do it instead)" }
    }

    # ------------------------------------------------------------ VS Code
    if (-not $NoVSCode -and (Has code)) {
        Step "VS Code extension"
        $vsix = Join-Path $tmp "nova-lang.vsix"
        & $python (Join-Path $NovaHome "tools\package_vscode.py") $vsix *> $null
        if ($LASTEXITCODE -eq 0) { & code --install-extension $vsix --force *> $null }
        if ($LASTEXITCODE -eq 0) { Say "installed; Nova files get errors as you type, completion, formatting and F5 debugging" }
        else { Say "(couldn't install it; in VS Code use Extensions > ... > Install from VSIX)" }
    }
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

Step "Done"
Say "Open a new terminal, then try:"
Say "  nova new hello; cd hello; nova run"
