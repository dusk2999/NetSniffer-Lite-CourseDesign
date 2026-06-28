param(
    [switch]$NoBuild
)

$ErrorActionPreference = "Stop"

function Assert-UnderPath {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Parent
    )
    $resolvedPath = [System.IO.Path]::GetFullPath($Path)
    $resolvedParent = [System.IO.Path]::GetFullPath($Parent)
    if (-not $resolvedPath.StartsWith($resolvedParent, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to operate outside expected directory: $resolvedPath"
    }
}

function Write-Sha256File {
    param([Parameter(Mandatory=$true)][string]$Path)
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
    "$hash  $(Split-Path -Leaf $Path)" | Set-Content -LiteralPath "$Path.sha256" -Encoding UTF8
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BuildRoot = Join-Path $Root "build"
$DistRoot = Join-Path $Root "dist"
$SourceStage = Join-Path $BuildRoot "netsniffer-lite-source"
$Delivery = Join-Path $Root "delivery-NetSnifferLite-$Timestamp"
$ExeDir = Join-Path $DistRoot "NetSnifferLite"
$ExeZip = Join-Path $Delivery "NetSnifferLite-windows-x64.zip"
$SourceZip = Join-Path $Delivery "NetSnifferLite-source-$Timestamp.zip"

Assert-UnderPath -Path $SourceStage -Parent $BuildRoot
Assert-UnderPath -Path $Delivery -Parent $Root

Push-Location $Root
try {
    python -m app.samples.generate_samples | Out-Host
    python main.py --smoke-test | Out-Host
    pytest tests/test_netsniffer_lite.py -q | Out-Host

    if (-not $NoBuild) {
        $StyleData = "$(Join-Path $Root "app\ui\style.qss");app/ui"
        $SampleData = "$(Join-Path $Root "app\samples\demo_all_protocols.pcap");app/samples"
        if (Test-Path -LiteralPath $ExeDir) {
            Assert-UnderPath -Path $ExeDir -Parent $DistRoot
            Remove-Item -LiteralPath $ExeDir -Recurse -Force
        }
        python -m PyInstaller `
            --noconfirm `
            --clean `
            --noupx `
            --windowed `
            --name NetSnifferLite `
            --distpath $DistRoot `
            --workpath (Join-Path $BuildRoot "pyinstaller") `
            --specpath (Join-Path $BuildRoot "spec") `
            --add-data $StyleData `
            --add-data $SampleData `
            --exclude-module matplotlib `
            --exclude-module numpy `
            --exclude-module IPython `
            --exclude-module pytest `
            --exclude-module PIL `
            --exclude-module cryptography `
            --exclude-module bcrypt `
            --exclude-module jinja2 `
            --exclude-module pandas `
            --exclude-module scipy `
            --exclude-module tkinter `
            main.py | Out-Host
    }

    if (-not (Test-Path -LiteralPath (Join-Path $ExeDir "NetSnifferLite.exe"))) {
        throw "Expected executable was not produced: $ExeDir"
    }

    New-Item -ItemType Directory -Force -Path $Delivery | Out-Null

    if (Test-Path -LiteralPath $SourceStage) {
        Assert-UnderPath -Path $SourceStage -Parent $BuildRoot
        Remove-Item -LiteralPath $SourceStage -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $SourceStage | Out-Null

    $items = @(
        "main.py",
        "README.md",
        "requirements.txt",
        "pyproject.toml",
        "app",
        "tests",
        "scripts"
    )
    foreach ($item in $items) {
        $source = Join-Path $Root $item
        $target = Join-Path $SourceStage $item
        if (Test-Path -LiteralPath $source -PathType Container) {
            Copy-Item -LiteralPath $source -Destination $target -Recurse -Force
        } else {
            Copy-Item -LiteralPath $source -Destination $target -Force
        }
    }
    Get-ChildItem -LiteralPath $SourceStage -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
    Get-ChildItem -LiteralPath $SourceStage -Recurse -Directory -Filter ".pytest_cache" | Remove-Item -Recurse -Force
    Get-ChildItem -LiteralPath $SourceStage -Recurse -File |
        Where-Object { $_.Extension -in @(".pyc", ".pyo") } |
        Remove-Item -Force

    if (Test-Path -LiteralPath $SourceZip) {
        Remove-Item -LiteralPath $SourceZip -Force
    }
    Compress-Archive -Path (Join-Path $SourceStage "*") -DestinationPath $SourceZip -Force

    if (Test-Path -LiteralPath $ExeZip) {
        Remove-Item -LiteralPath $ExeZip -Force
    }
    Compress-Archive -Path $ExeDir -DestinationPath $ExeZip -Force

    Write-Sha256File -Path $SourceZip
    Write-Sha256File -Path $ExeZip

    $sourceManifest = @{
        name = "NetSnifferLite source"
        timestamp = $Timestamp
        files = (Get-ChildItem -LiteralPath $SourceStage -Recurse -File | ForEach-Object {
            $_.FullName.Substring($SourceStage.Length + 1)
        })
    }
    $sourceManifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Delivery "NetSnifferLite-source-$Timestamp-manifest.json") -Encoding UTF8

    $exeManifest = @{
        name = "NetSnifferLite windows x64"
        timestamp = $Timestamp
        executable = "NetSnifferLite/NetSnifferLite.exe"
        files = (Get-ChildItem -LiteralPath $ExeDir -Recurse -File | ForEach-Object {
            $_.FullName.Substring($ExeDir.Length + 1)
        })
    }
    $exeManifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Delivery "NetSnifferLite-windows-x64-manifest.json") -Encoding UTF8

    $deliveryNotes = @(
        "NetSniffer Lite Delivery Notes",
        "",
        "Generated at: $Timestamp",
        "",
        "Contents:",
        "1. NetSnifferLite-source-$Timestamp.zip: source archive with main.py, app, tests, scripts, README and requirements.",
        "2. NetSnifferLite-windows-x64.zip: Windows executable directory. Entry: NetSnifferLite\NetSnifferLite.exe.",
        "3. *.sha256: SHA256 checksums.",
        "4. *-manifest.json: file manifests.",
        "",
        "Run:",
        "- Source: python -m pip install -r requirements.txt; python main.py",
        "- EXE: unzip NetSnifferLite-windows-x64.zip and run NetSnifferLite.exe",
        "",
        "Notes:",
        "- Live capture on Windows requires Npcap and sufficient privileges.",
        "- If live capture is unavailable, use the built-in demo sample to show all 11 protocol categories.",
        "- Use this tool only in your own or authorized network environment for course learning and defense demos."
    )
    $deliveryNotes | Set-Content -LiteralPath (Join-Path $Delivery "delivery-notes.txt") -Encoding UTF8

    Write-Host "Delivery ready: $Delivery"
} finally {
    Pop-Location
}
