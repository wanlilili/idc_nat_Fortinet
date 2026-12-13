param(
    [string]$Version = "1.2.0",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Push-Location $root
try {
    if (-not $SkipTests) {
        Write-Host "[1/3] Running unit tests..." -ForegroundColor Cyan
        go test -v -count=1 ./...
        if ($LASTEXITCODE -ne 0) { throw "go test failed" }
    }

    Write-Host "[2/3] Building WASI reactor plugin.wasm..." -ForegroundColor Cyan
    $env:GOOS = "wasip1"
    $env:GOARCH = "wasm"
    go build -trimpath -ldflags="-s -w" -buildmode=c-shared -o plugin.wasm .
    if ($LASTEXITCODE -ne 0) { throw "wasm build failed" }
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue

    Write-Host "[3/3] Packaging release zip..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path (Join-Path $root "dist") | Out-Null
    $zipPath = Join-Path $root "dist\idc_nat_fortinet-v$Version.zip"
    if (Test-Path $zipPath) { Remove-Item -Force $zipPath }

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $root "plugin.json"), "plugin.json", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $root "plugin.wasm"), "plugin.wasm", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    } finally {
        $zip.Dispose()
    }

    $sizeKB = [math]::Round((Get-Item $zipPath).Length / 1KB, 1)
    Write-Host "Build succeeded: $zipPath ($sizeKB KiB)" -ForegroundColor Green
} finally {
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}
