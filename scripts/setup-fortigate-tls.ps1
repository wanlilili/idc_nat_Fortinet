param(
    [Parameter(Mandatory = $true)]
    [string]$FortiGateIP,
    [string]$Domain = "",
    [string]$OutDir = ".\fortigate-tls-out"
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

$caKey = Join-Path $OutDir "fg-idc-ca.key"
$caCrt = Join-Path $OutDir "fg-idc-ca.crt"
$srvKey = Join-Path $OutDir "fg-idc-server.key"
$srvCsr = Join-Path $OutDir "fg-idc-server.csr"
$srvCrt = Join-Path $OutDir "fg-idc-server.crt"
$extCfg = Join-Path $OutDir "san.cnf"
$cliOut = Join-Path $OutDir "fortios-import.cli"

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
    $gitOpenSSL = "C:\Program Files\Git\usr\bin\openssl.exe"
    if (Test-Path $gitOpenSSL) {
        $openssl = $gitOpenSSL
    }
} else {
    $openssl = $openssl.Source
}

if (-not $openssl) {
    throw "未找到 openssl。请安装 Git for Windows 或 OpenSSL，或在 Linux/WSL 下运行 scripts/setup-fortigate-tls.sh。"
}

function Invoke-OpenSSL {
    param([string[]]$OpenSSLArgs)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $openssl @OpenSSLArgs 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "openssl failed ($LASTEXITCODE): $($out -join "`n")"
        }
        return ($out -join "`n")
    } finally {
        $ErrorActionPreference = $prev
    }
}

Write-Host "[1/4] 使用 OpenSSL 生成 10 年期 CA 根证书..." -ForegroundColor Cyan
Invoke-OpenSSL @("genrsa", "-out", $caKey, "2048") | Out-Null
Invoke-OpenSSL @("req", "-x509", "-new", "-nodes", "-key", $caKey, "-sha256", "-days", "3650", "-subj", "/O=IDC-Billing/CN=IDC-FortiGate-Root-CA", "-out", $caCrt) | Out-Null

$san = "IP:$FortiGateIP"
if ($Domain -ne "") {
    $san = "DNS:$Domain,$san"
}

$cnf = @"
[req]
distinguished_name = req_distinguished_name
prompt = no

[req_distinguished_name]
O = IDC-Billing
CN = $FortiGateIP

[v3_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = $san
"@
[System.IO.File]::WriteAllText($extCfg, $cnf, [System.Text.UTF8Encoding]::new($false))

Write-Host "[2/4] 生成含 SAN ($san) 的飞塔管理证书..." -ForegroundColor Cyan
Invoke-OpenSSL @("genrsa", "-out", $srvKey, "2048") | Out-Null
Invoke-OpenSSL @("req", "-new", "-key", $srvKey, "-config", $extCfg, "-out", $srvCsr) | Out-Null
Invoke-OpenSSL @("x509", "-req", "-in", $srvCsr, "-CA", $caCrt, "-CAkey", $caKey, "-CAcreateserial", "-out", $srvCrt, "-days", "3650", "-sha256", "-extfile", $extCfg, "-extensions", "v3_ext") | Out-Null

Write-Host "[3/4] 校验证书链..." -ForegroundColor Cyan
Write-Host (Invoke-OpenSSL @("verify", "-CAfile", $caCrt, $srvCrt))

Write-Host "[4/4] 生成 FortiOS 7.x 导入 CLI -> $cliOut" -ForegroundColor Cyan
$keyText = (Get-Content -Raw $srvKey).TrimEnd()
$crtText = (Get-Content -Raw $srvCrt).TrimEnd()
$cli = @"
config vpn certificate local
    edit "idc-billing-api-cert"
        set private-key "$keyText"
        set certificate "$crtText"
    next
end
config system global
    set admin-server-cert "idc-billing-api-cert"
end
"@
[System.IO.File]::WriteAllText($cliOut, $cli, [System.Text.UTF8Encoding]::new($false))

Write-Host ""
Write-Host "完成！" -ForegroundColor Green
Write-Host "1) 登录飞塔 CLI 粘贴执行: $cliOut"
Write-Host "2) 将 $caCrt 中的 PEM 内容粘贴到财务插件配置「飞塔 CA 根证书 (PEM)」"
