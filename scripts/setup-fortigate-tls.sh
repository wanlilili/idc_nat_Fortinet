#!/usr/bin/env bash
set -euo pipefail

# 生成带 IP SAN（及可选域名 SAN）的自签名 CA 与飞塔管理端证书，
# 用于满足 idc-Billing 宿主严格的 HTTPS 证书链与 IP SAN 校验要求。
#
# 用法:
#   ./scripts/setup-fortigate-tls.sh 123.129.211.232 [可选域名]

FG_IP="${1:-}"
FG_DNS="${2:-}"
if [[ -z "$FG_IP" ]]; then
  echo "用法: $0 <飞塔管理IPv4> [可选域名]"
  echo "示例: $0 123.129.211.232"
  exit 1
fi

OUT_DIR="${OUT_DIR:-./fortigate-tls-out}"
mkdir -p "$OUT_DIR"

CA_KEY="$OUT_DIR/fg-idc-ca.key"
CA_CRT="$OUT_DIR/fg-idc-ca.crt"
SRV_KEY="$OUT_DIR/fg-idc-server.key"
SRV_CSR="$OUT_DIR/fg-idc-server.csr"
SRV_CRT="$OUT_DIR/fg-idc-server.crt"
EXT_CFG="$OUT_DIR/san.cnf"
CLI_OUT="$OUT_DIR/fortios-import.cli"

echo "[1/4] 生成 10 年期本地 CA 根证书..."
openssl genrsa -out "$CA_KEY" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "$CA_KEY" -sha256 -days 3650 \
  -subj "/O=IDC-Billing/CN=IDC-FortiGate-Root-CA" \
  -out "$CA_CRT"

SAN_LINE="IP:${FG_IP}"
if [[ -n "$FG_DNS" ]]; then
  SAN_LINE="DNS:${FG_DNS},${SAN_LINE}"
fi

cat > "$EXT_CFG" <<EOF
[req]
distinguished_name = req_distinguished_name
prompt = no

[req_distinguished_name]
O = IDC-Billing
CN = ${FG_IP}

[v3_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${SAN_LINE}
EOF

echo "[2/4] 生成含 SAN (${SAN_LINE}) 的飞塔服务端证书..."
openssl genrsa -out "$SRV_KEY" 2048 2>/dev/null
openssl req -new -key "$SRV_KEY" -config "$EXT_CFG" -out "$SRV_CSR"
openssl x509 -req -in "$SRV_CSR" -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
  -out "$SRV_CRT" -days 3650 -sha256 -extfile "$EXT_CFG" -extensions v3_ext 2>/dev/null

echo "[3/4] 验证证书链与 SAN..."
openssl verify -CAfile "$CA_CRT" "$SRV_CRT"
openssl x509 -in "$SRV_CRT" -noout -text | grep -A1 "Subject Alternative Name"

echo "[4/4] 生成 FortiOS 7.x 导入 CLI 片段 -> $CLI_OUT"
{
  echo "config vpn certificate local"
  echo '    edit "idc-billing-api-cert"'
  echo '        set private-key "'
  cat "$SRV_KEY"
  echo '"'
  echo '        set certificate "'
  cat "$SRV_CRT"
  echo '"'
  echo "    next"
  echo "end"
  echo "config system global"
  echo '    set admin-server-cert "idc-billing-api-cert"'
  echo "end"
} > "$CLI_OUT"

echo ""
echo "=========================================================="
echo "完成！请按以下两步启用："
echo "1. 登录 FortiGate SSH / 控制台，粘贴执行: $CLI_OUT"
echo "2. 复制 $CA_CRT 的全部 PEM 内容，粘贴到财务插件配置「飞塔 CA 根证书 (PEM)」字段。"
echo "注意：请勿将 $OUT_DIR/ 中的私钥提交到 Git 仓库。"
echo "=========================================================="
