# PVE + FortiGate-VM 多节点标准化部署手册（生产交付版）

> **适用架构**：Proxmox VE 9.x（双网桥：`vmbr0` 公网管理、`vmbr1` 纯二层内部隔离） + FortiGate-VM64-KVM `v7.4.1`（`port1` 接 `vmbr0`、`port2` 接 `vmbr1`） + 财务计费插件 [`idc_nat_fortinet` v1.6.0](../dist/idc_nat_fortinet-v1.6.0.zip)。
>
> **配套基线脚本**：[`docs/fortigate-new-node-baseline.cli`](./fortigate-new-node-baseline.cli)（已脱敏、含完整 139 条域名审计规则与离线特征库强化）。

---

## 0. 架构拓扑与新节点变量清单

### 0.1 流量与管控架构

```mermaid
flowchart LR
    Internet["公网用户 / 攻击源"]
    Upstream["机房上联网关 IPv4 与 IPv6"]
    subgraph PVE["PVE 宿主机 (vmbr0 公网 + vmbr1 纯二层隔离)"]
        VMBR0["vmbr0 公网管理IP /96 V6 + ndppd"]
        VMBR1["vmbr1 无物理口 (100.64.100.0/22 + V6 /113)"]
        subgraph FGT["VM9999 FortiGate (10核4G, local 2G + root 100G)"]
            P1["port1 (FGT_MGMT_IP + NAT_PUBLIC_IP VIP)"]
            P2["port2 (100.64.100.1/22 + V6_VM_GW_113)"]
            Sec["DNS/SNI审计 + 应用控制 + 双方向IPS + 防QUIC/DoT绕过"]
        end
        GuestVM["客户 VM (仅挂 vmbr1: 100.64.100.x + V6 /113)"]
    end
    Billing["idc-Billing 财务面板 (idc_nat_fortinet v1.6.0)"]

    Internet <-->|"IPv4 入出站 NAT / IPv6 公网直连"| Upstream
    Upstream <--> VMBR0
    VMBR0 <-->|"PVE 管理与静态 /113 IPv6 路由"| P1
    P1 <--> Sec
    Sec <--> P2
    P2 <--> VMBR1
    VMBR1 <-->|"防火墙强制串接"| GuestVM
    Billing -->|"HTTPS REST API + IP SAN 证书校验"| P1
```

**核心设计原则**：
- **PVE 母鸡与管理面绝对不断网**：PVE 使用自身独立公网 IPv4（`vmbr0`）及 `/96` 内低位公网 IPv6 管理，严禁抢占分配给飞塔或客户子网的 IP。
- **客户虚机单网卡二层隔离**：所有生产客户 VM 仅挂载 `vmbr1`（无物理网口桥接），IPv4 私网 `100.64.100.0/22` 统一经飞塔出站 NAT 与固定端口 DNAT 映射；IPv6 公网 `/113` 经飞塔 `port2` → `port1` → PVE `ndppd` + 静态 `/113` 路由直通。
- **安全与合规双保险**：出站强制阻断 UDP/443 QUIC 与 853 DoT 逼回 TCP/443 SNI 与明文 DNS/53 审计；叠加无订阅可用特征库（自定义高危规则 + 应用控制 + 双方向 IPS `fail-open enable`）；客户新增/修改端口映射必须签署后台自定义合规承诺书。

### 0.2 新节点上线前必须收集的 11 个变量

下表以「新节点需准备的占位符」对照「首台已验收节点真实参数范围说明」，**严禁直接复用旧节点 IP**：

| 占位符 | 含义 | 首台节点参考形式（新节点需替换） | 用途位置 |
|---|---|---|---|
| `<NODE_HOSTNAME>` | 飞塔节点主机名 | `PVE-FGT-AUDIT` -> 如 `PVE-FGT-NODE2` | 飞塔全局主机名、健康检查识别 |
| `<PVE_MGMT_IP>` | PVE 宿主机公网 IPv4 | `<节点1管理段>.231/24` | PVE `vmbr0`、飞塔隔离策略 `pve-mgmt-v4` |
| `<PVE_MGMT_V6>` | PVE 宿主机公网 IPv6（无前缀） | `<节点1V6段>::2` | PVE `vmbr0`（配 `/96`）、飞塔 `pve-mgmt-v6` |
| `<FGT_MGMT_IP>` | 飞塔 `port1` 管理 IPv4 | `<节点1管理段>.232` | PVE 到飞塔 API/SSH 管理地址 |
| `<NAT_PUBLIC_IP>` | 飞塔主公网 NAT 出口/入口 IP | `<节点1管理段>.233` | 飞塔 `ippool`、`vip`、插件主入口地址 |
| `<NAT_IP_LAST_OCTET>` | NAT 公网 IP 最后一段 | `233` | 命名 `pool-233` 与 `vipgrp-nat-233` |
| `<NAT_PUBLIC_IP_DIGITS>` | NAT 公网 IP 去除 `.` 后的纯数字 | 例如 `19851100233` | 对齐插件 `PlaceholderVIPName` 的占位 VIP 名 |
| `<UPSTREAM_V4_GW>` | 机房上联 IPv4 网关 | `<节点1管理段>.1` | PVE 与飞塔 IPv4 默认网关 |
| `<UPSTREAM_V6_LL_GW>` | 飞塔 `port1` 上联 IPv6 网关 | `fe80::...` 或上游全局 V6 网关 | 飞塔 `config router static6` 默认路由 |
| `<V6_VM_SUBNET_113>` | 划给客户机与飞塔的 `/113` 子网 | `2001:db8:...:8000/113`（避开 `:1~::ff`） | PVE `ndppd`、静态路由、飞塔 `pub6-vm-pool` |
| `<V6_VM_GW_113>` | 飞塔 `port2` 的 IPv6 地址（含 `/113`） | `2001:db8:...:8001/113` | 飞塔 `port2` 与所有客户 VM 的 `gw6` |

> **关键防坑提醒**：
> 1. 千万不要将 `<V6_VM_SUBNET_113>` 内的任何地址（如 `:2`、`:3`）配到 PVE 宿主机自身 `vmbr0` 上，否则飞塔或客户启动时会触发内核 `IPv6 duplicate address` DAD 冲突告警。
> 2. PVE 管理 IPv6（`<PVE_MGMT_V6>/96`）和客户子网（`<V6_VM_SUBNET_113>`）同属上游大 `/96` 时，必须通过 `ndppd` 在 `vmbr0` 代答邻居发现（NDP），否则外网流量找不到 `<V6_VM_SUBNET_113>` 的二层去向。

---

## 1. 第一阶段：PVE 宿主机网络、sysctl 与 IPv6 路由配置

> **防断网操作铁律**：远程 SSH 修改 PVE 网络前，**严禁直接执行 `systemctl restart networking`**；建议同时开启服务器带外 IPMI/iDRAC/KVM 控制台，修改 `/etc/network/interfaces` 后仅使用 `ifreload -a` 或只针对新增 `vmbr1` 执行 `ifup vmbr1`。

### 1.1 检查存储与物理网卡名称

```bash
# 查看网卡名（确认是 eno1 还是 enp*）与存储池（确认是否有 local 和 root 两个存储）
ip link
pvesm status
```

### 1.2 配置 `/etc/network/interfaces`（示例模板）

保留原有物理口与 `vmbr0` 正常通信配置，确保 `vmbr0` 存在 IPv4/IPv6 管理地址，并**新增无物理口二层网桥 `vmbr1`**：

```ini
auto lo
iface lo inet loopback

auto eno1
iface eno1 inet manual
	dns-nameservers <UPSTREAM_V4_GW>

auto vmbr0
iface vmbr0 inet static
	address <PVE_MGMT_IP>/24
	gateway <UPSTREAM_V4_GW>
	bridge-ports eno1
	bridge-stp off
	bridge-fd 0

iface vmbr0 inet6 static
	address <PVE_MGMT_V6>/96
	gateway <UPSTREAM_V6_GLOBAL_GW>

auto vmbr1
iface vmbr1 inet manual
	bridge-ports none
	bridge-stp off
	bridge-fd 0
```

应用新增网桥（仅拉起 `vmbr1` 最安全）：

```bash
ifup vmbr1
brctl show vmbr1
```

### 1.3 内核转发与网桥路由参数（持久化 `/etc/sysctl.d/`）

创建两个专用配置文件（已在生产 node1 验证通过）：

```bash
cat <<'EOF' > /etc/sysctl.d/99-pve-fgt-ipv6.conf
net.ipv6.conf.all.forwarding = 1
net.ipv6.conf.vmbr0.forwarding = 1
net.ipv6.conf.vmbr0.accept_ra = 2
EOF

cat <<'EOF' > /etc/sysctl.d/99-nfwd-broute.conf
# 允许通过网桥从属口进入的三层转发包正常路由，同时维持 vmbr0 rp_filter=2
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.eno1.rp_filter = 0
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.vmbr0.rp_filter = 2
EOF

sysctl --system
```

> **重要**：若物理网卡不是 `eno1`，请把 `net.ipv4.conf.eno1.rp_filter = 0` 中的接口名替换为实际物理网卡名；若无特殊 broute 需求但存在非对称链路，同样应保持 `ip_forward = 1`：
> ```bash
> grep -q "^net.ipv4.ip_forward=1" /etc/sysctl.d/* || echo "net.ipv4.ip_forward=1" >> /etc/sysctl.d/99-pve-fgt-ipv6.conf
> sysctl -p /etc/sysctl.d/99-pve-fgt-ipv6.conf
> ```

### 1.4 安装并配置 `ndppd`（IPv6 `/113` 代理 NDP）

```bash
apt-get update && apt-get install -y ndppd

cat <<'EOF' > /etc/ndppd.conf
route-ttl 30000
proxy vmbr0 {
    router yes
    timeout 500
    ttl 30000
    rule <V6_VM_SUBNET_113> {
        static
    }
}
EOF

systemctl enable ndppd && systemctl restart ndppd
systemctl status ndppd --no-pager
```

---

## 2. 第二阶段：创建并启动飞塔 VM9999（10核 4G · 10队列 · 存储分层）

### 2.1 创建 VM 与导入镜像

准备 FortiGate KVM 镜像文件 `FGT_VM64_KVM-v7.4.1.F-build2463-FORTINET.out.kvm.zip`，解压出 `fortios.qcow2`：

```bash
# 1. 创建 VM9999：10 核 host CPU、4G 内存、关闭 Ballooning 和 KSM、10 队列 VirtIO 双网卡
qm create 9999 \
  --name PVE-FGT-AUDIT \
  --cores 10 --sockets 1 --cpu host \
  --memory 4096 --balloon 0 --allow-ksm 0 \
  --ostype l26 --scsihw virtio-scsi-single \
  --net0 virtio,bridge=vmbr0,firewall=0,queues=10 \
  --net1 virtio,bridge=vmbr1,firewall=0,queues=10 \
  --serial0 socket --onboot 1 --agent 1

# 2. 导入系统盘 (2GB) 至 local 存储
unzip -o FGT_VM64_KVM-v7.4.1.F-build2463-FORTINET.out.kvm.zip -d /tmp/fgt-img
qm importdisk 9999 /tmp/fgt-img/fortios.qcow2 local --format qcow2
qm set 9999 --scsi0 local:9999/vm-9999-disk-0.qcow2 --boot order=scsi0

# 3. 挂载独立 100GB 日志盘 (scsi1) 至 root 存储（严禁将大日志写进 2G local 盘！）
qm set 9999 --scsi1 root:100,format=qcow2

# 4. 启动飞塔 VM
qm start 9999
```

> **注意**：若新节点 `pvesm status` 中大盘存储池名称不是 `root`（例如 `data` / `local-lvm`），请将 `scsi1` 的目标存储池名同步替换为实际大容量存储。

### 2.2 通过串口初始化管理员密码、管理 IP 与导入授权

```bash
qm terminal 9999
```

首次启动无密码登录后按提示设置强密码，然后先最小化开启 `port1` SSH/HTTPS 以便导入完整基线（`fortigate-new-node-baseline.cli`）与上传 `.lic`：

```fortios
config system interface
    edit "port1"
        set ip <FGT_MGMT_IP> 255.255.255.0
        set allowaccess ping https ssh
    next
end
config router static
    edit 1
        set gateway <UPSTREAM_V4_GW>
        set device "port1"
    next
end
```

1. 从管理浏览器访问 `https://<FGT_MGMT_IP>`（首次先自签名通过），进入 **System -> FortiGuard / License** 上传授权文件（`.lic`），等待飞塔自动重启完成授权生效。
2. 授权生效重启后，核查 `port1` 分配给飞塔的 MAC 地址，并在 PVE 宿主机创建 **持久化 IPv6 `/113` 路由服务**：

```bash
# 查看 VM9999 net0 MAC（例如 BC:24:11:XX:YY:ZZ），计算其 EUI-64 link-local 地址，或在飞塔口发包后通过邻居表读取：
qm config 9999 | grep net0
ip -6 neigh show dev vmbr0

# 创建开机自动生效的 /113 静态路由服务（将 <FGT_PORT1_LINK_LOCAL_V6> 替换为实际 fe80:: 地址）
cat <<'EOF' > /etc/systemd/system/pve-fgt-ipv6-route.service
[Unit]
Description=Static IPv6 /113 Route for Customer VMs via FortiGate VM9999 port1
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/ip -6 route replace <V6_VM_SUBNET_113> via <FGT_PORT1_LINK_LOCAL_V6> dev vmbr0

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now pve-fgt-ipv6-route.service
ip -6 route show | grep 113
```

---

## 3. 第三阶段：飞塔网络、NAT 与推荐特征库基线导入

### 3.1 替换占位符并导入基线配置

1. 复制基线文件 `fortigate-new-node-baseline.cli` 为 `fortigate-node2-ready.cli`。
2. 全文严格替换顶部说明中的 **11 个 `<PLACEHOLDER>`** 变量（若宿主机 `vmbr0` 公网 IPv4 子网掩码非 `/24`，例如 `/26` 对应 `255.255.255.192`，请同步修改 `port1` 的 `set ip` 子网掩码后再导入）。
3. 使用 SSH / 串口或脚本导入（**注意确认本地终端先执行 `config system console -> set output standard`**，且逐段提交后检查无 `Command fail.`）：

基线文件已包含经现网验证的全套能力：
- **基础转发与端口池隔离**：`port1`/`port2` 双栈 IP、`pool-<OCTET>` 出网池、占位 VIP `idc-ph-<DIGITS>`（端口 `1` 黑洞禁用态，规避空组报错且绝不与 `10000-65535` 端口冲突）及 `vipgrp-nat-<OCTET>`。
- **防审计绕过**：策略 5（隔离客户访问 PVE/飞塔管理 IP）、策略 6（阻断 `SVC-QUIC-UDP443` UDP/443 与 `SVC-DOT-853` 853/TCP+UDP）。
- **DNS 与 HTTPS SNI 本地审计阻断**：内置 139 条 `block-cn-social-gov-dns` 与 `block-cn-social-gov-url` 规则及 `audit-block-dns`/`audit-block-web` 配置文件（不依赖 FortiGuard 云查询，开启全部域名与 URL 日志供插件回捞定位）。
- **特征库强化配置**（已在首台节点实测验证）：
  - `ips global`：`set fail-open enable`（防止高压进入 conserve 模式阻断客户正常业务）、`set engine-count 4`（10核 4G 节点实测启用 4 个 IPS worker 后总内存仅 `33.8%`）。
  - `ips custom`：补充 2015 离线特征库之后的 3 条关键自定义特征：`IDC.Log4Shell.JNDI`（`attack_id 5590`）、`IDC.Mining.Stratum`（`attack_id 2220`）、`IDC.Outbound.Scanner.UA`（`attack_id 8427`）。
  - `application list` `idc-vm-app-audit`：阻断 P2P（category 2）、Tor 匿名（`15565 30452`）及国内主流社交应用（WeChat / Sina.Weibo / Tencent.Weibo / Sohu.Weibo / QQ / Tieba 等 31 个精确离线 App ID）；Proxy（category 6）及其他应用设为 `pass` 并开启 `log` 留痕。
  - `ips sensor`：
    - 出站 `idc-vm-outbound-ips`：拦截自定义高危特征（5590/2220/8427）及 `critical` 攻击，`high` 级放行记日志。
    - 入站 `idc-nat-inbound-ips`：挂接到 NAT 入站策略 20 与 IPv6 入站策略 21（`inspection-mode flow` + `ssl-ssh-profile "no-inspection"`，保护客户暴露端口免受服务器端漏洞利用同时**绝不破坏客户端口自己的 TLS 证书**）。
- **三层防二次转发与端口池隔离**（已在首台节点实测验证）：
  - 第 1 层 `per-ip-shaper`（`idc-vm-conn-1000`）+ `shaping-policy`（v4/v6 出站策略 1、2）：按单台 VM 独立限并发（总并发 `1000`、TCP `800`、UDP `200`），覆盖 IPv4 与公网 IPv6 双栈出口。
  - 第 2 层 `DoS-policy` & `DoS-policy6`：`port2` 出站按单机源 IP 限并发并阻断端口扫描/洪泛（记日志可溯源）；`port1` IPv4 入站仅绑定 `nat-ext-<NAT_IP_LAST_OCTET>`（严格排除飞塔管理 IP `<FGT_MGMT_IP>`）按来访源 IP 限并发，IPv6 入站按每台 VM 独立 `/128` 目的地址限 `tcp_dst_session 1000` / `udp_dst_session 300`。
  - 第 3 层 SNAT 端口块分配（PBA）：`pool-<NAT_IP_LAST_OCTET>` 启用 `port-block-allocation`（`block-size 128`、`num-blocks-per-user 8`、`pba-timeout 30`），单台 VM 上限 `1024` 个公网 SNAT 端口，防止单户耗尽共享公网端口池。

### 3.2 验证飞塔日志盘与 IPS 引擎就绪状态

```fortios
get system fortiguard-service status
get ips global
diagnose test application ipsmonitor 1
get system performance status
diagnose firewall shaper per-ip-shaper list
diagnose firewall ippool stats
show firewall DoS-policy
show firewall DoS-policy6
```

预期确认：
- `ipsmonitor 1` 显示 `engine count = 4 (+1)` 且 `1..4` 全部为 `run:1`。
- `Memory` 使用率正常应在 `30%–45%` 区间（留足余量）。
- `per-ip-shaper list` 显示 `idc-vm-conn-1000`（总 `1000` / TCP `800` / UDP `200`）；`ippool stats` 显示 `pool-<NAT_IP_LAST_OCTET>` 已初始化 PBA；`DoS-policy` 策略 2 仅匹配 `nat-ext-<NAT_IP_LAST_OCTET>`。
- `execute log disk format`（若首次挂载新 100G `scsi1` 盘提示未格式化时执行，然后再检查 `diagnose sys logdisk usage`）。

---

## 4. 第四阶段：签发 IP-SAN 管理证书与生成 REST API Token

由于宿主 `idc-Billing` **永不关闭 TLS 校验**，每台飞塔必须拥有含自身公网管理 IP（`<FGT_MGMT_IP>`）的 IP SAN 证书，否则插件会报错 `x509: cannot validate certificate ... because it doesn't contain any IP SANs`。

### 4.1 签发并导入 IP-SAN 证书

在维护终端运行插件仓库自带脚本（Windows PowerShell 示例，Linux 用 `scripts/setup-fortigate-tls.sh`）：

```powershell
cd idc_nat_Fortinet
.\scripts\setup-fortigate-tls.ps1 -FortiGateIP <FGT_MGMT_IP> -OutDir .\tls-node2
```

1. 登录飞塔 CLI，粘贴执行生成的 `.\tls-node2\fortios-import.cli`（导入本地证书 `idc-billing-api-cert` 并设为管理证书）。
2. 复制 `.\tls-node2\fg-idc-ca.crt` 全部文本内容（包含 `BEGIN CERTIFICATE` / `END CERTIFICATE`），备用于第 5 步插件设置。
3. 验证证书链有效且包含 IP SAN：
   ```bash
   curl --cacert ./tls-node2/fg-idc-ca.crt -I https://<FGT_MGMT_IP>/api/v2/monitor/system/status
   ```
   （未带 Token 应返回 `401 Unauthorized` 且 **无任何 SSL/TLS 报错**）。

### 4.2 生成最小权限 REST API Token

在飞塔 CLI 中执行（基线已预先创建 `api-nat` 权限组与 `idc-billing` API 用户）：

```fortios
execute api-user generate-key idc-billing
```

> **注意**：`New API key:` 只输出这一次，立即妥善存入密管或直接填入插件，**禁止写入任何 Git 仓库或文档**。

---

## 5. 第五阶段：`idc-Billing` 插件（v1.6.0）多节点接入与联调

确保系统内已部署并启用 [`idc_nat_fortinet-v1.6.0.zip`](../dist/idc_nat_fortinet-v1.6.0.zip)（含 KV 批量快照秒开后台与用户端合规协议弹窗）。

1. **放行宿主出站白名单**：
   - 打开 `idc-Billing` 后台 → 插件管理 → **NAT 端口映射 · 设置**。
   - 在 **扩展网关地址白名单** 填入 `https://<FGT_MGMT_IP>`（多节点以英文逗号 `,` 分隔，例如 `https://<NODE1_IP>,https://<NODE2_IP>`），保存设置。
2. **新增网关节点并关联计算节点/地域**：
   - 进入插件工作台 → **网关节点** → 先点击 **同步计算节点**（`sync_nodes` 从后台刷新最新 PVE 节点缓存）。
   - 点击 **新增网关节点**，填写：
     - 节点名称：例如 `节点二 · 华南NAT网关`
     - 地域关键词与关联计算节点：勾选新 PVE 计算节点
     - 管理地址：`https://<FGT_MGMT_IP>`
     - 访问令牌：填入 4.2 生成的 API Token
     - 信任根证书 PEM：粘贴 `fg-idc-ca.crt`
     - 默认公网入口 IP：`<NAT_PUBLIC_IP>`
     - 外网接口：`port1`｜地址组前缀：`vipgrp-nat-<NAT_IP_LAST_OCTET>`｜入站策略 ID：`20`
     - 端口范围：`10000-65535`｜内网网段：`100.64.100.0/22`
3. **验证网关连通与配额**：
   - 点击 **检测全部网关**，确认新节点显示 `已放行 · 在线`。
   - 检查 **套餐配额**：确认 `5端口/3IP` 与 `10端口/5IP` 档位已正确匹配。
4. **配置用户侧合规使用承诺**：
   - 在 **概览与审计** 点击 **配置合规协议**，按需自定义标题、正文与触发策略（`每次新增或修改均需签署` / `每实例首次配置签署，协议变更后重签` / `停用合规承诺弹窗`）。
5. **配置域名审计告警通知**：
   - 进入 **域名审计**，确保已开启 `明文 DNS` 与 `HTTPS SNI`，绑定告警接收账号/邮箱或 Telegram Bot。

---

## 6. 第六阶段：客户机标准网络规范（VM 模板与 Cloud-Init 对齐）

参考现网实机 `VM 101` 验证配置，所有接入该防火墙的客户 KVM 虚拟机必须满足：
- **网卡**：仅挂载 1 张网卡 `net0`，`bridge=vmbr1,firewall=1`。
- **IPv4**：私网 `100.64.100.X/22`，默认网关 `100.64.100.1`。
- **IPv6**：公网 `/113` 子网单地址（如 `<V6_VM_SUBNET_PRE>:8003/113`），网关为 `<V6_VM_GW>`（不含 `/113`）。
- **DNS**：必须下发传统 53 端口公共 DNS（如 `223.5.5.5 119.29.29.29 2606:4700:4700::1111 2001:4860:4860::8888`），与飞塔 DoT/853 拦截共同确保明文 DNS 审计有效触发。

---

## 7. 第七阶段：上线验收清单与高频排障表

### 7.1 上线验收清单

| 序号 | 检查项 | 验收方法与合格标准 |
|---|---|---|
| 1 | PVE 母鸡不断网 | SSH 公网管理、IPv6 管理、`qm list` 全绿，`ifreload`/`ip -6 route` 完整 |
| 2 | IPv6 代理与路由 | PVE `systemctl is-active ndppd` = `active`；`ip -6 route` 含 `/113 via fe80::...` |
| 3 | 飞塔盘与资源健康 | `get system status` 显示 10 CPU/4G 正常、Log Disk Available；内存 `< 55%` |
| 4 | 特征库与引擎运行 | `diagnose test application ipsmonitor 1` 显示 4 引擎 `run:1`，`get ips global` `fail-open: enable` |
| 5 | 策略完整未丢审计 | `show firewall policy 10/11` 保留 DNS/Web 审计且新增 `application-list`/`ips-sensor` |
| 6 | TLS + API 免警告连通 | 插件工作台点击 **检测全部网关** 新节点返回 `在线`，无 x509 IP SAN 报错 |
| 7 | NAT 出入站与白名单 | 测试机开通后自动生成随机外部端口；未填同意协议被拦截；勾选同意后可绑定且仅白名单 IP 可通 |
| 8 | 合规审计拦截联调 | 测试机内 `curl https://weibo.com` 与 `dig weixin.qq.com` 均被阻断，1 分钟内插件「域名审计」告警入库并精准显示 VMID 与服务器名 |
| 9 | 连接数限流与 PBA 隔离 | `diagnose firewall shaper per-ip-shaper list` 含 `idc-vm-conn-1000`、`diagnose firewall ippool stats` 显示 PBA 已分配、测试机双栈出网正常且管理面不走入站 DoS 策略 |

### 7.2 高频排障速查

| 现象 | 根因排查方向 | 处置方式 |
|---|---|---|
| 插件提示 `tls: cannot validate certificate ... doesn't contain any IP SANs` | 飞塔使用出厂自带证书（CN 为序列号，无 IP SAN） | 用 `scripts/setup-fortigate-tls` 重新按管理 IP 签发导入，并在插件填入对应 CA PEM |
| 扩展网关提示待放行、请求被宿主拒绝 | 宿主默认拦截不在设置白名单里的 URL | 插件「设置」的「扩展网关地址白名单」加入 `https://<FGT_MGMT_IP>` 并保存 |
| 飞塔报 `IPv6 duplicate address ...` | PVE 母鸡或别的虚机错用了同一 IPv6 | 检查 PVE `/etc/network/interfaces` 与各 VM `ipconfig0`，确保 `:8000/113` 不重叠 |
| 客户机直连测试外网能访问，但插件审计收不到日志 | 客户机 DNS 用了 DoT/DoH 或浏览器走了 QUIC HTTP/3 | 检查策略 6 是否启用阻断 `SVC-QUIC-UDP443`/`SVC-DOT-853`，确认 `log-disk` 开启 |
| `ipsmonitor 1` 只显示部分引擎或内存高于 65% | 高并发触发保护或 `engine-count` 设置过高 | 将 `config ips global` 中 `engine-count` 从 4 下调至 `2`，确认 `fail-open enable` 开启 |
| 修改完基线导入 Policy 20 报 `invalid vipgrp` | `vipgrp-nat-xxx` 为空无法被防火墙策略引用 | 确认导入基线中已先创建占位 VIP `idc-ph-<DIGITS>` 并加入 `vipgrp-nat-<OCTET>` |
| 正常客户业务触及 1000 并发或 PBA 端口块上限出现丢包/限流 | 高并发短连接或游戏/API 场景超过默认阈值 | 飞塔执行 `diagnose ips anomaly list`、`diagnose ips anomaly6 list` 与 `diagnose firewall shaper per-ip-shaper list` 核对被限 IP，按需调大 `per-ip-shaper`（如 `2000`）、`DoS-policy(6)` 对应 `threshold` 或 `ippool` 的 `num-blocks-per-user`（如 `16`） |
