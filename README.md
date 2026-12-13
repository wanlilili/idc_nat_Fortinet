# 飞塔 NAT 端口映射与白名单插件 (`idc_nat_fortinet` v1.1.0)

专为 `idc-Billing` 财务与虚拟化计费平台研发的 **FortiGate VM REST API 插件**（WebAssembly ABI v1）。按套餐自动从 `10000-65535` 为每台云主机**随机预分配并固定锁定**公网外部端口槽位，实现：
- **客户侧**：在已分配的固定外部端口列表内，自由设置/修改/停用转发到的**虚拟机内网端口**与协议（TCP / UDP / TCP+UDP），以及管理严格校验的 **源 IPv4 白名单**；**外部公网端口由系统固定锁定，客户无法自建或更改**。
- **管理员侧**：全权掌控外部公网端口的**指定修改、单槽随机重随、整机批量重随、临时增删槽位**，并一键管理双档套餐配额、跨端对账与多公网 IP 池。

---

## 核心特性

1. **关联套餐自动固定随机分端口（5 端口/3 白名单 & 10 端口/5 白名单）**
   - **基础套餐**：自动从 `10000-65535` 随机分配并锁定 **5 个固定公网外部端口** + 最多 **3 个源 IP 白名单**。
   - **高阶套餐**：自动从 `10000-65535` 随机分配并锁定 **10 个固定公网外部端口** + 最多 **5 个源 IP 白名单**。
   - 支持服务开通事件（`service.provisioned`）自动预分配、打开面板时自动懒加载补齐，以及套餐升级（如 `5 → 10`）时保留原 5 个外部端口并自动补足新增的 5 个随机外部端口。
2. **严格权责隔离（客户改内网，外网端口仅限管理员改）**
   - **客户侧仅可控内网与白名单**：可随时对固定槽位一键填入 `SSH (22)` / `RDP (3389)` / `HTTP (80)` / `HTTPS (443)` 或自定义内网端口，或在 `TCP / UDP / TCP+UDP` 间零中断切换；任何企图修改或重随外部端口的请求在前端与后端双重拦截。
   - **管理员专属外部端口控制**：管理员在服务器后台面板可直接**更换指定外网端口**（若已启用转发则原子创建新 VIP 并绑入策略后再安全回收旧 VIP）、**单槽随机重随**、**全部重随**、**新增/删除额外外部端口槽位**。
3. **公网暴露零风险（Strict Security by Design）**
   - **空白名单默认锁闭**：`require_whitelist_before_open = true` 时，当客户尚未添加任何白名单 IP，主动下发 `src-filter: [{"range": "192.0.2.1"}]`（RFC 5737 测试黑洞），杜绝 FortiOS 空 `src-filter` 回落 `0.0.0.0/0` 的风险。
   - **严格单公网 IPv4 校验**：拒绝 `0.0.0.0/0`、CIDR (`/24`)、IP 段、RFC1918 私网、CGNAT (`100.64.0.0/10`)、回环与文档保留网段。
   - **零 L3 权限阻断**：仅申请 `http` / `kv` / `services.read` / `nodes.read` / `catalog.read`，日常维护无需频繁弹窗 Step-Up 验证。
4. **FortiGate 7.4+ 大规模容错与生命周期闭环**
   - **VIPGrp 自动分桶**：当主组 `vipgrp-nat-233` 达到 900 条成员上限时自动创建 `vipgrp-nat-233-b2` 并绑定至入站放行策略 `dstaddr`。
   - **末成员删组保护（端口 1 占位）**：主桶仅剩最后一条成员被停用/删除时自动补入停用的 `idc-ph-*` 占位 VIP（使用端口 `1`，彻底避让 `10000-65535` 客户端口池）。
   - **全生命周期自动化**：监听 `service.provisioned`（自动生成随机固定外网端口）、`service.suspended`（禁用 VIP）、`service.unsuspended`（恢复 VIP）、`service.terminated`（先解绑组再删 VIP，并收回全部固定外部端口租约回池）、`service.reconfigured`（升配自动补槽+内网 IP 变更自动同步）。

---

## 快速上线指南（管理员 60 秒配置）

### 第 1 步：准备 FortiGate REST API 管理员与 TLS 证书

1. 在 FortiGate 上配置专用 REST API 管理员（推荐 `api-nat` Profile，赋予 `fwgrp=read-write`、`sysgrp=read` 权限并绑定信任主机 IP）。
2. **重要（TLS 校验说明）**：`idc-Billing` 宿主平台对插件所有 `https://` 调用**强制开启证书及 IP/域名 SAN 校验（永不关闭）**。若直接连接飞塔出厂默认自签名证书的 IP 地址（不含 IP SAN），握手将被宿主安全策略拦截。
   - 运行仓库一键脚本生成带 IP SAN 的证书并导入飞塔：
     ```bash
     # Linux / macOS
     ./scripts/setup-fortigate-tls.sh <飞塔管理IP> [可选管理域名]
     ```
     ```powershell
     # Windows PowerShell
     powershell -ExecutionPolicy Bypass -File .\scripts\setup-fortigate-tls.ps1 -FortiGateIP <飞塔管理IP>
     ```
   - 按脚本提示把 `fortios-import.cli` 粘贴到飞塔 CLI，并将生成的 `fg-idc-ca.crt` 文本保留备用。

### 第 2 步：上传与启用插件

1. 下载本仓库 Release 产物 [`dist/idc_nat_fortinet-v1.1.0.zip`](dist/idc_nat_fortinet-v1.1.0.zip)。
2. 登录财务系统后台 **「插件管理」** → 上传该 `.zip` 包 → 审阅权限后 **启用插件**。

### 第 3 步：填写配置项并勾选套餐档位

打开插件 **「设置」**：
1. 填写 **飞塔管理地址 (`fortigate_url`)**、**REST API Token (`fortigate_token`)** 与 **CA 根证书 (`fortigate_ca_pem`)**。
2. 核对默认参数：`nat_public_ip` (`123.129.211.233`)、`ext_interface` (`port1`)、`vipgrp_prefix` (`vipgrp-nat-233`)、`inbound_policy_id` (`20`)、`port_range` (`10000-65535`)、`internal_cidr` (`100.64.100.0/22`)。
3. **关联套餐**：
   - 在 **基础套餐（5 固定端口 / 3 IP 白名单）** 勾选适用套餐；
   - 在 **高阶套餐（10 固定端口 / 5 IP 白名单）** 勾选适用套餐；
   - 也可在后台「插件工作台 → 套餐档位分配」一键设置任意自定义固定端口数；未勾选套餐如需禁止 NAT，可将 **未匹配套餐默认固定端口数** 改为 `0`。
4. 保存后点击后台 **「测试飞塔连接」** 确认绿色在线，即可交付使用。

---

## 本地构建与测试

依赖零外部 Go 第三方库（仅 Go 1.24+ 标准库，内嵌对齐的 `sdk/pluginsdk`）：

```bash
# 运行完整单元测试（含 FortiOS 7.4 状态机 Mock、5/10随机固定端口/仅改内网/仅管理员改外口断言）
go test -v -count=1 ./...

# 编译 WASI Reactor WASM 模块
GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags="-s -w" -buildmode=c-shared -o plugin.wasm .
```

或使用 Windows 打包脚本一键测试 + 编译 + 打包：

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

产物输出至 `dist/idc_nat_fortinet-v1.1.0.zip`，根目录精确包含 `plugin.json` 与 `plugin.wasm`。
