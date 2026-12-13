# 飞塔 NAT 端口映射与白名单插件 (`idc_nat_fortinet`)

专为 `idc-Billing` 财务与虚拟化计费平台研发的 **FortiGate VM REST API 插件**（WebAssembly ABI v1）。让购买不同套餐档位的云主机客户，在无需接触复杂防火墙规则的前提下，通过美观顺畅的声明式 UI 自助完成 **IPv4 NAT 入站端口映射** 与 **源 IP 白名单 (`src-filter`) 控制**；同时让管理员一键配置套餐配额、对账飞塔资产并在销户/停机时全自动清理回收。

---

## 核心特性

1. **双档与自定义套餐配额支持**
   - 内置开箱即用的双档快速勾选：
     - **基础套餐**：**5 个 IPv4 NAT 入站端口 + 最多 3 个源 IP 白名单**
     - **高阶套餐**：**10 个 IPv4 NAT 入站端口 + 最多 5 个源 IP 白名单**
   - 支持在插件配置中一键多选套餐，或在插件管理页「套餐档位分配」一键点选/自定义任意配额；也支持在服务器后台单机特批覆盖。
2. **公网暴露零风险（Strict Security by Design）**
   - **空白名单默认锁闭**：`require_whitelist_before_open = true` 时，当客户尚未添加任何白名单 IP，插件主动下发 `src-filter: [{"range": "192.0.2.1"}]`（RFC 5737 测试黑洞），杜绝 FortiOS 空 `src-filter` 回落为 `0.0.0.0/0` 的风险。
   - **严格单公网 IPv4 校验**：拒绝 `0.0.0.0/0`、CIDR (`/24`)、IP 段、RFC1918 私网、CGNAT (`100.64.0.0/10`)、回环与文档保留网段，彻底封堵白名单数量绕过。
   - **零 L3 权限阻断**：仅申请 `http` / `kv` / `services.read` / `nodes.read` / `catalog.read`，客户开关映射或维护白名单**无需频繁弹窗 Step-Up 验证**。
3. **丝滑客户侧与极简管理侧体验**
   - **客户面板**：Hero 配额进度条 + 状态徽标 + 1 键复制入口 IP +「快捷预设（SSH 22 / RDP 3389 / HTTP 80 / HTTPS 443）」下拉菜单 + `Tags` 标签式批量编辑白名单 + 自动生成 SSH/RDP/Web 连接命令。
   - **管理总控台**：连通性探活、全网映射模糊搜索、跨端对账扫描（孤儿 VIP 一键按「先移出 `vipgrp` 后删 `vip`」安全回收）、多公网入口 IP 池扩展（如 `.233` + `.234–.238`）。
4. **FortiGate 7.4+ 大规模容错与生命周期闭环**
   - **VIPGrp 自动分桶**：当主组 `vipgrp-nat-233` 达到 900 条成员上限时自动创建 `vipgrp-nat-233-b2` 并绑定至入站放行策略 `dstaddr`，绕开 FortiOS 单组 1024 成员硬限制。
   - **末成员删组保护**：自动处理 FortiOS “被策略引用的 `vipgrp` 禁止清空最后一个成员”限制，确保最后一条客户映射也能顺利删除。
   - **全生命周期自动化**：监听 `service.suspended`（禁用 VIP）、`service.unsuspended`（恢复 VIP）、`service.terminated`（先解绑组再删 VIP 并释放端口租约）、`service.reconfigured`（内网 IP 变化自动同步）。

---

## 快速上线指南（管理员 60 秒配置）

### 第 1 步：准备 FortiGate REST API 管理员与 TLS 证书

1. 在 FortiGate 上配置专用 REST API 管理员（推荐 `api-nat` Profile，赋予 `fwgrp=read-write`、`sysgrp=read` 或只读监控权限并绑定信任主机 IP）。
2. **重要（TLS 校验说明）**：`idc-Billing` 宿主平台对插件所有 `https://` 调用**强制开启证书及 IP/域名 SAN 校验（永不关闭）**。若直接连接飞塔出厂默认自签名证书的 IP 地址（其通常不含 IP SAN），握手将被宿主安全策略拦截。
   - 请运行仓库自带的一键脚本生成带 IP SAN 的证书并导入飞塔：
     ```bash
     # Linux / macOS
     ./scripts/setup-fortigate-tls.sh <飞塔管理IP> [可选管理域名]
     ```
     ```powershell
     # Windows PowerShell
     .\scripts\setup-fortigate-tls.ps1 -FortiGateIP <飞塔管理IP>
     ```
   - 按脚本提示把 `fortios-import.cli` 粘贴到飞塔 CLI，并将生成的 `fg-idc-ca.crt` 文本保留备用。

### 第 2 步：上传与启用插件

1. 下载本仓库 Release 产物 [`dist/idc_nat_fortinet-v1.0.0.zip`](dist/idc_nat_fortinet-v1.0.0.zip)。
2. 登录财务系统后台 **「插件管理」** → 上传该 `.zip` 包 → 审阅权限后 **启用插件**。

### 第 3 步：填写配置项并测试连通

打开插件 **「设置」**：
1. **飞塔管理地址 (`fortigate_url`)**：填写 `https://<飞塔管理IP或域名>`（例如 `https://123.129.211.232`）。
2. **飞塔 REST API Token (`fortigate_token`)**：填入 Bearer Token。
3. **飞塔 CA 根证书 (`fortigate_ca_pem`)**：粘贴第 1 步生成的 `fg-idc-ca.crt` PEM 内容（若已部署正规域名公信证书则留空）。
4. **网络核心参数**（已有开箱即用默认值，按需微调）：
   - `nat_public_ip`：`123.129.211.233`
   - `ext_interface`：`port1`
   - `vipgrp_prefix`：`vipgrp-nat-233`
   - `inbound_policy_id`：`20`
   - `port_range`：`10000-60000`
   - `internal_cidr`：`100.64.100.0/22`
5. **套餐档位分配**：
   - 在 **基础套餐（5 端口 / 3 IP 白名单）** 勾选对应套餐；
   - 在 **高阶套餐（10 端口 / 5 IP 白名单）** 勾选对应套餐；
   - 若只想让勾选的套餐可用，将 **未匹配套餐默认端口配额** 改为 `0`。
6. 点击保存后，进入插件 **「管理工作台 → 测试飞塔连接」**，确认状态变绿即可交付客户使用！

---

## 本地构建与测试

依赖零外部 Go 第三方库（仅 Go 1.24+ 标准库，内嵌对齐的 `sdk/pluginsdk`）：

```bash
# 运行完整单元测试（含高保真 FortiGate 状态机 Mock、分桶/回滚/白名单/UI契约测试）
go test -v -count=1 ./...

# 编译 WASI Reactor WASM 模块
GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags="-s -w" -buildmode=c-shared -o plugin.wasm .
```

或直接执行 Windows 打包脚本：

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

产物将输出至 `dist/idc_nat_fortinet-v1.0.0.zip`，根目录精确包含 `plugin.json` 与 `plugin.wasm`。

---

## 目录结构

```text
.
├── plugin.json                # idc-Billing ABI v1 严格清单
├── main.go                    # 请求分发与配置校验兜底
├── host.go                    # Host 接口抽象
├── host_wasm.go               # WASI reactor 宿主桥接 (wasip1)
├── host_native.go             # 原生占位入口 (!wasip1)
├── config.go                  # 配置解析、单公网IPv4校验、内网IP识别、套餐配额解析
├── storage.go                 # KV 持久化与分布式池锁封装
├── fortigate.go               # FortiOS v7.4+ CMDB/Monitor REST 客户端与自动分桶/末成员保护
├── service_ops.go             # 端口创建/修改/删除/滚回、白名单批量同步、对账与孤儿回收
├── events.go                  # 停机/恢复/销户/改配/配置变更生命周期钩子
├── ui_client.go               # 客户服务器 NAT 面板（Hero/Tabs/Menu/Tags/Modal）
├── ui_admin.go                # 管理员全局总控台（健康检查/套餐矩阵/全网台账/对账/多IP池）
├── ui_admin_service.go        # 管理员单机 NAT 覆盖与运维面板
├── plugin_test.go             # 端到端 Mock 测试与声明式 UI 契约断言
├── sdk/pluginsdk/             # 零外部依赖 ABI v1 SDK 镜像
├── scripts/                   # FortiGate TLS IP-SAN 证书一键签发工具
├── build.ps1 / Makefile       # WASM 构建与 ZIP 打包脚本
└── dist/                      # Ready-to-upload 发布压缩包
```
