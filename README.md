# NAT 端口映射与域名合规审计插件 (`idc_nat_fortinet` v1.4.0)

为 `idc-Billing` 计费与虚拟化平台打造的 FortiGate REST API 插件，提供固定公网 NAT 端口自动分配、源 IP 白名单控制、多区域网关调度以及明文 DNS + HTTPS SNI 双源域名合规审计告警能力。

## 核心能力

1. **极简后台设置**
   - 保留核心网关与套餐配置项，可选配置 `audit_webhook_url`（外部告警推送 HTTPS 地址）；
   - 底层 VDOM、外网接口、地址组前缀、入站策略 ID、端口池范围、保留端口、域名审计规则与通知通道均可在插件工作台内统一管理。
2. **多区域与多网关调度**
   - 工作台「网关节点」支持新增独立区域的防火墙节点，按计算节点、地域关键词、套餐或单机指定自动调度，互不干扰。
3. **明文 DNS + HTTPS SNI 双源域名审计与推送**
   - 通过 `tick` 后台事件每分钟自动增量巡检全部启用网关的磁盘 DNS 与 WebFilter 日志，按实例 IPv4/IPv6 精准反查归属服务器、VMID 与客户邮箱；
   - 命中 `weixin`、`weibo`、`gov.cn` 等敏感关键词或域名后缀时，支持通过站内通知中心 (`notify.send`) 同步推送管理员站内信、系统邮箱及已绑定 Telegram Bot，并可选对接外部 Telegram / 钉钉 / 飞书 / 企业微信 Webhook。
4. **优雅简洁的前后台面板**
   - 客户面板紧凑 3 列表格展示公网入口与内网转发状态，严禁泄露任何底层设备术语或内部审计告警；
   - 管理员工作台新增「域名审计」页签，单机运维面板同步提示该实例未处理告警，支持一键消警或加入忽略白名单。

## 快速上线

1. 上传 Release 产物 [`dist/idc_nat_fortinet-v1.4.0.zip`](dist/idc_nat_fortinet-v1.4.0.zip) 并启用插件（注意本次新增 L2 权限 `notify.send`，覆盖升级时请在后台重新确认授权）。
2. 在插件「设置」中填入网关管理地址、接口访问令牌与信任根证书，按需填写可选的外部告警推送地址后保存。
3. 进入插件「域名审计」页签，点击「绑定当前账号接收通知」并发送测试通知完成闭环验证。
4. 若存在自签名 IP 证书需求，可执行 `scripts/setup-fortigate-tls.ps1` 或 `scripts/setup-fortigate-tls.sh` 生成含 IP SAN 的证书并激活。

## 构建与测试

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

产物输出至 `dist/idc_nat_fortinet-v1.4.0.zip`。
