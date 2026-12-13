package main

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

const (
	blackholeWhitelistIP = "192.0.2.1" // RFC 5737 TEST-NET-1: never leaks 0.0.0.0/0 when whitelist empty
	defaultPortMin       = 10000
	defaultPortMax       = 60000
	defaultPolicyID      = 20
	maxVIPsPerBucket     = 900 // FortiOS hard limit is 1024 members per vipgrp
)

// Settings holds parsed operator configuration from Request.Config.
type Settings struct {
	FortigateURL               string
	FortigateToken             string
	FortigateCAPEM             string
	FortigateVDOM              string
	NATPublicIP                string
	ExtInterface               string
	VIPGrpPrefix               string
	InboundPolicyID            int
	PortMin                    int
	PortMax                    int
	ReservedPorts              map[int]bool
	InternalCIDR               *netip.Prefix
	Nodes                      map[string]bool
	StandardPlans              map[string]bool
	ProPlans                   map[string]bool
	DefaultPortQuota           int
	DefaultWhitelistQuota      int
	AllowCustomExtPort         bool
	RequireWhitelistBeforeOpen bool
}

// EffectiveQuota describes the resolved quotas and NAT endpoint for a service.
type EffectiveQuota struct {
	Enabled        bool
	DisabledReason string
	PortQuota      int
	WhitelistQuota int
	PublicIP       string
	ExtInterface   string
	VIPGrpPrefix   string
	PolicyID       int
	TierSource     string
	TierLabel      string
}

func parseSettings(raw map[string]string) (*Settings, error) {
	s := &Settings{
		FortigateURL:               strings.TrimRight(strings.TrimSpace(raw["fortigate_url"]), "/"),
		FortigateToken:             strings.TrimSpace(raw["fortigate_token"]),
		FortigateCAPEM:             strings.TrimSpace(raw["fortigate_ca_pem"]),
		FortigateVDOM:              strings.TrimSpace(raw["fortigate_vdom"]),
		NATPublicIP:                strings.TrimSpace(raw["nat_public_ip"]),
		ExtInterface:               strings.TrimSpace(raw["ext_interface"]),
		VIPGrpPrefix:               strings.TrimSpace(raw["vipgrp_prefix"]),
		InboundPolicyID:            defaultPolicyID,
		PortMin:                    defaultPortMin,
		PortMax:                    defaultPortMax,
		ReservedPorts:              map[int]bool{},
		Nodes:                      parseCSVSet(raw["nodes"]),
		StandardPlans:              parseCSVSet(raw["tier_standard_plans"]),
		ProPlans:                   parseCSVSet(raw["tier_pro_plans"]),
		DefaultPortQuota:           5,
		DefaultWhitelistQuota:      3,
		AllowCustomExtPort:         parseBoolDefault(raw["allow_custom_ext_port"], true),
		RequireWhitelistBeforeOpen: parseBoolDefault(raw["require_whitelist_before_open"], true),
	}
	if s.FortigateVDOM == "" {
		s.FortigateVDOM = "root"
	}
	if s.NATPublicIP == "" {
		s.NATPublicIP = "123.129.211.233"
	}
	if s.ExtInterface == "" {
		s.ExtInterface = "port1"
	}
	if s.VIPGrpPrefix == "" {
		s.VIPGrpPrefix = "vipgrp-nat-233"
	}

	if v := strings.TrimSpace(raw["inbound_policy_id"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return s, errors.New("inbound_policy_id 必须为非负整数")
		}
		s.InboundPolicyID = n
	}

	if pr := strings.TrimSpace(raw["port_range"]); pr != "" {
		minP, maxP, err := parsePortRange(pr)
		if err != nil {
			return s, err
		}
		s.PortMin, s.PortMax = minP, maxP
	}

	rpRaw, ok := raw["reserved_ports"]
	if !ok {
		rpRaw = "22,80,443,3389,8006,8443,8964"
	}
	if strings.TrimSpace(rpRaw) != "" {
		s.ReservedPorts = parseReservedPorts(rpRaw)
	}

	if cidrRaw := strings.TrimSpace(raw["internal_cidr"]); cidrRaw != "" {
		p, err := netip.ParsePrefix(cidrRaw)
		if err != nil || !p.Addr().Is4() {
			return s, fmt.Errorf("internal_cidr %q 不是有效的 IPv4 CIDR（例如 100.64.100.0/22）", cidrRaw)
		}
		norm := netip.PrefixFrom(p.Masked().Addr(), p.Bits())
		s.InternalCIDR = &norm
	}

	if v, ok := raw["default_port_quota"]; ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 || n > 1000 {
			return s, errors.New("default_port_quota 必须为 0–1000 的整数")
		}
		s.DefaultPortQuota = n
	}
	if v, ok := raw["default_whitelist_quota"]; ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 || n > 200 {
			return s, errors.New("default_whitelist_quota 必须为 0–200 的整数")
		}
		s.DefaultWhitelistQuota = n
	}

	if s.NATPublicIP != "" {
		if _, err := ValidatePublicIPv4(s.NATPublicIP); err != nil {
			return s, fmt.Errorf("nat_public_ip 无效: %w", err)
		}
	}
	if s.FortigateURL != "" {
		u, err := url.Parse(s.FortigateURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return s, errors.New("fortigate_url 必须是以 https:// 开头的有效地址")
		}
	}
	return s, nil
}

func (s *Settings) ReadyForAPI() error {
	if s.FortigateURL == "" {
		return errors.New("管理员尚未配置飞塔管理地址 (fortigate_url)")
	}
	if s.FortigateToken == "" {
		return errors.New("管理员尚未配置飞塔 REST API Token (fortigate_token)")
	}
	if s.NATPublicIP == "" {
		return errors.New("管理员尚未配置默认 NAT 公网入口 IP")
	}
	return nil
}

func parsePortRange(raw string) (int, int, error) {
	parts := strings.Split(strings.TrimSpace(raw), "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("端口范围 %q 格式错误，应为 起始-结束（如 10000-60000）", raw)
	}
	minP, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	maxP, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || minP < 1 || maxP > 65535 || minP > maxP {
		return 0, 0, fmt.Errorf("端口范围 %q 必须在 1–65535 且起始不大于结束", raw)
	}
	return minP, maxP, nil
}

func parseReservedPorts(raw string) map[int]bool {
	out := map[int]bool{}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if a, b, ok := strings.Cut(tok, "-"); ok {
			start, e1 := strconv.Atoi(strings.TrimSpace(a))
			end, e2 := strconv.Atoi(strings.TrimSpace(b))
			if e1 == nil && e2 == nil && start >= 1 && end <= 65535 && start <= end && end-start <= 2000 {
				for p := start; p <= end; p++ {
					out[p] = true
				}
			}
			continue
		}
		if p, err := strconv.Atoi(tok); err == nil && p >= 1 && p <= 65535 {
			out[p] = true
		}
	}
	return out
}

func parseCSVSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == '\n' || r == '\r' || r == '\t' || r == ' ' || r == ';'
	}) {
		p := strings.TrimSpace(part)
		if p != "" {
			out[p] = true
		}
	}
	return out
}

func parseBoolDefault(raw string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return def
	}
	return v == "true" || v == "1" || v == "yes" || v == "on"
}

// ValidatePublicIPv4 enforces strictly one public routable IPv4 host address (/32 equivalent),
// blocking CIDRs, ranges, RFC1918, CGNAT, loopback, link-local, test-net blackholes, and multicast.
func ValidatePublicIPv4(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("IPv4 地址不能为空")
	}
	if strings.ContainsAny(s, "/-:, \t\r\n") {
		return "", errors.New("只允许填写单个公网 IPv4 地址（禁止 CIDR 网段、IP 段或多行输入，例如 203.0.113.10 不合法，请填真实单公网 IP）")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("%q 不是合法的 IPv4 地址", s)
	}
	addr = addr.Unmap()
	b := addr.As4()
	u := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])

	switch {
	case b[0] == 0: // 0.0.0.0/8 "This host on this network"
		return "", errors.New("不允许 0.0.0.0/8 保留地址")
	case b[0] == 10: // 10.0.0.0/8 RFC1918
		return "", errors.New("不允许填写私网地址 10.0.0.0/8")
	case u >= 0x64400000 && u <= 0x647FFFFF: // 100.64.0.0/10 CGNAT (RFC6598)
		return "", errors.New("不允许填写内网共享地址段 100.64.0.0/10")
	case b[0] == 127: // 127.0.0.0/8 loopback
		return "", errors.New("不允许填写回环地址 127.0.0.0/8")
	case b[0] == 169 && b[1] == 254: // 169.254.0.0/16 link-local
		return "", errors.New("不允许填写链路本地地址 169.254.0.0/16")
	case b[0] == 172 && b[1] >= 16 && b[1] <= 31: // 172.16.0.0/12 RFC1918
		return "", errors.New("不允许填写私网地址 172.16.0.0/12")
	case b[0] == 192 && b[1] == 0 && b[2] == 0: // 192.0.0.0/24 IETF protocol assignments
		return "", errors.New("不允许填写 IETF 保留地址 192.0.0.0/24")
	case b[0] == 192 && b[1] == 0 && b[2] == 2: // 192.0.2.0/24 TEST-NET-1 (reserved as internal blackhole)
		return "", errors.New("192.0.2.0/24 为系统锁闭保留网段，不能作为白名单 IP")
	case b[0] == 192 && b[1] == 168: // 192.168.0.0/16 RFC1918
		return "", errors.New("不允许填写私网地址 192.168.0.0/16")
	case b[0] == 198 && (b[1] == 18 || b[1] == 19): // 198.18.0.0/15 benchmarking
		return "", errors.New("不允许填写基准测试保留地址 198.18.0.0/15")
	case b[0] == 198 && b[1] == 51 && b[2] == 100: // 198.51.100.0/24 TEST-NET-2
		return "", errors.New("不允许填写文档保留地址 198.51.100.0/24")
	case b[0] == 203 && b[1] == 0 && b[2] == 113: // 203.0.113.0/24 TEST-NET-3
		return "", errors.New("不允许填写文档保留地址 203.0.113.0/24")
	case b[0] >= 224: // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
		return "", errors.New("不允许填写组播或保留地址 224.0.0.0–255.255.255.255")
	}
	return addr.String(), nil
}

// SelectInternalIPv4 finds the VM's internal IPv4 target for FortiGate mappedip.
func SelectInternalIPv4(svc *sdk.Service, cfg *Settings) (string, error) {
	if svc == nil || len(svc.IPv4) == 0 {
		return "", errors.New("当前服务器尚未分配 IPv4 内网地址")
	}
	var candidates []netip.Addr
	for _, raw := range svc.IPv4 {
		s := strings.TrimSpace(raw)
		if ipOnly, _, hasSlash := strings.Cut(s, "/"); hasSlash {
			s = ipOnly
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is4() {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
			continue
		}
		candidates = append(candidates, addr)
	}
	if len(candidates) == 0 {
		return "", errors.New("未识别到有效的服务器 IPv4 地址")
	}
	if cfg != nil && cfg.InternalCIDR != nil {
		for _, a := range candidates {
			if cfg.InternalCIDR.Contains(a) {
				return a.String(), nil
			}
		}
		return "", fmt.Errorf("服务器 IPv4 (%s) 不在插件配置的内网网段 %s 内", candidates[0].String(), cfg.InternalCIDR.String())
	}
	// Prefer CGNAT (100.64.0.0/10) or RFC1918 when internal_cidr is omitted.
	for _, a := range candidates {
		b := a.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return a.String(), nil
		}
		if a.IsPrivate() {
			return a.String(), nil
		}
	}
	return candidates[0].String(), nil
}

// ValidateProtocol canonicalizes protocol input to tcp, udp, or tcp_udp.
func ValidateProtocol(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp":
		return "tcp", nil
	case "udp":
		return "udp", nil
	case "tcp_udp", "tcp+udp", "both":
		return "tcp_udp", nil
	default:
		return "", errors.New("协议仅支持 tcp、udp 或 tcp_udp")
	}
}

func ProtocolLabel(proto string) string {
	switch proto {
	case "tcp":
		return "TCP"
	case "udp":
		return "UDP"
	case "tcp_udp":
		return "TCP+UDP"
	default:
		return strings.ToUpper(proto)
	}
}

// SanitizeRemark cleans control characters and risky delimiters from user remarks.
func SanitizeRemark(raw string) string {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\'' || r == '`' || r == '|' {
			return ' '
		}
		return r
	}, strings.TrimSpace(raw))
	clean = strings.Join(strings.Fields(clean), " ")
	runes := []rune(clean)
	if len(runes) > 60 {
		runes = runes[:60]
	}
	return string(runes)
}

// ResolveQuota determines effective NAT quotas and public IP pool endpoint for a service.
func ResolveQuota(cfg *Settings, svc *sdk.Service, tiers map[string]PlanTierRule, override *QuotaOverride, pools []PublicIPPool) EffectiveQuota {
	eq := EffectiveQuota{
		PublicIP:     cfg.NATPublicIP,
		ExtInterface: cfg.ExtInterface,
		VIPGrpPrefix: cfg.VIPGrpPrefix,
		PolicyID:     cfg.InboundPolicyID,
	}
	if svc == nil {
		eq.DisabledReason = "缺少服务上下文"
		return eq
	}
	if len(cfg.Nodes) > 0 && !cfg.Nodes[svc.Node.ID] {
		eq.DisabledReason = "所在节点未启用飞塔 NAT 映射"
		return eq
	}

	switch {
	case override != nil && !override.Disabled && override.PortQuota > 0:
		eq.Enabled = true
		eq.PortQuota = override.PortQuota
		eq.WhitelistQuota = override.WhitelistQuota
		eq.TierSource = "override"
		eq.TierLabel = fmt.Sprintf("特批配额 (%d端口 / %d白名单)", eq.PortQuota, eq.WhitelistQuota)
		if override.PublicIP != "" {
			eq.PublicIP = override.PublicIP
		}
	case override != nil && override.Disabled:
		eq.DisabledReason = "管理员已关闭此实例的 NAT 映射权限"
		return eq
	default:
		if r, ok := tiers[svc.PlanID]; ok && svc.PlanID != "" {
			if r.PortQuota <= 0 {
				eq.DisabledReason = "当前套餐已关闭 NAT 端口映射"
				return eq
			}
			eq.Enabled = true
			eq.PortQuota = r.PortQuota
			eq.WhitelistQuota = r.WhitelistQuota
			eq.TierSource = "plan_rule"
			if r.Label != "" {
				eq.TierLabel = r.Label
			} else {
				eq.TierLabel = fmt.Sprintf("%d 端口 / %d 白名单", eq.PortQuota, eq.WhitelistQuota)
			}
			if r.PublicIP != "" {
				eq.PublicIP = r.PublicIP
			}
		} else if cfg.ProPlans[svc.PlanID] && svc.PlanID != "" {
			eq.Enabled = true
			eq.PortQuota = 10
			eq.WhitelistQuota = 5
			eq.TierSource = "pro"
			eq.TierLabel = "高阶套餐 (10端口 / 5白名单)"
		} else if cfg.StandardPlans[svc.PlanID] && svc.PlanID != "" {
			eq.Enabled = true
			eq.PortQuota = 5
			eq.WhitelistQuota = 3
			eq.TierSource = "standard"
			eq.TierLabel = "基础套餐 (5端口 / 3白名单)"
		} else if cfg.DefaultPortQuota > 0 {
			eq.Enabled = true
			eq.PortQuota = cfg.DefaultPortQuota
			eq.WhitelistQuota = cfg.DefaultWhitelistQuota
			eq.TierSource = "default"
			eq.TierLabel = fmt.Sprintf("默认档位 (%d端口 / %d白名单)", eq.PortQuota, eq.WhitelistQuota)
		} else {
			eq.DisabledReason = "当前套餐不包含 NAT 端口映射服务"
			return eq
		}
	}

	// Enrich endpoint parameters from public IP pool if a matching pool entry exists.
	for _, p := range pools {
		if p.IP == eq.PublicIP && p.Enabled {
			if p.ExtInterface != "" {
				eq.ExtInterface = p.ExtInterface
			}
			if p.VIPGrpPrefix != "" {
				eq.VIPGrpPrefix = p.VIPGrpPrefix
			}
			if p.PolicyID > 0 {
				eq.PolicyID = p.PolicyID
			}
			break
		}
	}
	return eq
}

// BuildSrcFilter turns whitelist IPs into FortiOS src-filter objects.
// When empty and requireWhitelist is true, returns RFC5737 blackhole 192.0.2.1
// so FortiOS never falls back to allowing 0.0.0.0/0.
func BuildSrcFilter(whitelist []string, requireWhitelist bool) []map[string]string {
	if len(whitelist) == 0 {
		if requireWhitelist {
			return []map[string]string{{"range": blackholeWhitelistIP}}
		}
		return []map[string]string{}
	}
	out := make([]map[string]string, 0, len(whitelist))
	for _, ip := range whitelist {
		out = append(out, map[string]string{"range": ip})
	}
	return out
}

// ShortServiceTag returns a compact lowercase 8-char alphanumeric ID suitable for FortiOS VIP names (max 79 chars).
func ShortServiceTag(serviceID string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(serviceID) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() == 8 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "svc"
	}
	return b.String()
}

// VIPName returns deterministic FortiOS VIP object name for one service + extPort + single proto.
func VIPName(serviceID string, extPort int, proto string) string {
	return fmt.Sprintf("idc-%s-%d-%s", ShortServiceTag(serviceID), extPort, proto)
}

// SanitizeToken strips whitespace/newlines from user text inputs cleanly.
func TrimInput(m map[string]string, key string) string {
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[key])
}
