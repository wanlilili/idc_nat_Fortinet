package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

const (
	kvKeyDNSAuditCfg   = "cfg:dns_audit"
	kvKeyDNSAuditState = "obs:dns_audit_state"
	kvKeyDNSAuditAlert = "obs:dns_audit_alerts"
	lockKeyDNSAudit    = "lock:dns_audit_scan"

	defaultAuditPollIntervalSec = 60
	defaultAuditCooldownMin     = 15
	maxDNSAuditAlerts           = 120
	maxAuditKVBytes             = 58000 // safely under host 64 KiB KV value cap
)

var defaultAuditRules = []string{
	"weixin",
	"wechat",
	"weibo",
	"douyin",
	"xiaohongshu",
	"zhihu",
	"bilibili",
	"kuaishou",
	"tieba",
	"gov.cn",
	"mil.cn",
}

// AuditRecipient identifies an administrator user who receives in-app / email / bound-TG notifications via notify.send.
type AuditRecipient struct {
	UserID  string `json:"user_id"`
	Email   string `json:"email,omitempty"`
	AddedAt string `json:"added_at,omitempty"`
}

// DNSAuditConfig stores operator-configured domain auditing rules and notification channels.
type DNSAuditConfig struct {
	Enabled          bool             `json:"enabled"`
	EnableDNS        bool             `json:"enable_dns"`
	EnableSNI        bool             `json:"enable_sni"`
	PollIntervalSec  int              `json:"poll_interval_sec"`
	CooldownMin      int              `json:"cooldown_min"`
	Rules            []string         `json:"rules"`
	IgnoreDomains    []string         `json:"ignore_domains,omitempty"`
	NotifyInbox      bool             `json:"notify_inbox"`
	Recipients       []AuditRecipient `json:"recipients,omitempty"`
	TelegramBotToken string           `json:"telegram_bot_token,omitempty"`
	TelegramChatID   string           `json:"telegram_chat_id,omitempty"`
	UpdatedAt        string           `json:"updated_at,omitempty"`
}

// GatewayLogCursor tracks the highest FortiOS eventtime seen per gateway and log source.
type GatewayLogCursor struct {
	LastDNSEventTime int64  `json:"last_dns_event_time,omitempty"`
	LastWebEventTime int64  `json:"last_web_event_time,omitempty"`
	LastScannedAt    string `json:"last_scanned_at,omitempty"`
	LastError        string `json:"last_error,omitempty"`
}

// DNSAuditRuntimeState persists polling throttles, cursors, and push cooldown windows.
type DNSAuditRuntimeState struct {
	LastTickRunUnix int64                       `json:"last_tick_run_unix,omitempty"`
	LastScanAt      string                      `json:"last_scan_at,omitempty"`
	LastScanSummary string                      `json:"last_scan_summary,omitempty"`
	LastError       string                      `json:"last_error,omitempty"`
	GatewayCursors  map[string]GatewayLogCursor `json:"gateway_cursors,omitempty"`
	LastNotifyByKey map[string]int64            `json:"last_notify_by_key,omitempty"`
}

// DNSAuditAlert records a domain audit finding linked back to its source server.
type DNSAuditAlert struct {
	ID            string `json:"id"`
	GatewayID     string `json:"gateway_id"`
	GatewayName   string `json:"gateway_name"`
	Source        string `json:"source"` // "dns" or "sni"
	ServiceID     string `json:"service_id,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	VMID          int32  `json:"vmid,omitempty"`
	NodeName      string `json:"node_name,omitempty"`
	UserEmail     string `json:"user_email,omitempty"`
	SrcIP         string `json:"src_ip"`
	SrcMAC        string `json:"src_mac,omitempty"`
	Domain        string `json:"domain"`
	MatchedRule   string `json:"matched_rule"`
	Action        string `json:"action,omitempty"`
	FirstSeen     string `json:"first_seen"`
	LastSeen      string `json:"last_seen"`
	LastEventTime int64  `json:"last_event_time"`
	Hits          int    `json:"hits"`
	Acknowledged  bool   `json:"acknowledged"`
	AckedBy       string `json:"acked_by,omitempty"`
	AckedAt       string `json:"acked_at,omitempty"`
}

// DNSAuditScanResult summarizes one audit polling run.
type DNSAuditScanResult struct {
	Skipped       bool
	Message       string
	GatewaysTotal int
	GatewaysOK    int
	LogsScanned   int
	NewAlerts     int
	UpdatedAlerts int
	NotifiedCount int
	NotifyStatus  string
	Errors        []string
}

func defaultDNSAuditConfig() DNSAuditConfig {
	rules := make([]string, len(defaultAuditRules))
	copy(rules, defaultAuditRules)
	return DNSAuditConfig{
		Enabled:         true,
		EnableDNS:       true,
		EnableSNI:       true,
		PollIntervalSec: defaultAuditPollIntervalSec,
		CooldownMin:     defaultAuditCooldownMin,
		Rules:           rules,
		NotifyInbox:     true,
	}
}

func normalizeDNSAuditConfig(c DNSAuditConfig) DNSAuditConfig {
	if c.PollIntervalSec <= 0 {
		c.PollIntervalSec = defaultAuditPollIntervalSec
	} else if c.PollIntervalSec < 30 {
		c.PollIntervalSec = 30
	} else if c.PollIntervalSec > 3600 {
		c.PollIntervalSec = 3600
	}
	if c.CooldownMin <= 0 {
		c.CooldownMin = defaultAuditCooldownMin
	} else if c.CooldownMin > 1440 {
		c.CooldownMin = 1440
	}
	c.Rules = cleanAuditPatternList(c.Rules)
	c.IgnoreDomains = cleanAuditPatternList(c.IgnoreDomains)
	c.TelegramBotToken = strings.TrimSpace(c.TelegramBotToken)
	c.TelegramChatID = strings.TrimSpace(c.TelegramChatID)

	seenRec := map[string]bool{}
	var cleanRec []AuditRecipient
	for _, r := range c.Recipients {
		uid := strings.TrimSpace(r.UserID)
		if uid == "" || seenRec[uid] {
			continue
		}
		seenRec[uid] = true
		r.UserID = uid
		r.Email = strings.TrimSpace(r.Email)
		cleanRec = append(cleanRec, r)
	}
	c.Recipients = cleanRec
	return c
}

func cleanAuditPatternList(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range items {
		p := strings.ToLower(strings.TrimSpace(item))
		p = strings.TrimRight(p, ".")
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func parseDNSAuditConfigRaw(raw string, ok bool) DNSAuditConfig {
	if !ok || raw == "" {
		return defaultDNSAuditConfig()
	}
	var c DNSAuditConfig
	if json.Unmarshal([]byte(raw), &c) != nil {
		return defaultDNSAuditConfig()
	}
	return normalizeDNSAuditConfig(c)
}

func loadDNSAuditConfig() DNSAuditConfig {
	raw, ok, err := host.KVGet(kvKeyDNSAuditCfg)
	if err != nil {
		return defaultDNSAuditConfig()
	}
	return parseDNSAuditConfigRaw(raw, ok)
}

func saveDNSAuditConfig(c DNSAuditConfig) error {
	c = normalizeDNSAuditConfig(c)
	c.UpdatedAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return host.KVSet(kvKeyDNSAuditCfg, string(b))
}

func parseDNSAuditStateRaw(raw string, ok bool) DNSAuditRuntimeState {
	st := DNSAuditRuntimeState{
		GatewayCursors:  map[string]GatewayLogCursor{},
		LastNotifyByKey: map[string]int64{},
	}
	if ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &st)
	}
	if st.GatewayCursors == nil {
		st.GatewayCursors = map[string]GatewayLogCursor{}
	}
	if st.LastNotifyByKey == nil {
		st.LastNotifyByKey = map[string]int64{}
	}
	return st
}

func loadDNSAuditState() DNSAuditRuntimeState {
	raw, ok, err := host.KVGet(kvKeyDNSAuditState)
	if err != nil {
		return parseDNSAuditStateRaw("", false)
	}
	return parseDNSAuditStateRaw(raw, ok)
}

func saveDNSAuditState(st DNSAuditRuntimeState) error {
	nowUnix := nowUTC().Unix()
	for k, ts := range st.LastNotifyByKey {
		if nowUnix-ts > 86400 {
			delete(st.LastNotifyByKey, k)
		}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return host.KVSet(kvKeyDNSAuditState, string(b))
}

func parseDNSAuditAlertsRaw(raw string, ok bool) []DNSAuditAlert {
	if !ok || raw == "" {
		return nil
	}
	var out []DNSAuditAlert
	if json.Unmarshal([]byte(raw), &out) != nil {
		return nil
	}
	return out
}

func loadDNSAuditAlerts() []DNSAuditAlert {
	raw, ok, err := host.KVGet(kvKeyDNSAuditAlert)
	if err != nil {
		return nil
	}
	return parseDNSAuditAlertsRaw(raw, ok)
}

func saveDNSAuditAlerts(alerts []DNSAuditAlert) error {
	sort.SliceStable(alerts, func(i, j int) bool {
		if alerts[i].Acknowledged != alerts[j].Acknowledged {
			return !alerts[i].Acknowledged
		}
		if alerts[i].LastEventTime != alerts[j].LastEventTime {
			return alerts[i].LastEventTime > alerts[j].LastEventTime
		}
		return alerts[i].LastSeen > alerts[j].LastSeen
	})
	if len(alerts) > maxDNSAuditAlerts {
		alerts = alerts[:maxDNSAuditAlerts]
	}
	for len(alerts) > 0 {
		b, err := json.Marshal(alerts)
		if err != nil {
			return err
		}
		if len(b) <= maxAuditKVBytes {
			return host.KVSet(kvKeyDNSAuditAlert, string(b))
		}
		// Drop oldest entry from tail to keep KV payload safely under host 64 KiB cap.
		alerts = alerts[:len(alerts)-1]
	}
	return host.KVSet(kvKeyDNSAuditAlert, "[]")
}

// normalizeAuditDomain standardizes DNS qname or HTTPS SNI hostname and discards invalid tokens.
func normalizeAuditDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(d, "://") {
		if u, err := url.Parse(d); err == nil && u.Hostname() != "" {
			d = strings.ToLower(u.Hostname())
		}
	}
	if i := strings.IndexByte(d, ':'); i >= 0 && !strings.Contains(d, "::") {
		// Strip trailing :port on hostnames while keeping IPv6 intact (if any).
		if _, err := netip.ParseAddr(d); err != nil {
			d = d[:i]
		}
	}
	d = strings.Trim(d, ". ")
	if d == "" {
		return ""
	}
	hasAlphaNum := false
	for _, r := range d {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			hasAlphaNum = true
			break
		}
	}
	if !hasAlphaNum {
		return ""
	}
	return d
}

func matchesDomainSuffix(dom, pat string) bool {
	p := strings.ToLower(strings.TrimSpace(pat))
	p = strings.TrimPrefix(p, "*.")
	p = strings.Trim(p, ".")
	if p == "" || dom == "" {
		return false
	}
	return dom == p || strings.HasSuffix(dom, "."+p)
}

func isDomainIgnored(dom string, ignores []string) bool {
	for _, ig := range ignores {
		if matchesDomainSuffix(dom, ig) {
			return true
		}
	}
	return false
}

// matchAuditRule checks a normalized domain against ignore list then audit rules.
// Rules containing "." match by domain suffix (handling optional "*." prefix); bare keywords match by substring.
func matchAuditRule(dom string, rules, ignores []string) (string, bool) {
	if dom == "" || isDomainIgnored(dom, ignores) {
		return "", false
	}
	for _, rule := range rules {
		orig := strings.ToLower(strings.TrimSpace(rule))
		clean := strings.TrimPrefix(orig, "*.")
		clean = strings.Trim(clean, ".")
		if clean == "" {
			continue
		}
		if strings.Contains(clean, ".") {
			if dom == clean || strings.HasSuffix(dom, "."+clean) {
				return orig, true
			}
		} else {
			if strings.Contains(dom, clean) {
				return orig, true
			}
		}
	}
	return "", false
}

// ServiceRef identifies a server resolved from an internal/public source IP in firewall logs.
type ServiceRef struct {
	ServiceID string
	Hostname  string
	VMID      int32
	NodeName  string
	UserEmail string
}

type v6PrefixRef struct {
	prefix netip.Prefix
	ref    ServiceRef
}

// ServiceIPIndex maps exact IPv4/IPv6 addresses and pure delegated IPv6 prefixes to servers.
type ServiceIPIndex struct {
	exactIPs          map[netip.Addr]ServiceRef
	delegatedPrefixes []v6PrefixRef
}

func buildServiceIPIndex() *ServiceIPIndex {
	idx := &ServiceIPIndex{
		exactIPs: map[netip.Addr]ServiceRef{},
	}

	nodeNames := map[string]string{}
	if nodes, _, ok := loadCachedNodes(); ok {
		for _, n := range nodes {
			nodeNames[n.ID] = n.Name
		}
	}

	var allServices []sdk.Service
	const pageSize = 500
	for page := 0; page < 4; page++ {
		batch, total, err := host.Services("", pageSize, page*pageSize)
		if err != nil {
			break
		}
		allServices = append(allServices, batch...)
		if len(batch) < pageSize || (total > 0 && len(allServices) >= total) {
			break
		}
	}

	svcMap := map[string]sdk.Service{}
	for _, s := range allServices {
		svcMap[s.ID] = s
	}

	for _, s := range allServices {
		nodeName := strings.TrimSpace(s.Node.Name)
		if nodeName == "" {
			nodeName = nodeNames[s.Node.ID]
		}
		ref := ServiceRef{
			ServiceID: s.ID,
			Hostname:  s.Hostname,
			VMID:      s.VMID,
			NodeName:  nodeName,
			UserEmail: s.UserEmail,
		}
		for _, raw4 := range s.IPv4 {
			if addr, ok := parseBareOrHostIP(raw4); ok {
				idx.exactIPs[addr] = ref
			}
		}
		for _, raw6 := range s.IPv6 {
			tok := strings.TrimSpace(raw6)
			if tok == "" {
				continue
			}
			if p, err := netip.ParsePrefix(tok); err == nil {
				// Critical guard: PVE stores guest IPv6 with subnet length like :8003/113 (non-zero host bits).
				// Treat host-annotated CIDRs and /128 strictly as exact single-host addresses, never as a whole prefix.
				if p.Bits() == 128 || p.Addr() != p.Masked().Addr() {
					idx.exactIPs[p.Addr().Unmap()] = ref
				} else {
					idx.delegatedPrefixes = append(idx.delegatedPrefixes, v6PrefixRef{prefix: p, ref: ref})
				}
			} else if addr, err := netip.ParseAddr(tok); err == nil {
				idx.exactIPs[addr.Unmap()] = ref
			}
		}
	}

	// Fallback / enrichment from KV NAT states (in case host Service slice lacked internal IP or Service listing had fewer entries).
	if states, err := loadAllServiceStates(); err == nil {
		for _, st := range states {
			if st == nil {
				continue
			}
			ref := ServiceRef{
				ServiceID: st.ServiceID,
				Hostname:  st.Hostname,
				VMID:      st.VMID,
				UserEmail: st.UserEmail,
			}
			if s, ok := svcMap[st.ServiceID]; ok {
				if ref.Hostname == "" {
					ref.Hostname = s.Hostname
				}
				if ref.VMID == 0 {
					ref.VMID = s.VMID
				}
				if ref.UserEmail == "" {
					ref.UserEmail = s.UserEmail
				}
				ref.NodeName = emptyFallback(s.Node.Name, nodeNames[s.Node.ID])
			}
			if addr, ok := parseBareOrHostIP(st.InternalIP); ok {
				if _, exists := idx.exactIPs[addr]; !exists {
					idx.exactIPs[addr] = ref
				}
			}
		}
	}
	return idx
}

func parseBareOrHostIP(raw string) (netip.Addr, bool) {
	tok := strings.TrimSpace(raw)
	if tok == "" {
		return netip.Addr{}, false
	}
	if p, err := netip.ParsePrefix(tok); err == nil {
		return p.Addr().Unmap(), true
	}
	if addr, err := netip.ParseAddr(tok); err == nil {
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}

// Lookup resolves a log source IP to its server metadata, falling back gracefully when unmatched.
func (idx *ServiceIPIndex) Lookup(rawIP string) ServiceRef {
	addr, ok := parseBareOrHostIP(rawIP)
	if !ok {
		return ServiceRef{Hostname: "未纳管主机"}
	}
	if idx != nil {
		if ref, found := idx.exactIPs[addr]; found {
			if strings.TrimSpace(ref.Hostname) == "" {
				ref.Hostname = ref.ServiceID
			}
			return ref
		}
		if addr.Is6() {
			bestBits := -1
			var best ServiceRef
			for _, pr := range idx.delegatedPrefixes {
				if pr.prefix.Contains(addr) && pr.prefix.Bits() > bestBits {
					bestBits = pr.prefix.Bits()
					best = pr.ref
				}
			}
			if bestBits >= 0 {
				if strings.TrimSpace(best.Hostname) == "" {
					best.Hostname = best.ServiceID
				}
				return best
			}
		}
	}
	return ServiceRef{Hostname: "未纳管主机"}
}

type auditLogCandidate struct {
	Source    string
	SrcIP     string
	SrcIntf   string
	SrcMAC    string
	Domain    string
	Rule      string
	Action    string
	EventTime int64
	SeenAt    string
	SessionID int64
}

// HandleDNSAuditTick handles scheduled background 15s ticks without tripping host circuit breaker on transient errors.
func HandleDNSAuditTick(cfg *Settings) *sdk.Response {
	nowUnix := nowUTC().Unix()
	RefreshNodesCacheIfStale(nowUnix)
	res, err := RunDNSAuditScan(cfg, false)
	if err != nil {
		host.Log("warn", "dns audit tick error: "+err.Error())
	} else if res != nil && len(res.Errors) > 0 {
		host.Log("warn", "dns audit scan partial errors: "+strings.Join(res.Errors, "; "))
	}
	RefreshPlansCacheIfStale(nowUnix)
	RefreshHealthCacheIfStale(cfg, nowUnix)
	return &sdk.Response{}
}

// RunDNSAuditScan polls enabled FortiGate gateways for DNS & WebFilter logs, attributes them to servers, and dispatches alerts.
func RunDNSAuditScan(cfg *Settings, manual bool) (*DNSAuditScanResult, error) {
	if cfg == nil {
		return nil, errors.New("配置不能为空")
	}
	acq, tok, err := host.LockAcquire(lockKeyDNSAudit, 45)
	if err != nil {
		if !manual {
			return &DNSAuditScanResult{Skipped: true, Message: err.Error()}, nil
		}
		return nil, fmt.Errorf("获取审计巡检锁失败: %w", err)
	}
	if !acq {
		if !manual {
			return &DNSAuditScanResult{Skipped: true, Message: "巡检正在执行"}, nil
		}
		return nil, errors.New("后台巡检正在运行，请稍后重试")
	}
	defer func() {
		_ = host.LockRelease(lockKeyDNSAudit, tok)
	}()

	auditCfg := loadDNSAuditConfig()
	state := loadDNSAuditState()
	now := nowUTC()
	nowUnix := now.Unix()
	nowStr := now.Format("2006-01-02 15:04:05 UTC")

	if !manual {
		if !auditCfg.Enabled || (!auditCfg.EnableDNS && !auditCfg.EnableSNI) {
			return &DNSAuditScanResult{Skipped: true, Message: "审计已关闭"}, nil
		}
		if state.LastTickRunUnix > 0 && nowUnix-state.LastTickRunUnix < int64(auditCfg.PollIntervalSec) {
			return &DNSAuditScanResult{Skipped: true, Message: "未到巡检间隔"}, nil
		}
		state.LastTickRunUnix = nowUnix
		_ = saveDNSAuditState(state)
	} else {
		state.LastTickRunUnix = nowUnix
	}

	gws := loadAllGateways(cfg)
	ipIdx := buildServiceIPIndex()
	alerts := loadDNSAuditAlerts()

	res := &DNSAuditScanResult{}
	var pendingNotify []DNSAuditAlert
	pendingSeen := map[string]bool{}
	cooldownWindow := int64(auditCfg.CooldownMin) * 60

	for i := range gws {
		gw := &gws[i]
		if !gw.Enabled || gw.ReadyForAPI() != nil {
			continue
		}
		res.GatewaysTotal++
		fc, err := newFortiClientForGateway(gw)
		if err != nil {
			msg := fmt.Sprintf("%s：%s", gw.Name, err.Error())
			res.Errors = append(res.Errors, msg)
			cur := state.GatewayCursors[gw.ID]
			cur.LastError = err.Error()
			cur.LastScannedAt = nowStr
			state.GatewayCursors[gw.ID] = cur
			continue
		}

		cur := state.GatewayCursors[gw.ID]
		extIntf := gw.EffectiveExtInterface()
		cutoffNano := now.Add(-time.Hour).UnixNano()
		var gwErrs []string

		// 1. Plaintext DNS logs
		dnsCandidates := map[string]auditLogCandidate{}
		dnsMaxET := cur.LastDNSEventTime
		if auditCfg.EnableDNS {
			logs, lErr := fc.ListDNSLogs(200)
			if lErr != nil {
				gwErrs = append(gwErrs, lErr.Error())
			} else {
				res.LogsScanned += len(logs)
				isFirstAuto := !manual && cur.LastDNSEventTime == 0
				for _, entry := range logs {
					et := int64(entry.EventTime)
					if et > dnsMaxET {
						dnsMaxET = et
					}
					if et <= cur.LastDNSEventTime {
						continue
					}
					if isFirstAuto && et > 0 && et < cutoffNano {
						continue
					}
					if entry.SrcIntf != "" && strings.EqualFold(strings.TrimSpace(entry.SrcIntf), extIntf) {
						continue
					}
					dom := normalizeAuditDomain(entry.QName)
					if dom == "" {
						continue
					}
					rule, matched := matchAuditRule(dom, auditCfg.Rules, auditCfg.IgnoreDomains)
					if !matched {
						continue
					}
					seenAt := formatLogTime(entry.Date, entry.Time, nowStr)
					sess := int64(entry.SessionID)
					if sess == 0 {
						sess = int64(entry.XID)
					}
					batchKey := fmt.Sprintf("dns|%s|%s|%d", strings.TrimSpace(entry.SrcIP), dom, sess)
					action := strings.ToLower(strings.TrimSpace(entry.Action))
					if existing, ok := dnsCandidates[batchKey]; ok {
						if existing.Action != "block" && action == "block" {
							existing.Action = action
						}
						if et > existing.EventTime {
							existing.EventTime = et
							existing.SeenAt = seenAt
						}
						if existing.SrcMAC == "" && entry.SrcMAC != "" {
							existing.SrcMAC = entry.SrcMAC
						}
						dnsCandidates[batchKey] = existing
					} else {
						if action == "" {
							action = strings.ToLower(strings.TrimSpace(entry.EventType))
						}
						dnsCandidates[batchKey] = auditLogCandidate{
							Source:    "dns",
							SrcIP:     strings.TrimSpace(entry.SrcIP),
							SrcIntf:   strings.TrimSpace(entry.SrcIntf),
							SrcMAC:    strings.TrimSpace(entry.SrcMAC),
							Domain:    dom,
							Rule:      rule,
							Action:    emptyFallback(action, "log"),
							EventTime: et,
							SeenAt:    seenAt,
							SessionID: sess,
						}
					}
				}
			}
		}

		// 2. HTTPS SNI / WebFilter logs
		sniCandidates := map[string]auditLogCandidate{}
		webMaxET := cur.LastWebEventTime
		if auditCfg.EnableSNI {
			logs, lErr := fc.ListWebFilterLogs(200)
			if lErr != nil {
				gwErrs = append(gwErrs, lErr.Error())
			} else {
				res.LogsScanned += len(logs)
				isFirstAuto := !manual && cur.LastWebEventTime == 0
				for _, entry := range logs {
					et := int64(entry.EventTime)
					if et > webMaxET {
						webMaxET = et
					}
					if et <= cur.LastWebEventTime {
						continue
					}
					if isFirstAuto && et > 0 && et < cutoffNano {
						continue
					}
					if entry.SrcIntf != "" && strings.EqualFold(strings.TrimSpace(entry.SrcIntf), extIntf) {
						continue
					}
					dom := normalizeAuditDomain(entry.Hostname)
					if dom == "" {
						dom = normalizeAuditDomain(entry.URL)
					}
					if dom == "" {
						continue
					}
					rule, matched := matchAuditRule(dom, auditCfg.Rules, auditCfg.IgnoreDomains)
					if !matched {
						continue
					}
					seenAt := formatLogTime(entry.Date, entry.Time, nowStr)
					sess := int64(entry.SessionID)
					batchKey := fmt.Sprintf("sni|%s|%s|%d", strings.TrimSpace(entry.SrcIP), dom, sess)
					action := strings.ToLower(strings.TrimSpace(entry.Action))
					if existing, ok := sniCandidates[batchKey]; ok {
						if existing.Action != "block" && action == "block" {
							existing.Action = action
						}
						if et > existing.EventTime {
							existing.EventTime = et
							existing.SeenAt = seenAt
						}
						sniCandidates[batchKey] = existing
					} else {
						sniCandidates[batchKey] = auditLogCandidate{
							Source:    "sni",
							SrcIP:     strings.TrimSpace(entry.SrcIP),
							SrcIntf:   strings.TrimSpace(entry.SrcIntf),
							Domain:    dom,
							Rule:      rule,
							Action:    emptyFallback(action, "log"),
							EventTime: et,
							SeenAt:    seenAt,
							SessionID: sess,
						}
					}
				}
			}
		}

		// Merge candidates into persistent alert store.
		var allCand []auditLogCandidate
		for _, c := range dnsCandidates {
			allCand = append(allCand, c)
		}
		for _, c := range sniCandidates {
			allCand = append(allCand, c)
		}
		sort.Slice(allCand, func(a, b int) bool { return allCand[a].EventTime < allCand[b].EventTime })

		for _, c := range allCand {
			ref := ipIdx.Lookup(c.SrcIP)
			alert, isNew := upsertAuditAlert(&alerts, gw, c, ref)
			if isNew {
				res.NewAlerts++
			} else {
				res.UpdatedAlerts++
			}
			serverKey := emptyFallback(ref.ServiceID, c.SrcIP)
			coolKey := gw.ID + "|" + serverKey + "|" + strings.ToLower(c.Rule)
			lastSent := state.LastNotifyByKey[coolKey]
			if (lastSent == 0 || nowUnix-lastSent >= cooldownWindow) && !pendingSeen[alert.ID] {
				pendingSeen[alert.ID] = true
				pendingNotify = append(pendingNotify, alert)
			}
		}

		cur.LastDNSEventTime = dnsMaxET
		cur.LastWebEventTime = webMaxET
		cur.LastScannedAt = nowStr
		if len(gwErrs) > 0 {
			cur.LastError = strings.Join(gwErrs, "; ")
			res.Errors = append(res.Errors, fmt.Sprintf("%s：%s", gw.Name, cur.LastError))
		} else {
			cur.LastError = ""
			res.GatewaysOK++
		}
		state.GatewayCursors[gw.ID] = cur
	}

	if err := saveDNSAuditAlerts(alerts); err != nil {
		return nil, fmt.Errorf("保存审计告警失败: %w", err)
	}

	if len(pendingNotify) > 0 {
		notified, statusMsg := dispatchAuditAlerts(cfg, &auditCfg, pendingNotify)
		res.NotifiedCount = notified
		res.NotifyStatus = statusMsg
		if notified > 0 {
			for _, a := range pendingNotify {
				serverKey := emptyFallback(a.ServiceID, a.SrcIP)
				coolKey := a.GatewayID + "|" + serverKey + "|" + strings.ToLower(a.MatchedRule)
				state.LastNotifyByKey[coolKey] = nowUnix
			}
		}
	}

	state.LastScanAt = nowStr
	state.LastError = strings.Join(res.Errors, "; ")
	state.LastScanSummary = fmt.Sprintf("检查 %d 台网关，读取 %d 条日志，新增 %d 条、合并 %d 条告警",
		res.GatewaysTotal, res.LogsScanned, res.NewAlerts, res.UpdatedAlerts)
	if len(res.Errors) > 0 {
		state.LastScanSummary += " · 异常：" + state.LastError
	}
	res.Message = state.LastScanSummary
	if err := saveDNSAuditState(state); err != nil {
		return nil, fmt.Errorf("保存审计巡检状态失败: %w", err)
	}

	if res.NewAlerts > 0 {
		first := pendingNotify
		var topHost, topDom string
		if len(first) > 0 {
			topHost = first[0].Hostname
			topDom = first[0].Domain
		} else if len(alerts) > 0 {
			topHost = alerts[0].Hostname
			topDom = alerts[0].Domain
		}
		host.Audit("nat.dns_audit.alert", "audit", "", fmt.Sprintf("新增 %d 条域名审计告警 · 示例 %s -> %s", res.NewAlerts, topHost, topDom), "ok")
		appendAuditLogWithGw("system", "", topHost, "", "", "域名审计告警", fmt.Sprintf("新增 %d 条违规告警，示例 %s 访问 %s", res.NewAlerts, topHost, topDom), "danger")
	}

	return res, nil
}

func upsertAuditAlert(alerts *[]DNSAuditAlert, gw *FortiGateway, c auditLogCandidate, ref ServiceRef) (DNSAuditAlert, bool) {
	for i := range *alerts {
		a := &(*alerts)[i]
		if a.Acknowledged {
			continue
		}
		if a.GatewayID == gw.ID && a.SrcIP == c.SrcIP && a.Domain == c.Domain && a.Source == c.Source {
			a.Hits++
			a.LastSeen = c.SeenAt
			if c.EventTime > a.LastEventTime {
				a.LastEventTime = c.EventTime
			}
			if a.Action != "block" && c.Action == "block" {
				a.Action = c.Action
			} else if c.Action != "" && a.Action == "" {
				a.Action = c.Action
			}
			if a.ServiceID == "" && ref.ServiceID != "" {
				a.ServiceID = ref.ServiceID
				a.Hostname = ref.Hostname
				a.VMID = ref.VMID
				a.NodeName = ref.NodeName
				a.UserEmail = ref.UserEmail
			}
			if a.SrcMAC == "" && c.SrcMAC != "" {
				a.SrcMAC = c.SrcMAC
			}
			return *a, false
		}
	}

	created := DNSAuditAlert{
		ID:            randomID("aud"),
		GatewayID:     gw.ID,
		GatewayName:   gw.Name,
		Source:        c.Source,
		ServiceID:     ref.ServiceID,
		Hostname:      ref.Hostname,
		VMID:          ref.VMID,
		NodeName:      ref.NodeName,
		UserEmail:     ref.UserEmail,
		SrcIP:         c.SrcIP,
		SrcMAC:        c.SrcMAC,
		Domain:        c.Domain,
		MatchedRule:   c.Rule,
		Action:        c.Action,
		FirstSeen:     c.SeenAt,
		LastSeen:      c.SeenAt,
		LastEventTime: c.EventTime,
		Hits:          1,
	}
	*alerts = append([]DNSAuditAlert{created}, *alerts...)
	return created, true
}

func formatLogTime(dateStr, timeStr, fallback string) string {
	d := strings.TrimSpace(dateStr)
	t := strings.TrimSpace(timeStr)
	if d != "" && t != "" {
		return d + " " + t
	}
	return fallback
}

func formatAuditSummaryMessage(alerts []DNSAuditAlert) (string, string) {
	title := fmt.Sprintf("域名审计告警：发现 %d 项敏感域名访问", len(alerts))
	if len(alerts) == 1 {
		a := alerts[0]
		title = fmt.Sprintf("域名审计告警：%s 访问 %s", a.Hostname, a.Domain)
	}
	if r := []rune(title); len(r) > 180 {
		title = string(r[:180])
	}

	var sb strings.Builder
	maxItems := len(alerts)
	if maxItems > 8 {
		maxItems = 8
	}
	for i := 0; i < maxItems; i++ {
		a := alerts[i]
		srcLabel := "明文DNS"
		if a.Source == "sni" {
			srcLabel = "HTTPS SNI"
		}
		actLabel := "已放行"
		if a.Action == "block" || a.Action == "blocked" {
			actLabel = "已拦截"
		}
		srvInfo := a.Hostname
		if a.VMID > 0 {
			srvInfo = fmt.Sprintf("%s VM%d", srvInfo, a.VMID)
		}
		if a.NodeName != "" {
			srvInfo = a.NodeName + " · " + srvInfo
		}
		owner := emptyFallback(a.UserEmail, "未绑定用户")
		sb.WriteString(fmt.Sprintf("%d. 服务器：%s · 用户：%s · 源IP：%s · 域名：%s · 规则：%s · 来源：%s · 动作：%s · 网关：%s · 时间：%s\n",
			i+1, srvInfo, owner, a.SrcIP, a.Domain, a.MatchedRule, srcLabel, actLabel, a.GatewayName, a.LastSeen))
	}
	if len(alerts) > maxItems {
		sb.WriteString(fmt.Sprintf("另有 %d 条记录，请前往控制台插件管理页查看详情。", len(alerts)-maxItems))
	}
	body := strings.TrimSpace(sb.String())
	if r := []rune(body); len(r) > 3800 {
		body = string(r[:3800])
	}
	return title, body
}

func dispatchAuditAlerts(cfg *Settings, auditCfg *DNSAuditConfig, alerts []DNSAuditAlert) (int, string) {
	if len(alerts) == 0 {
		return 0, ""
	}
	title, body := formatAuditSummaryMessage(alerts)
	sent := 0
	var notes []string

	if auditCfg.NotifyInbox && len(auditCfg.Recipients) > 0 {
		okCnt, failCnt := 0, 0
		var lastErr string
		for _, rec := range auditCfg.Recipients {
			if err := host.NotifySend(rec.UserID, "dns_audit_alert", title, body); err != nil {
				failCnt++
				lastErr = err.Error()
				host.Log("warn", fmt.Sprintf("notify.send failed for %s: %s", rec.UserID, lastErr))
			} else {
				okCnt++
				sent++
			}
		}
		if okCnt > 0 {
			notes = append(notes, fmt.Sprintf("站内通知中心已推送 %d 位管理员", okCnt))
		}
		if failCnt > 0 {
			notes = append(notes, fmt.Sprintf("站内推送失败 %d 次：%s", failCnt, lastErr))
		}
	}

	if cfg != nil && strings.TrimSpace(cfg.AuditWebhookURL) != "" {
		if err := sendExternalWebhook(cfg.AuditWebhookURL, cfg.FortigateCAPEM, auditCfg, title, body, alerts); err != nil {
			host.Log("warn", "audit webhook send failed: "+err.Error())
			notes = append(notes, "外部推送失败："+err.Error())
		} else {
			sent++
			notes = append(notes, "外部 Webhook 已送达")
		}
	}
	return sent, strings.Join(notes, "；")
}

func sendExternalWebhook(rawURL, caPEM string, auditCfg *DNSAuditConfig, title, body string, alerts []DNSAuditAlert) error {
	targetURL := strings.TrimSpace(rawURL)
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("外部推送地址无效")
	}
	hostLow := strings.ToLower(u.Hostname())
	textAll := title + "\n" + body

	var payload any
	switch {
	case hostLow == "api.telegram.org":
		if !strings.Contains(u.Path, "/bot") && auditCfg != nil && auditCfg.TelegramBotToken != "" {
			targetURL = fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", auditCfg.TelegramBotToken)
		}
		m := map[string]any{
			"text": textAll,
		}
		if auditCfg != nil && auditCfg.TelegramChatID != "" {
			m["chat_id"] = auditCfg.TelegramChatID
		}
		payload = m

	case strings.Contains(hostLow, "dingtalk.com"):
		payload = map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": textAll},
		}

	case strings.Contains(hostLow, "feishu.cn") || strings.Contains(hostLow, "larksuite.com"):
		payload = map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": textAll},
		}

	case strings.Contains(hostLow, "qyapi.weixin.qq.com"):
		payload = map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": textAll},
		}

	default:
		payload = map[string]any{
			"event":   "dns_audit_alert",
			"title":   title,
			"summary": body,
			"count":   len(alerts),
			"alerts":  alerts,
		}
	}

	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	hdr := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}
	status, respBody, err := host.HTTP("POST", targetURL, hdr, string(b), caPEM, 10000)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		if len(respBody) > 160 {
			respBody = respBody[:160]
		}
		return fmt.Errorf("HTTP %d %s", status, strings.TrimSpace(respBody))
	}
	return nil
}

// SendTestAuditNotification dispatches a synthetic audit alert to configured in-app and optional webhook channels.
func SendTestAuditNotification(cfg *Settings) (string, error) {
	auditCfg := loadDNSAuditConfig()
	if (!auditCfg.NotifyInbox || len(auditCfg.Recipients) == 0) && (cfg == nil || strings.TrimSpace(cfg.AuditWebhookURL) == "") {
		return "", errors.New("请先绑定站内通知接收人或填写外部推送地址")
	}
	sample := []DNSAuditAlert{{
		ID:          "aud-test",
		GatewayID:   "default",
		GatewayName: "默认网关",
		Source:      "dns",
		ServiceID:   "sample-service",
		Hostname:    "audit-probe-vm",
		VMID:        101,
		UserEmail:   "ops@example.com",
		SrcIP:       "100.64.100.10",
		Domain:      "weixin.qq.com",
		MatchedRule: "weixin",
		Action:      "block",
		LastSeen:    nowUTC().Format("2006-01-02 15:04:05 UTC"),
		Hits:        1,
	}}
	sent, msg := dispatchAuditAlerts(cfg, &auditCfg, sample)
	if sent == 0 {
		return "", errors.New(emptyFallback(msg, "告警测试发送失败，请检查接收人或推送地址"))
	}
	return emptyFallback(msg, fmt.Sprintf("测试告警已成功推送，共触达 %d 个目标", sent)), nil
}

func BindAuditRecipient(userID, email string) (bool, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return false, errors.New("当前账号缺少用户标识，无法绑定")
	}
	auditCfg := loadDNSAuditConfig()
	for i := range auditCfg.Recipients {
		if auditCfg.Recipients[i].UserID == uid {
			if email != "" && auditCfg.Recipients[i].Email != email {
				auditCfg.Recipients[i].Email = email
				return false, saveDNSAuditConfig(auditCfg)
			}
			return false, nil
		}
	}
	auditCfg.Recipients = append(auditCfg.Recipients, AuditRecipient{
		UserID:  uid,
		Email:   strings.TrimSpace(email),
		AddedAt: nowUTC().Format("2006-01-02 15:04:05 UTC"),
	})
	return true, saveDNSAuditConfig(auditCfg)
}

func RemoveAuditRecipient(userID string) (bool, error) {
	uid := strings.TrimSpace(userID)
	auditCfg := loadDNSAuditConfig()
	var next []AuditRecipient
	removed := false
	for _, r := range auditCfg.Recipients {
		if r.UserID == uid {
			removed = true
			continue
		}
		next = append(next, r)
	}
	if !removed {
		return false, nil
	}
	auditCfg.Recipients = next
	return true, saveDNSAuditConfig(auditCfg)
}

func AckAuditAlert(id, actor string) (bool, error) {
	alerts := loadDNSAuditAlerts()
	nowStr := nowUTC().Format("2006-01-02 15:04:05 UTC")
	changed := false
	for i := range alerts {
		if alerts[i].ID == id && !alerts[i].Acknowledged {
			alerts[i].Acknowledged = true
			alerts[i].AckedBy = actor
			alerts[i].AckedAt = nowStr
			changed = true
			break
		}
	}
	if !changed {
		return false, nil
	}
	return true, saveDNSAuditAlerts(alerts)
}

func AckAllAuditAlerts(actor string) (int, error) {
	alerts := loadDNSAuditAlerts()
	nowStr := nowUTC().Format("2006-01-02 15:04:05 UTC")
	count := 0
	for i := range alerts {
		if !alerts[i].Acknowledged {
			alerts[i].Acknowledged = true
			alerts[i].AckedBy = actor
			alerts[i].AckedAt = nowStr
			count++
		}
	}
	if count == 0 {
		return 0, nil
	}
	return count, saveDNSAuditAlerts(alerts)
}

func IgnoreDomainAndAck(id, actor string) (string, int, error) {
	alerts := loadDNSAuditAlerts()
	var targetDom string
	for _, a := range alerts {
		if a.ID == id {
			targetDom = a.Domain
			break
		}
	}
	if targetDom == "" {
		return "", 0, errors.New("未找到对应的告警记录")
	}

	auditCfg := loadDNSAuditConfig()
	auditCfg.IgnoreDomains = append(auditCfg.IgnoreDomains, targetDom)
	if err := saveDNSAuditConfig(auditCfg); err != nil {
		return "", 0, err
	}

	nowStr := nowUTC().Format("2006-01-02 15:04:05 UTC")
	acked := 0
	for i := range alerts {
		if !alerts[i].Acknowledged && alerts[i].Domain == targetDom {
			alerts[i].Acknowledged = true
			alerts[i].AckedBy = actor
			alerts[i].AckedAt = nowStr
			acked++
		}
	}
	if acked > 0 {
		if err := saveDNSAuditAlerts(alerts); err != nil {
			return "", 0, err
		}
	}
	return targetDom, acked, nil
}

func ClearAckedAuditAlerts() (int, error) {
	alerts := loadDNSAuditAlerts()
	var kept []DNSAuditAlert
	removed := 0
	for _, a := range alerts {
		if a.Acknowledged {
			removed++
			continue
		}
		kept = append(kept, a)
	}
	if removed == 0 {
		return 0, nil
	}
	return removed, saveDNSAuditAlerts(kept)
}

func countOpenAuditAlerts(alerts []DNSAuditAlert) int {
	n := 0
	for _, a := range alerts {
		if !a.Acknowledged {
			n++
		}
	}
	return n
}

func loadServiceOpenAuditAlerts(svc *sdk.Service, intIP string) []DNSAuditAlert {
	if svc == nil {
		return nil
	}
	alerts := loadDNSAuditAlerts()
	if len(alerts) == 0 {
		return nil
	}
	ipSet := map[netip.Addr]bool{}
	for _, raw := range svc.IPv4 {
		if a, ok := parseBareOrHostIP(raw); ok {
			ipSet[a] = true
		}
	}
	for _, raw := range svc.IPv6 {
		if a, ok := parseBareOrHostIP(raw); ok {
			ipSet[a] = true
		}
	}
	if a, ok := parseBareOrHostIP(intIP); ok {
		ipSet[a] = true
	}

	var matched []DNSAuditAlert
	for _, al := range alerts {
		if al.Acknowledged {
			continue
		}
		if al.ServiceID != "" && al.ServiceID == svc.ID {
			matched = append(matched, al)
			continue
		}
		if srcAddr, ok := parseBareOrHostIP(al.SrcIP); ok && ipSet[srcAddr] {
			matched = append(matched, al)
		}
	}
	return matched
}

func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func parseMultilineRuleList(raw string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		t := strings.ToLower(strings.TrimSpace(w))
		t = strings.TrimRight(t, ".")
		if t != "" {
			out = append(out, t)
		}
	}
	return cleanAuditPatternList(out)
}
