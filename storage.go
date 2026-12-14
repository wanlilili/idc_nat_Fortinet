package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

const (
	kvSvcPrefix       = "svc:"
	kvPortPrefix      = "port:"
	kvKeyPlanTiers    = "cfg:plan_tiers"
	kvKeyDefaultQuota = "cfg:default_quota"
	kvKeyIPPools      = "cfg:ip_pools"
	kvKeyGateways     = "cfg:gateways"
	kvKeyDefaultGw    = "cfg:gw_default_meta"
	kvKeyCompliance   = "cfg:compliance"
	kvKeyHealth       = "obs:health"
	kvKeyHealthMap    = "obs:health_map"
	kvKeyHealthTickAt = "obs:health_tick_unix"
	kvKeyAuditLog     = "obs:audit"
	kvKeySyncCache    = "obs:reconcile"
	kvKeyNodesCache   = "obs:nodes_cache"
	kvKeyPlansCache   = "obs:plans_cache"

	nodesCacheMaxAgeSec  int64 = 1800
	plansCacheMaxAgeSec  int64 = 600
	healthCacheMaxAgeSec int64 = 300
)

// QuotaOverride lets staff override a single VM's quotas, pinned gateway, or pinned public NAT IP.
type QuotaOverride struct {
	Disabled       bool   `json:"disabled,omitempty"`
	PortQuota      int    `json:"port_quota"`
	WhitelistQuota int    `json:"whitelist_quota"`
	GatewayID      string `json:"gateway_id,omitempty"`
	PublicIP       string `json:"public_ip,omitempty"`
	UpdatedBy      string `json:"updated_by,omitempty"`
	UpdatedAt      string `json:"updated_at,omitempty"`
}

// PlanTierRule binds a billing Plan ID to a specific NAT tier (and optional gateway) in Admin Workbench.
type PlanTierRule struct {
	PlanID         string `json:"plan_id"`
	PlanName       string `json:"plan_name,omitempty"`
	PortQuota      int    `json:"port_quota"`
	WhitelistQuota int    `json:"whitelist_quota"`
	GatewayID      string `json:"gateway_id,omitempty"`
	PublicIP       string `json:"public_ip,omitempty"`
	Label          string `json:"label,omitempty"`
	UpdatedAt      string `json:"updated_at,omitempty"`
}

// PublicIPPool represents one configurable public IPv4 NAT ingress IP on a specific FortiGate.
type PublicIPPool struct {
	IP           string `json:"ip"`
	GatewayID    string `json:"gateway_id,omitempty"`
	ExtInterface string `json:"ext_interface"`
	VIPGrpPrefix string `json:"vipgrp_prefix"`
	PolicyID     int    `json:"policy_id"`
	Enabled      bool   `json:"enabled"`
	Note         string `json:"note,omitempty"`
}

// PortSlot represents one pre-allocated fixed external port assigned to a VM.
// Customers can bind/edit/unbind only its internal port/protocol/remark; only admins
// may alter ExtIP / ExtPort or add/remove slots.
type PortSlot struct {
	ID          string   `json:"id"`
	GatewayID   string   `json:"gateway_id,omitempty"`
	ExtIP       string   `json:"ext_ip"`
	ExtPort     int      `json:"ext_port"`
	Mapped      bool     `json:"mapped"`
	Protocol    string   `json:"protocol,omitempty"` // tcp, udp, tcp_udp
	IntIP       string   `json:"int_ip,omitempty"`
	IntPort     int      `json:"int_port,omitempty"`
	VIPNames    []string `json:"vip_names,omitempty"`
	VIPGroup    string   `json:"vip_group,omitempty"`
	Remark      string   `json:"remark,omitempty"`
	AllocatedAt string   `json:"allocated_at"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
}

// legacyPortMapping is kept solely to transparently upgrade v1.0.0 KV records into PortSlot.
type legacyPortMapping struct {
	ID        string   `json:"id"`
	Protocol  string   `json:"protocol"`
	ExtIP     string   `json:"ext_ip"`
	ExtPort   int      `json:"ext_port"`
	IntIP     string   `json:"int_ip"`
	IntPort   int      `json:"int_port"`
	VIPNames  []string `json:"vip_names"`
	VIPGroup  string   `json:"vip_group"`
	Remark    string   `json:"remark,omitempty"`
	CreatedAt string   `json:"created_at"`
}

// ServiceNATState stores a VM's complete NAT state in KV under key `svc:<service_id>`.
type ServiceNATState struct {
	ServiceID            string              `json:"service_id"`
	Hostname             string              `json:"hostname,omitempty"`
	VMID                 int32               `json:"vmid,omitempty"`
	UserID               string              `json:"user_id,omitempty"`
	UserEmail            string              `json:"user_email,omitempty"`
	PlanID               string              `json:"plan_id,omitempty"`
	PlanName             string              `json:"plan_name,omitempty"`
	GatewayID            string              `json:"gateway_id,omitempty"`
	GatewayName          string              `json:"gateway_name,omitempty"`
	InternalIP           string              `json:"internal_ip,omitempty"`
	PublicIP             string              `json:"public_ip,omitempty"`
	Suspended            bool                `json:"suspended,omitempty"`
	Whitelist            []string            `json:"whitelist,omitempty"`
	Slots                []PortSlot          `json:"slots,omitempty"`
	LegacyMappings       []legacyPortMapping `json:"mappings,omitempty"`
	Override             *QuotaOverride      `json:"override,omitempty"`
	ComplianceAcceptedAt string              `json:"compliance_accepted_at,omitempty"`
	ComplianceVersion    string              `json:"compliance_version,omitempty"`
	ComplianceActor      string              `json:"compliance_actor,omitempty"`
	LastSyncAt           string              `json:"last_sync_at,omitempty"`
	LastSyncOK           bool                `json:"last_sync_ok,omitempty"`
	SyncError            string              `json:"sync_error,omitempty"`
}

func (st *ServiceNATState) MappedCount() int {
	n := 0
	for _, s := range st.Slots {
		if s.Mapped {
			n++
		}
	}
	return n
}

func (st *ServiceNATState) sortSlots() {
	sort.Slice(st.Slots, func(i, j int) bool {
		if st.Slots[i].ExtIP == st.Slots[j].ExtIP {
			return st.Slots[i].ExtPort < st.Slots[j].ExtPort
		}
		return st.Slots[i].ExtIP < st.Slots[j].ExtIP
	})
}

func (st *ServiceNATState) migrateLegacyMappings() {
	if len(st.LegacyMappings) == 0 {
		return
	}
	seen := make(map[int]bool, len(st.Slots))
	for _, s := range st.Slots {
		seen[s.ExtPort] = true
	}
	for _, m := range st.LegacyMappings {
		if seen[m.ExtPort] {
			continue
		}
		st.Slots = append(st.Slots, PortSlot{
			ID:          m.ID,
			ExtIP:       m.ExtIP,
			ExtPort:     m.ExtPort,
			Mapped:      true,
			Protocol:    m.Protocol,
			IntIP:       m.IntIP,
			IntPort:     m.IntPort,
			VIPNames:    m.VIPNames,
			VIPGroup:    m.VIPGroup,
			Remark:      m.Remark,
			AllocatedAt: m.CreatedAt,
			UpdatedAt:   m.CreatedAt,
		})
	}
	st.LegacyMappings = nil
}

// PortLeaseRecord occupies `port:<extIP>:<extPort>` for O(1) cross-tenant uniqueness checks.
type PortLeaseRecord struct {
	ServiceID string   `json:"service_id"`
	Hostname  string   `json:"hostname,omitempty"`
	GatewayID string   `json:"gateway_id,omitempty"`
	SlotID    string   `json:"slot_id"`
	Mapped    bool     `json:"mapped"`
	Protocol  string   `json:"protocol,omitempty"`
	ExtIP     string   `json:"ext_ip"`
	ExtPort   int      `json:"ext_port"`
	IntIP     string   `json:"int_ip,omitempty"`
	IntPort   int      `json:"int_port,omitempty"`
	VIPNames  []string `json:"vip_names,omitempty"`
	VIPGroup  string   `json:"vip_group,omitempty"`
	CreatedAt string   `json:"created_at"`
}

// FortiHealthSnapshot caches the latest FortiGate connectivity & capacity probe.
type FortiHealthSnapshot struct {
	GatewayID       string   `json:"gateway_id,omitempty"`
	GatewayName     string   `json:"gateway_name,omitempty"`
	CheckedAt       string   `json:"checked_at"`
	OK              bool     `json:"ok"`
	Hostname        string   `json:"hostname,omitempty"`
	Version         string   `json:"version,omitempty"`
	Model           string   `json:"model,omitempty"`
	TotalVIPs       int      `json:"total_vips"`
	ManagedVIPs     int      `json:"managed_vips"`
	BucketSummaries []string `json:"bucket_summaries,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// AuditLogItem stores recent plugin actions for the admin audit ledger.
type AuditLogItem struct {
	Time        string `json:"time"`
	Actor       string `json:"actor"`
	ServiceID   string `json:"service_id,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	GatewayID   string `json:"gateway_id,omitempty"`
	GatewayName string `json:"gateway_name,omitempty"`
	Action      string `json:"action"`
	Detail      string `json:"detail"`
	Tone        string `json:"tone"`
}

// ReconcileReport caches the latest drift check between KV and all configured FortiGate CMDBs.
type ReconcileReport struct {
	ScannedAt    string           `json:"scanned_at"`
	GatewayCount int              `json:"gateway_count,omitempty"`
	OrphanVIPs   []OrphanVIPItem  `json:"orphan_vips,omitempty"`
	MissingVIPs  []MissingVIPItem `json:"missing_vips,omitempty"`
	Warnings     []string         `json:"warnings,omitempty"`
	MatchedCount int              `json:"matched_count"`
	Error        string           `json:"error,omitempty"`
}

type OrphanVIPItem struct {
	GatewayID   string `json:"gateway_id,omitempty"`
	GatewayName string `json:"gateway_name,omitempty"`
	Name        string `json:"name"`
	ExtIP       string `json:"ext_ip"`
	ExtPort     string `json:"ext_port"`
	IntIP       string `json:"int_ip"`
	IntPort     string `json:"int_port"`
	Proto       string `json:"proto"`
}

type MissingVIPItem struct {
	GatewayID   string `json:"gateway_id,omitempty"`
	GatewayName string `json:"gateway_name,omitempty"`
	ServiceID   string `json:"service_id"`
	Hostname    string `json:"hostname"`
	VIPName     string `json:"vip_name"`
	ExtPort     int    `json:"ext_port"`
	IntPort     int    `json:"int_port"`
	Protocol    string `json:"protocol"`
}

func svcKVKey(serviceID string) string { return kvSvcPrefix + serviceID }

func portKVKey(extIP string, extPort int) string {
	return fmt.Sprintf("%s%s:%d", kvPortPrefix, extIP, extPort)
}

func loadServiceState(serviceID string) (*ServiceNATState, bool, error) {
	raw, found, err := host.KVGet(svcKVKey(serviceID))
	if err != nil || !found {
		return &ServiceNATState{ServiceID: serviceID}, false, err
	}
	var st ServiceNATState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return nil, true, fmt.Errorf("解析服务 NAT 状态失败: %w", err)
	}
	if st.ServiceID == "" {
		st.ServiceID = serviceID
	}
	st.migrateLegacyMappings()
	st.sortSlots()
	return &st, true, nil
}

func saveServiceState(st *ServiceNATState) error {
	st.LegacyMappings = nil
	if len(st.Slots) == 0 && len(st.Whitelist) == 0 && !st.Suspended && st.Override == nil {
		return host.KVDelete(svcKVKey(st.ServiceID))
	}
	st.sortSlots()
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return host.KVSet(svcKVKey(st.ServiceID), string(data))
}

func loadAllServiceStates() ([]*ServiceNATState, error) {
	keys, err := host.KVList(kvSvcPrefix)
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	vals, err := host.KVBatchGet(keys)
	if err != nil {
		return nil, err
	}
	out := make([]*ServiceNATState, 0, len(keys))
	for _, k := range keys {
		raw, ok := vals[k]
		if !ok || raw == "" {
			continue
		}
		var st ServiceNATState
		if json.Unmarshal([]byte(raw), &st) == nil {
			st.migrateLegacyMappings()
			st.sortSlots()
			out = append(out, &st)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hostname == out[j].Hostname {
			return out[i].ServiceID < out[j].ServiceID
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out, nil
}

func loadUsedPorts(extIP string) (map[int]bool, error) {
	prefix := fmt.Sprintf("%s%s:", kvPortPrefix, extIP)
	keys, err := host.KVList(prefix)
	if err != nil {
		return nil, err
	}
	used := make(map[int]bool, len(keys))
	for _, k := range keys {
		pStr := strings.TrimPrefix(k, prefix)
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			used[p] = true
		}
	}
	return used, nil
}

func loadPortLease(extIP string, extPort int) (*PortLeaseRecord, bool, error) {
	raw, found, err := host.KVGet(portKVKey(extIP, extPort))
	if err != nil || !found {
		return nil, false, err
	}
	var rec PortLeaseRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, true, err
	}
	return &rec, true, nil
}

func savePortLease(rec *PortLeaseRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return host.KVSet(portKVKey(rec.ExtIP, rec.ExtPort), string(b))
}

func parsePlanTiersRaw(raw string, ok bool) map[string]PlanTierRule {
	out := map[string]PlanTierRule{}
	if !ok || raw == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func loadPlanTiers() map[string]PlanTierRule {
	raw, ok, err := host.KVGet(kvKeyPlanTiers)
	if err != nil {
		return map[string]PlanTierRule{}
	}
	return parsePlanTiersRaw(raw, ok)
}

func savePlanTiers(m map[string]PlanTierRule) error {
	if len(m) == 0 {
		return host.KVDelete(kvKeyPlanTiers)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return host.KVSet(kvKeyPlanTiers, string(b))
}

func parseIPPoolsRaw(cfg *Settings, raw string, ok bool) []PublicIPPool {
	var pools []PublicIPPool
	if ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &pools)
	}
	foundPrimary := false
	for i := range pools {
		if pools[i].GatewayID == "" {
			pools[i].GatewayID = "default"
		}
		if cfg != nil && pools[i].IP == cfg.NATPublicIP && pools[i].GatewayID == "default" {
			foundPrimary = true
			if pools[i].ExtInterface == "" {
				pools[i].ExtInterface = cfg.ExtInterface
			}
			if pools[i].VIPGrpPrefix == "" {
				pools[i].VIPGrpPrefix = cfg.VIPGrpPrefix
			}
			if pools[i].PolicyID <= 0 {
				pools[i].PolicyID = cfg.InboundPolicyID
			}
			break
		}
	}
	if !foundPrimary && cfg != nil && cfg.NATPublicIP != "" {
		primary := PublicIPPool{
			IP:           cfg.NATPublicIP,
			GatewayID:    "default",
			ExtInterface: cfg.ExtInterface,
			VIPGrpPrefix: cfg.VIPGrpPrefix,
			PolicyID:     cfg.InboundPolicyID,
			Enabled:      true,
			Note:         "插件主配置默认入口",
		}
		pools = append([]PublicIPPool{primary}, pools...)
	}
	return pools
}

func loadIPPools(cfg *Settings) []PublicIPPool {
	raw, ok, err := host.KVGet(kvKeyIPPools)
	if err != nil {
		return parseIPPoolsRaw(cfg, "", false)
	}
	return parseIPPoolsRaw(cfg, raw, ok)
}

func loadIPPoolsForGateway(cfg *Settings, gw *FortiGateway) []PublicIPPool {
	all := loadIPPools(cfg)
	if gw == nil {
		return all
	}
	var out []PublicIPPool
	seen := map[string]bool{}
	if strings.TrimSpace(gw.NATPublicIP) != "" {
		primary := PublicIPPool{
			IP:           gw.NATPublicIP,
			GatewayID:    gw.ID,
			ExtInterface: gw.EffectiveExtInterface(),
			VIPGrpPrefix: gw.EffectiveVIPGrpPrefix(),
			PolicyID:     gw.EffectivePolicyID(),
			Enabled:      true,
			Note:         gw.Name + " 主入口 IP",
		}
		// Let explicit pool override parameters for this IP on this gateway if saved.
		for _, p := range all {
			if p.GatewayID == gw.ID && p.IP == gw.NATPublicIP {
				if p.ExtInterface != "" {
					primary.ExtInterface = p.ExtInterface
				}
				if p.VIPGrpPrefix != "" {
					primary.VIPGrpPrefix = p.VIPGrpPrefix
				}
				if p.PolicyID > 0 {
					primary.PolicyID = p.PolicyID
				}
				if p.Note != "" {
					primary.Note = p.Note
				}
				break
			}
		}
		out = append(out, primary)
		seen[primary.IP] = true
	}
	for _, p := range all {
		if p.GatewayID == gw.ID && !seen[p.IP] {
			seen[p.IP] = true
			out = append(out, p)
		}
	}
	return out
}

func saveIPPools(pools []PublicIPPool) error {
	b, err := json.Marshal(pools)
	if err != nil {
		return err
	}
	return host.KVSet(kvKeyIPPools, string(b))
}

func parseDefaultQuotaRaw(raw string, ok bool) DefaultQuotaConfig {
	var dc DefaultQuotaConfig
	if ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &dc)
	}
	return dc
}

func loadDefaultQuotaConfig() DefaultQuotaConfig {
	raw, ok, err := host.KVGet(kvKeyDefaultQuota)
	if err != nil {
		return DefaultQuotaConfig{}
	}
	return parseDefaultQuotaRaw(raw, ok)
}

func saveDefaultQuotaConfig(dc DefaultQuotaConfig) error {
	b, err := json.Marshal(dc)
	if err != nil {
		return err
	}
	return host.KVSet(kvKeyDefaultQuota, string(b))
}

func applyDefaultQuotaConfig(cfg *Settings, dc DefaultQuotaConfig) *Settings {
	if cfg == nil || !dc.Configured {
		return cfg
	}
	cp := *cfg
	cp.DefaultPortQuota = dc.PortQuota
	cp.DefaultWhitelistQuota = dc.WhitelistQuota
	return &cp
}

func effectiveSettingsWithDefaultQuota(cfg *Settings) *Settings {
	if cfg == nil {
		return nil
	}
	return applyDefaultQuotaConfig(cfg, loadDefaultQuotaConfig())
}

func parseDefaultGatewayMetaRaw(raw string, ok bool) DefaultGatewayMeta {
	var m DefaultGatewayMeta
	if ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return m
}

func loadDefaultGatewayMeta() DefaultGatewayMeta {
	raw, ok, err := host.KVGet(kvKeyDefaultGw)
	if err != nil {
		return DefaultGatewayMeta{}
	}
	return parseDefaultGatewayMetaRaw(raw, ok)
}

func saveDefaultGatewayMeta(m DefaultGatewayMeta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return host.KVSet(kvKeyDefaultGw, string(b))
}

func parseExtraGatewaysRaw(raw string, ok bool) []FortiGateway {
	if !ok || raw == "" {
		return nil
	}
	var out []FortiGateway
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func loadExtraGateways() []FortiGateway {
	raw, ok, err := host.KVGet(kvKeyGateways)
	if err != nil {
		return nil
	}
	return parseExtraGatewaysRaw(raw, ok)
}

func saveExtraGateways(gws []FortiGateway) error {
	clean := make([]FortiGateway, 0, len(gws))
	for _, g := range gws {
		if g.ID == "" || g.ID == "default" || g.IsDefault {
			continue
		}
		clean = append(clean, g)
	}
	if len(clean) == 0 {
		return host.KVDelete(kvKeyGateways)
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	return host.KVSet(kvKeyGateways, string(b))
}

func buildDefaultGateway(cfg *Settings, meta *DefaultGatewayMeta) FortiGateway {
	gw := FortiGateway{
		ID:               "default",
		Name:             "默认网关",
		URL:              cfg.FortigateURL,
		Token:            cfg.FortigateToken,
		CAPEM:            cfg.FortigateCAPEM,
		VDOM:             cfg.FortigateVDOM,
		NATPublicIP:      cfg.NATPublicIP,
		ExtInterface:     cfg.ExtInterface,
		VIPGrpPrefix:     cfg.VIPGrpPrefix,
		InboundPolicyID:  cfg.InboundPolicyID,
		PortMin:          cfg.PortMin,
		PortMax:          cfg.PortMax,
		ReservedPortsRaw: cfg.ReservedPortsRaw,
		NodeIDs:          sortedSetKeys(cfg.Nodes),
		Enabled:          true,
		Note:             "主系统配置网关",
		IsDefault:        true,
	}
	if cfg.InternalCIDR != nil {
		gw.InternalCIDR = cfg.InternalCIDR.String()
	}
	if meta != nil {
		if strings.TrimSpace(meta.Name) != "" {
			gw.Name = strings.TrimSpace(meta.Name)
		}
		gw.Region = strings.TrimSpace(meta.Region)
		if len(meta.NodeIDs) > 0 {
			gw.NodeIDs = append([]string(nil), meta.NodeIDs...)
		}
		if len(meta.Locations) > 0 {
			gw.Locations = append([]string(nil), meta.Locations...)
		}
		if strings.TrimSpace(meta.VDOM) != "" {
			gw.VDOM = strings.TrimSpace(meta.VDOM)
		}
		if strings.TrimSpace(meta.ExtInterface) != "" {
			gw.ExtInterface = strings.TrimSpace(meta.ExtInterface)
		}
		if strings.TrimSpace(meta.VIPGrpPrefix) != "" {
			gw.VIPGrpPrefix = strings.TrimSpace(meta.VIPGrpPrefix)
		}
		if meta.InboundPolicyID != nil && *meta.InboundPolicyID >= 0 {
			gw.InboundPolicyID = *meta.InboundPolicyID
		}
		if meta.PortMin >= 1 && meta.PortMax <= 65535 && meta.PortMin <= meta.PortMax {
			gw.PortMin = meta.PortMin
			gw.PortMax = meta.PortMax
		}
		if meta.ReservedPortsRaw != "" {
			gw.ReservedPortsRaw = meta.ReservedPortsRaw
		}
		if strings.TrimSpace(meta.InternalCIDR) != "" {
			gw.InternalCIDR = strings.TrimSpace(meta.InternalCIDR)
		}
		gw.Enabled = !meta.Disabled
		if strings.TrimSpace(meta.Note) != "" {
			gw.Note = strings.TrimSpace(meta.Note)
		}
		gw.UpdatedAt = meta.UpdatedAt
	}
	return gw
}

func parseGatewaysFromRaw(cfg *Settings, defMetaRaw string, hasDefMeta bool, extrasRaw string, hasExtras bool) []FortiGateway {
	meta := parseDefaultGatewayMetaRaw(defMetaRaw, hasDefMeta)
	defGw := buildDefaultGateway(cfg, &meta)
	extras := parseExtraGatewaysRaw(extrasRaw, hasExtras)
	out := make([]FortiGateway, 0, 1+len(extras))
	out = append(out, defGw)
	for _, g := range extras {
		if g.ID == "" || g.ID == "default" {
			continue
		}
		if g.VDOM == "" {
			g.VDOM = "root"
		}
		if g.ExtInterface == "" {
			g.ExtInterface = "port1"
		}
		if g.VIPGrpPrefix == "" {
			g.VIPGrpPrefix = "vipgrp-nat"
		}
		if g.PortMin <= 0 {
			g.PortMin = defaultPortMin
		}
		if g.PortMax <= 0 {
			g.PortMax = defaultPortMax
		}
		g.IsDefault = false
		out = append(out, g)
	}
	return out
}

func loadAllGateways(cfg *Settings) []FortiGateway {
	defRaw, hasDef, _ := host.KVGet(kvKeyDefaultGw)
	exRaw, hasEx, _ := host.KVGet(kvKeyGateways)
	return parseGatewaysFromRaw(cfg, defRaw, hasDef, exRaw, hasEx)
}

func findGatewayByID(cfg *Settings, id string) (*FortiGateway, bool) {
	target := strings.TrimSpace(id)
	if target == "" {
		target = "default"
	}
	gws := loadAllGateways(cfg)
	for i := range gws {
		if gws[i].ID == target {
			return &gws[i], true
		}
	}
	return nil, false
}

func MaskToken(tok string) string {
	t := strings.TrimSpace(tok)
	if t == "" {
		return "未配置"
	}
	if len(t) <= 8 {
		return "****"
	}
	return t[:4] + "..." + t[len(t)-4:]
}

func loadHealthSnapshot() *FortiHealthSnapshot {
	if m := loadHealthMap(); len(m) > 0 {
		if s := m["default"]; s != nil {
			return s
		}
	}
	raw, ok, err := host.KVGet(kvKeyHealth)
	if err != nil || !ok || raw == "" {
		return nil
	}
	var s FortiHealthSnapshot
	if json.Unmarshal([]byte(raw), &s) != nil {
		return nil
	}
	return &s
}

func saveHealthSnapshot(s *FortiHealthSnapshot) {
	if s == nil {
		return
	}
	if s.GatewayID == "" {
		s.GatewayID = "default"
	}
	if s.GatewayID == "default" {
		if b, err := json.Marshal(s); err == nil {
			_ = host.KVSet(kvKeyHealth, string(b))
		}
	}
	m := loadHealthMap()
	if m == nil {
		m = map[string]*FortiHealthSnapshot{}
	}
	m[s.GatewayID] = s
	if b, err := json.Marshal(m); err == nil {
		_ = host.KVSet(kvKeyHealthMap, string(b))
	}
}

func parseHealthMapRaw(hmRaw string, hasHm bool, legacyRaw string, hasLegacy bool) map[string]*FortiHealthSnapshot {
	out := map[string]*FortiHealthSnapshot{}
	if hasHm && hmRaw != "" {
		_ = json.Unmarshal([]byte(hmRaw), &out)
	}
	if _, hasDef := out["default"]; !hasDef && hasLegacy && legacyRaw != "" {
		var s FortiHealthSnapshot
		if json.Unmarshal([]byte(legacyRaw), &s) == nil {
			if s.GatewayID == "" {
				s.GatewayID = "default"
			}
			out["default"] = &s
		}
	}
	return out
}

func loadHealthMap() map[string]*FortiHealthSnapshot {
	hmRaw, hasHm, _ := host.KVGet(kvKeyHealthMap)
	legRaw, hasLeg, _ := host.KVGet(kvKeyHealth)
	return parseHealthMapRaw(hmRaw, hasHm, legRaw, hasLeg)
}

func clearHealthSnapshot() {
	_ = host.KVDelete(kvKeyHealth)
	_ = host.KVDelete(kvKeyHealthTickAt)
	m := loadHealthMap()
	if _, ok := m["default"]; ok {
		delete(m, "default")
		if len(m) == 0 {
			_ = host.KVDelete(kvKeyHealthMap)
		} else if b, err := json.Marshal(m); err == nil {
			_ = host.KVSet(kvKeyHealthMap, string(b))
		}
	}
}

func parseAuditLogsRaw(raw string, ok bool) []AuditLogItem {
	if !ok || raw == "" {
		return nil
	}
	var items []AuditLogItem
	_ = json.Unmarshal([]byte(raw), &items)
	return items
}

func loadAuditLogs() []AuditLogItem {
	raw, ok, err := host.KVGet(kvKeyAuditLog)
	if err != nil {
		return nil
	}
	return parseAuditLogsRaw(raw, ok)
}

func appendAuditLog(actor, serviceID, hostname, action, detail, tone string) {
	appendAuditLogWithGw(actor, serviceID, hostname, "", "", action, detail, tone)
}

func appendAuditLogWithGw(actor, serviceID, hostname, gwID, gwName, action, detail, tone string) {
	items := loadAuditLogs()
	entry := AuditLogItem{
		Time:        nowUTC().Format("2006-01-02 15:04:05 UTC"),
		Actor:       actor,
		ServiceID:   serviceID,
		Hostname:    hostname,
		GatewayID:   gwID,
		GatewayName: gwName,
		Action:      action,
		Detail:      SanitizeRemark(detail),
		Tone:        tone,
	}
	if entry.Detail == "" {
		entry.Detail = detail
	}
	items = append([]AuditLogItem{entry}, items...)
	if len(items) > 50 {
		items = items[:50]
	}
	if b, err := json.Marshal(items); err == nil {
		_ = host.KVSet(kvKeyAuditLog, string(b))
	}
}

func parseReconcileReportRaw(raw string, ok bool) *ReconcileReport {
	if !ok || raw == "" {
		return nil
	}
	var r ReconcileReport
	if json.Unmarshal([]byte(raw), &r) != nil {
		return nil
	}
	return &r
}

func loadReconcileReport() *ReconcileReport {
	raw, ok, err := host.KVGet(kvKeySyncCache)
	if err != nil {
		return nil
	}
	return parseReconcileReportRaw(raw, ok)
}

func saveReconcileReport(r *ReconcileReport) {
	if r == nil {
		return
	}
	if b, err := json.Marshal(r); err == nil {
		_ = host.KVSet(kvKeySyncCache, string(b))
	}
}

func poolLockKey(gwID, extIP string) string {
	g := strings.TrimSpace(gwID)
	if g == "" || g == "default" {
		return extIP
	}
	return g + ":" + extIP
}

func withPoolLock(extIP string, fn func() error) error {
	lockKey := "nat_pool:" + extIP
	acq, tok, err := host.LockAcquire(lockKey, 30)
	if err != nil {
		return fmt.Errorf("获取端口池分布式锁失败: %w", err)
	}
	if !acq {
		return errors.New("当前端口池并发操作繁忙，请 2 秒后重试")
	}
	defer func() {
		_ = host.LockRelease(lockKey, tok)
	}()
	return fn()
}

type CachedNode struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
}

type nodesCachePayload struct {
	UpdatedAt     string       `json:"updated_at"`
	UpdatedAtUnix int64        `json:"updated_at_unix"`
	Nodes         []CachedNode `json:"nodes"`
}

type plansCachePayload struct {
	UpdatedAt     string     `json:"updated_at"`
	UpdatedAtUnix int64      `json:"updated_at_unix"`
	Plans         []sdk.Plan `json:"plans"`
}

// AdminPageSnapshot aggregates every KV key needed to render the admin panel in one batch call.
type AdminPageSnapshot struct {
	EffectiveCfg    *Settings
	Gateways        []FortiGateway
	States          []*ServiceNATState
	Tiers           map[string]PlanTierRule
	Pools           []PublicIPPool
	HealthMap       map[string]*FortiHealthSnapshot
	AuditLogs       []AuditLogItem
	ReconcileReport *ReconcileReport
	DNSAuditCfg     DNSAuditConfig
	DNSAuditState   DNSAuditRuntimeState
	DNSAuditAlerts  []DNSAuditAlert
	Compliance      ComplianceConfig
	Nodes           []sdk.Node
	NodesUpdatedAt  string
	NodesCached     bool
	Plans           []sdk.Plan
	PlansUpdatedAt  string
	PlansCached     bool
	PlansErr        error
}

func nodesToSDK(cached []CachedNode) []sdk.Node {
	out := make([]sdk.Node, 0, len(cached))
	for _, n := range cached {
		out = append(out, sdk.Node{
			ID:       n.ID,
			Name:     n.Name,
			Location: n.Location,
		})
	}
	return out
}

func parseNodesCacheRaw(raw string, ok bool) (*nodesCachePayload, bool) {
	if !ok || raw == "" {
		return nil, false
	}
	var p nodesCachePayload
	if json.Unmarshal([]byte(raw), &p) != nil {
		return nil, false
	}
	return &p, true
}

func loadCachedNodes() ([]sdk.Node, string, bool) {
	raw, ok, err := host.KVGet(kvKeyNodesCache)
	if err != nil {
		return nil, "", false
	}
	p, valid := parseNodesCacheRaw(raw, ok)
	if !valid {
		return nil, "", false
	}
	return nodesToSDK(p.Nodes), p.UpdatedAt, true
}

func saveNodesCache(nodes []sdk.Node) (*nodesCachePayload, error) {
	now := nowUTC()
	cached := make([]CachedNode, 0, len(nodes))
	for _, n := range nodes {
		cached = append(cached, CachedNode{
			ID:       n.ID,
			Name:     n.Name,
			Location: n.Location,
		})
	}
	p := &nodesCachePayload{
		UpdatedAt:     now.Format("2006-01-02 15:04:05 UTC"),
		UpdatedAtUnix: now.Unix(),
		Nodes:         cached,
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if err := host.KVSet(kvKeyNodesCache, string(b)); err != nil {
		return nil, err
	}
	return p, nil
}

// RefreshNodesCache fetches PVE nodes from the host and refreshes the KV cache without blocking admin page loads.
func RefreshNodesCache() ([]sdk.Node, error) {
	nodes, err := host.Nodes()
	if err != nil {
		return nil, err
	}
	_, _ = saveNodesCache(nodes)
	return nodes, nil
}

// RefreshNodesCacheIfStale refreshes node metadata in KV at most once every nodesCacheMaxAgeSec.
func RefreshNodesCacheIfStale(nowUnix int64) {
	raw, ok, err := host.KVGet(kvKeyNodesCache)
	if err == nil {
		if p, valid := parseNodesCacheRaw(raw, ok); valid && nowUnix >= p.UpdatedAtUnix && nowUnix-p.UpdatedAtUnix < nodesCacheMaxAgeSec {
			return
		}
	}
	if _, err := RefreshNodesCache(); err != nil {
		host.Log("warn", "background nodes cache refresh failed: "+err.Error())
	}
}

func parsePlansCacheRaw(raw string, ok bool) (*plansCachePayload, bool) {
	if !ok || raw == "" {
		return nil, false
	}
	var p plansCachePayload
	if json.Unmarshal([]byte(raw), &p) != nil {
		return nil, false
	}
	return &p, true
}

func savePlansCache(plans []sdk.Plan) (*plansCachePayload, error) {
	now := nowUTC()
	p := &plansCachePayload{
		UpdatedAt:     now.Format("2006-01-02 15:04:05 UTC"),
		UpdatedAtUnix: now.Unix(),
		Plans:         plans,
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if err := host.KVSet(kvKeyPlansCache, string(b)); err != nil {
		return nil, err
	}
	return p, nil
}

// RefreshPlansCache fetches plan definitions from the host and writes them to KV cache.
func RefreshPlansCache() ([]sdk.Plan, error) {
	plans, err := host.Plans()
	if err != nil {
		return nil, err
	}
	_, _ = savePlansCache(plans)
	return plans, nil
}

// RefreshPlansCacheIfStale refreshes plan catalog KV cache at most once every plansCacheMaxAgeSec.
func RefreshPlansCacheIfStale(nowUnix int64) {
	raw, ok, err := host.KVGet(kvKeyPlansCache)
	if err == nil {
		if p, valid := parsePlansCacheRaw(raw, ok); valid && nowUnix >= p.UpdatedAtUnix && nowUnix-p.UpdatedAtUnix < plansCacheMaxAgeSec {
			return
		}
	}
	if _, err := RefreshPlansCache(); err != nil {
		host.Log("warn", "background plans cache refresh failed: "+err.Error())
	}
}

// RefreshHealthCacheIfStale probes ready enabled FortiGate gateways at most once every healthCacheMaxAgeSec.
func RefreshHealthCacheIfStale(cfg *Settings, nowUnix int64) {
	if cfg == nil {
		return
	}
	if raw, ok, err := host.KVGet(kvKeyHealthTickAt); err == nil && ok && raw != "" {
		if lastUnix, pErr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); pErr == nil {
			if nowUnix >= lastUnix && nowUnix-lastUnix < healthCacheMaxAgeSec {
				return
			}
		}
	}
	gws := loadAllGateways(cfg)
	hasReady := false
	for i := range gws {
		if gws[i].Enabled && gws[i].ReadyForAPI() == nil {
			hasReady = true
			break
		}
	}
	if !hasReady {
		return
	}
	_ = host.KVSet(kvKeyHealthTickAt, strconv.FormatInt(nowUnix, 10))
	for i := range gws {
		if !gws[i].Enabled || gws[i].ReadyForAPI() != nil {
			continue
		}
		_ = RunGatewayHealthCheck(cfg, &gws[i])
	}
}

// BuildUsedPortsByIPFromStates aggregates allocated external ports per public IP in memory with zero KV scans.
func BuildUsedPortsByIPFromStates(states []*ServiceNATState) map[string]map[int]bool {
	out := make(map[string]map[int]bool)
	for _, st := range states {
		for _, s := range st.Slots {
			if s.ExtIP == "" || s.ExtPort <= 0 {
				continue
			}
			m := out[s.ExtIP]
			if m == nil {
				m = map[int]bool{}
				out[s.ExtIP] = m
			}
			m[s.ExtPort] = true
		}
	}
	return out
}

func loadAdminPageSnapshot(cfg *Settings) *AdminPageSnapshot {
	keys := []string{
		kvKeyDefaultQuota,
		kvKeyDefaultGw,
		kvKeyGateways,
		kvKeyPlanTiers,
		kvKeyIPPools,
		kvKeyHealthMap,
		kvKeyHealth,
		kvKeyAuditLog,
		kvKeySyncCache,
		kvKeyDNSAuditCfg,
		kvKeyDNSAuditState,
		kvKeyDNSAuditAlert,
		kvKeyCompliance,
		kvKeyNodesCache,
		kvKeyPlansCache,
	}
	vals, _ := host.KVBatchGet(keys)
	if vals == nil {
		vals = map[string]string{}
	}
	get := func(k string) (string, bool) {
		v, ok := vals[k]
		return v, ok
	}

	effCfg := applyDefaultQuotaConfig(cfg, parseDefaultQuotaRaw(get(kvKeyDefaultQuota)))
	defGwRaw, hasDefGw := get(kvKeyDefaultGw)
	extGwRaw, hasExtGw := get(kvKeyGateways)
	poolsRaw, hasPools := get(kvKeyIPPools)
	hmRaw, hasHm := get(kvKeyHealthMap)
	legRaw, hasLeg := get(kvKeyHealth)

	states, _ := loadAllServiceStates()

	nodesPayload, hasNodesCache := parseNodesCacheRaw(get(kvKeyNodesCache))
	var nodes []sdk.Node
	var nodesUpdatedAt string
	if hasNodesCache {
		nodes = nodesToSDK(nodesPayload.Nodes)
		nodesUpdatedAt = nodesPayload.UpdatedAt
	}

	plansPayload, hasPlansCache := parsePlansCacheRaw(get(kvKeyPlansCache))
	var plans []sdk.Plan
	var plansUpdatedAt string
	var plansErr error
	if hasPlansCache {
		plans = plansPayload.Plans
		plansUpdatedAt = plansPayload.UpdatedAt
	} else {
		// Plans lookup is a local SQLite query; seed cache once on initial admin open if empty.
		plans, plansErr = RefreshPlansCache()
		if plansErr == nil {
			plansUpdatedAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
			hasPlansCache = true
		}
	}

	return &AdminPageSnapshot{
		EffectiveCfg:    effCfg,
		Gateways:        parseGatewaysFromRaw(effCfg, defGwRaw, hasDefGw, extGwRaw, hasExtGw),
		States:          states,
		Tiers:           parsePlanTiersRaw(get(kvKeyPlanTiers)),
		Pools:           parseIPPoolsRaw(effCfg, poolsRaw, hasPools),
		HealthMap:       parseHealthMapRaw(hmRaw, hasHm, legRaw, hasLeg),
		AuditLogs:       parseAuditLogsRaw(get(kvKeyAuditLog)),
		ReconcileReport: parseReconcileReportRaw(get(kvKeySyncCache)),
		DNSAuditCfg:     parseDNSAuditConfigRaw(get(kvKeyDNSAuditCfg)),
		DNSAuditState:   parseDNSAuditStateRaw(get(kvKeyDNSAuditState)),
		DNSAuditAlerts:  parseDNSAuditAlertsRaw(get(kvKeyDNSAuditAlert)),
		Compliance:      parseComplianceConfigRaw(get(kvKeyCompliance)),
		Nodes:           nodes,
		NodesUpdatedAt:  nodesUpdatedAt,
		NodesCached:     hasNodesCache,
		Plans:           plans,
		PlansUpdatedAt:  plansUpdatedAt,
		PlansCached:     hasPlansCache,
		PlansErr:        plansErr,
	}
}
