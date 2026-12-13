package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

// ---- Stateful Mock FortiOS 7.4 REST Server ---------------------------------

type mockFortiGate struct {
	mu           sync.Mutex
	vips         map[string]FortiVIP
	vipgrps      map[string]*FortiVIPGroup
	policyDst    map[int]map[string]bool
	nextErr      error
	failVIPProto string
	failGroupAdd bool
	calls        []string
}

func newMockFortiGate() *mockFortiGate {
	return &mockFortiGate{
		vips: map[string]FortiVIP{},
		vipgrps: map[string]*FortiVIPGroup{
			"vipgrp-nat-233": {
				Name:      "vipgrp-nat-233",
				Interface: "port1",
				Comments:  "default group",
				Member:    []FortiNamedItem{},
			},
		},
		policyDst: map[int]map[string]bool{
			20: {"vipgrp-nat-233": true},
		},
	}
}

func (fg *mockFortiGate) jsonResp(status int, payload any) (int, string, error) {
	b, _ := json.Marshal(payload)
	return status, string(b), nil
}

func (fg *mockFortiGate) HandleHTTP(method, rawURL string, headers map[string]string, body string) (int, string, error) {
	fg.mu.Lock()
	defer fg.mu.Unlock()

	if !strings.HasPrefix(headers["Authorization"], "Bearer ") {
		return fg.jsonResp(401, map[string]any{"status": "error", "http_status": 401})
	}
	if fg.nextErr != nil {
		err := fg.nextErr
		fg.nextErr = nil
		return 0, "", err
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, "", err
	}
	p := u.Path
	fg.calls = append(fg.calls, method+" "+p)

	switch {
	case method == "GET" && p == "/api/v2/monitor/system/status":
		return fg.jsonResp(200, map[string]any{
			"status":  "success",
			"version": "v7.4.1",
			"serial":  "FGVM-TEST-001",
			"results": map[string]any{
				"hostname":     "PVE-FGT-AUDIT",
				"model_name":   "FortiGate",
				"model_number": "VM64-KVM",
			},
		})

	case method == "GET" && p == "/api/v2/cmdb/firewall/vip":
		names := make([]string, 0, len(fg.vips))
		for k := range fg.vips {
			names = append(names, k)
		}
		sort.Strings(names)
		res := make([]FortiVIP, 0, len(names))
		for _, k := range names {
			res = append(res, fg.vips[k])
		}
		return fg.jsonResp(200, map[string]any{"status": "success", "results": res})

	case method == "POST" && p == "/api/v2/cmdb/firewall/vip":
		var in vipCreateBody
		if err := json.Unmarshal([]byte(body), &in); err != nil {
			return fg.jsonResp(400, map[string]any{"status": "error", "cli_error": err.Error()})
		}
		if fg.failVIPProto != "" && in.Protocol == fg.failVIPProto {
			return fg.jsonResp(500, map[string]any{"status": "error", "cli_error": "injected create failure for " + in.Protocol})
		}
		if _, exists := fg.vips[in.Name]; exists {
			return fg.jsonResp(424, map[string]any{"status": "error", "error": -5, "cli_error": "duplicate vip name"})
		}
		for _, existing := range fg.vips {
			if existing.ExtIP == in.ExtIP && existing.ExtPort == in.ExtPort && existing.Protocol == in.Protocol {
				return fg.jsonResp(424, map[string]any{"status": "error", "error": -5, "cli_error": "duplicate extport conflict"})
			}
		}
		var mapped []FortiRangeEntry
		for _, m := range in.MappedIP {
			mapped = append(mapped, FortiRangeEntry{Range: m["range"]})
		}
		var src []FortiRangeEntry
		for _, s := range in.SrcFilter {
			src = append(src, FortiRangeEntry{Range: s["range"]})
		}
		fg.vips[in.Name] = FortiVIP{
			Name:       in.Name,
			ExtIP:      in.ExtIP,
			ExtIntf:    in.ExtIntf,
			Protocol:   in.Protocol,
			ExtPort:    in.ExtPort,
			MappedPort: in.MappedPort,
			Status:     in.Status,
			Comment:    in.Comment,
			MappedIP:   mapped,
			SrcFilter:  src,
		}
		return fg.jsonResp(200, map[string]any{"status": "success", "mkey": in.Name})

	case method == "PUT" && strings.HasPrefix(p, "/api/v2/cmdb/firewall/vip/"):
		name, _ := url.PathUnescape(strings.TrimPrefix(p, "/api/v2/cmdb/firewall/vip/"))
		v, ok := fg.vips[name]
		if !ok {
			return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404})
		}
		var patch map[string]any
		_ = json.Unmarshal([]byte(body), &patch)
		if mp, ok := patch["mappedport"].(string); ok {
			v.MappedPort = mp
		}
		if c, ok := patch["comment"].(string); ok {
			v.Comment = c
		}
		if st, ok := patch["status"].(string); ok {
			v.Status = st
		}
		if miRaw, ok := patch["mappedip"]; ok {
			b, _ := json.Marshal(miRaw)
			var entries []FortiRangeEntry
			if json.Unmarshal(b, &entries) == nil {
				v.MappedIP = entries
			}
		}
		if sfRaw, ok := patch["src-filter"]; ok {
			b, _ := json.Marshal(sfRaw)
			var entries []FortiRangeEntry
			if json.Unmarshal(b, &entries) == nil {
				v.SrcFilter = entries
			}
		}
		fg.vips[name] = v
		return fg.jsonResp(200, map[string]any{"status": "success"})

	case method == "DELETE" && strings.HasPrefix(p, "/api/v2/cmdb/firewall/vip/"):
		name, _ := url.PathUnescape(strings.TrimPrefix(p, "/api/v2/cmdb/firewall/vip/"))
		if _, ok := fg.vips[name]; !ok {
			return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404})
		}
		for grpName, grp := range fg.vipgrps {
			for _, m := range grp.Member {
				if m.Name == name {
					return fg.jsonResp(500, map[string]any{"status": "error", "error": -23, "cli_error": "entry is used in vipgrp " + grpName})
				}
			}
		}
		delete(fg.vips, name)
		return fg.jsonResp(200, map[string]any{"status": "success"})

	case method == "GET" && p == "/api/v2/cmdb/firewall/vipgrp":
		names := make([]string, 0, len(fg.vipgrps))
		for k := range fg.vipgrps {
			names = append(names, k)
		}
		sort.Strings(names)
		res := make([]FortiVIPGroup, 0, len(names))
		for _, k := range names {
			res = append(res, *fg.vipgrps[k])
		}
		return fg.jsonResp(200, map[string]any{"status": "success", "results": res})

	case method == "GET" && strings.HasPrefix(p, "/api/v2/cmdb/firewall/vipgrp/"):
		name, _ := url.PathUnescape(strings.TrimPrefix(p, "/api/v2/cmdb/firewall/vipgrp/"))
		g, ok := fg.vipgrps[name]
		if !ok {
			return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404})
		}
		return fg.jsonResp(200, map[string]any{"status": "success", "results": []FortiVIPGroup{*g}})

	case method == "POST" && p == "/api/v2/cmdb/firewall/vipgrp":
		var in FortiVIPGroup
		_ = json.Unmarshal([]byte(body), &in)
		if _, exists := fg.vipgrps[in.Name]; exists {
			return fg.jsonResp(424, map[string]any{"status": "error", "error": -5, "cli_error": "duplicate vipgrp"})
		}
		fg.vipgrps[in.Name] = &in
		return fg.jsonResp(200, map[string]any{"status": "success"})

	case method == "DELETE" && strings.HasPrefix(p, "/api/v2/cmdb/firewall/vipgrp/") && !strings.Contains(strings.TrimPrefix(p, "/api/v2/cmdb/firewall/vipgrp/"), "/"):
		name, _ := url.PathUnescape(strings.TrimPrefix(p, "/api/v2/cmdb/firewall/vipgrp/"))
		for pid, set := range fg.policyDst {
			if set[name] {
				return fg.jsonResp(500, map[string]any{"status": "error", "error": -23, "cli_error": fmt.Sprintf("vipgrp %s is used by policy %d", name, pid)})
			}
		}
		delete(fg.vipgrps, name)
		return fg.jsonResp(200, map[string]any{"status": "success"})

	case method == "POST" && strings.HasPrefix(p, "/api/v2/cmdb/firewall/vipgrp/") && strings.HasSuffix(p, "/member"):
		if fg.failGroupAdd {
			return fg.jsonResp(500, map[string]any{"status": "error", "cli_error": "injected group add failure"})
		}
		mid := strings.TrimSuffix(strings.TrimPrefix(p, "/api/v2/cmdb/firewall/vipgrp/"), "/member")
		grpName, _ := url.PathUnescape(mid)
		g, ok := fg.vipgrps[grpName]
		if !ok {
			return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404})
		}
		var m FortiNamedItem
		_ = json.Unmarshal([]byte(body), &m)
		for _, existing := range g.Member {
			if existing.Name == m.Name {
				return fg.jsonResp(424, map[string]any{"status": "error", "error": -5, "cli_error": "duplicate member"})
			}
		}
		g.Member = append(g.Member, m)
		return fg.jsonResp(200, map[string]any{"status": "success"})

	case method == "DELETE" && strings.HasPrefix(p, "/api/v2/cmdb/firewall/vipgrp/") && strings.Contains(p, "/member/"):
		rest := strings.TrimPrefix(p, "/api/v2/cmdb/firewall/vipgrp/")
		gRaw, vRaw, _ := strings.Cut(rest, "/member/")
		grpName, _ := url.PathUnescape(gRaw)
		vipName, _ := url.PathUnescape(vRaw)
		g, ok := fg.vipgrps[grpName]
		if !ok {
			return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404})
		}
		found := false
		var kept []FortiNamedItem
		for _, m := range g.Member {
			if m.Name == vipName {
				found = true
			} else {
				kept = append(kept, m)
			}
		}
		if !found {
			return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404})
		}
		referenced := false
		for _, set := range fg.policyDst {
			if set[grpName] {
				referenced = true
				break
			}
		}
		if len(kept) == 0 && referenced {
			return fg.jsonResp(400, map[string]any{"status": "error", "cli_error": "cannot delete last member of referenced vipgrp"})
		}
		g.Member = kept
		return fg.jsonResp(200, map[string]any{"status": "success"})

	case strings.HasPrefix(p, "/api/v2/cmdb/firewall/policy/") && strings.Contains(p, "/dstaddr"):
		rest := strings.TrimPrefix(p, "/api/v2/cmdb/firewall/policy/")
		pidStr, sub, _ := strings.Cut(rest, "/dstaddr")
		pid, _ := strconv.Atoi(pidStr)
		if fg.policyDst[pid] == nil {
			fg.policyDst[pid] = map[string]bool{}
		}
		if method == "POST" {
			var m FortiNamedItem
			_ = json.Unmarshal([]byte(body), &m)
			if fg.policyDst[pid][m.Name] {
				return fg.jsonResp(424, map[string]any{"status": "error", "error": -5, "cli_error": "duplicate dstaddr"})
			}
			fg.policyDst[pid][m.Name] = true
			return fg.jsonResp(200, map[string]any{"status": "success"})
		}
		if method == "DELETE" {
			name, _ := url.PathUnescape(strings.TrimPrefix(sub, "/"))
			delete(fg.policyDst[pid], name)
			return fg.jsonResp(200, map[string]any{"status": "success"})
		}
	}

	return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404, "cli_error": "unmatched " + method + " " + p})
}

// ---- In-Memory Fake Host ---------------------------------------------------

type fakeHost struct {
	mu       sync.Mutex
	kv       map[string]string
	locks    map[string]string
	services map[string]*sdk.Service
	nodes    []sdk.Node
	plans    []sdk.Plan
	audits   []string
	fg       *mockFortiGate
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		kv:       map[string]string{},
		locks:    map[string]string{},
		services: map[string]*sdk.Service{},
		fg:       newMockFortiGate(),
	}
}

func (f *fakeHost) HTTP(method, rawURL string, headers map[string]string, body, _ string, _ int) (int, string, error) {
	return f.fg.HandleHTTP(method, rawURL, headers, body)
}

func (f *fakeHost) KVGet(key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.kv[key]
	return v, ok, nil
}

func (f *fakeHost) KVSet(key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kv[key] = value
	return nil
}

func (f *fakeHost) KVDelete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.kv, key)
	return nil
}

func (f *fakeHost) KVList(prefix string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var keys []string
	for k := range f.kv {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

func (f *fakeHost) KVBatchGet(keys []string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]string{}
	for _, k := range keys {
		if v, ok := f.kv[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}

func (f *fakeHost) LockAcquire(key string, _ int) (bool, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, busy := f.locks[key]; busy {
		return false, "", nil
	}
	tok := randomID("lk")
	f.locks[key] = tok
	return true, tok, nil
}

func (f *fakeHost) LockRelease(key, ownerToken string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.locks[key] == ownerToken {
		delete(f.locks, key)
	}
	return nil
}

func (f *fakeHost) Service(id string) (*sdk.Service, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.services[id]
	if !ok {
		return nil, errors.New("no such service")
	}
	cp := *s
	return &cp, nil
}

func (f *fakeHost) Services(query string, limit, offset int) ([]sdk.Service, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sdk.Service
	for _, s := range f.services {
		if query == "" || strings.Contains(s.Hostname, query) {
			out = append(out, *s)
		}
	}
	return out, len(out), nil
}

func (f *fakeHost) Nodes() ([]sdk.Node, error) { return f.nodes, nil }
func (f *fakeHost) Plans() ([]sdk.Plan, error) { return f.plans, nil }

func (f *fakeHost) Audit(action, targetType, targetID, detail, result string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, fmt.Sprintf("%s:%s:%s:%s:%s", action, targetType, targetID, detail, result))
}

func (f *fakeHost) Log(_, _ string) {}

// ---- Test Fixtures ---------------------------------------------------------

func baseTestConfig() map[string]string {
	return map[string]string{
		"fortigate_url":                 "https://123.129.211.232",
		"fortigate_token":               "test-bearer-token",
		"fortigate_vdom":                "root",
		"nat_public_ip":                 "123.129.211.233",
		"ext_interface":                 "port1",
		"vipgrp_prefix":                 "vipgrp-nat-233",
		"inbound_policy_id":             "20",
		"port_range":                    "10000-65535",
		"reserved_ports":                "22,80,443,3389,8006,8443,8964",
		"internal_cidr":                 "100.64.100.0/22",
		"tier_standard_plans":           "plan-std",
		"tier_pro_plans":                "plan-pro",
		"default_port_quota":            "5",
		"default_whitelist_quota":       "3",
		"require_whitelist_before_open": "true",
	}
}

func setupEnv(t *testing.T) *fakeHost {
	t.Helper()
	fh := newFakeHost()
	fh.nodes = []sdk.Node{{ID: "node-1", Name: "axuan", Host: "123.129.211.231", Location: "CN"}}
	fh.plans = []sdk.Plan{
		{ID: "plan-std", Name: "基础 KVM 套餐 (5口/3IP)", CPUCores: 2, MemoryMB: 2048, DiskGB: 40, Location: "CN", Active: true},
		{ID: "plan-pro", Name: "高阶 KVM 套餐 (10口/5IP)", CPUCores: 4, MemoryMB: 4096, DiskGB: 80, Location: "CN", Active: true},
	}
	svcStd := &sdk.Service{
		ID:        "11111111-2222-3333-4444-555555555555",
		UserID:    "u-1",
		UserEmail: "cust1@example.com",
		Hostname:  "vm-std-01",
		Status:    "active",
		PlanID:    "plan-std",
		PlanName:  "基础 KVM 套餐 (5口/3IP)",
		IPv4:      []string{"100.64.100.10/22"},
		IPv6:      []string{"2408:8719:1200:123:129:211:231:8010/128"},
		Node:      fh.nodes[0],
		VMID:      101,
	}
	svcPro := &sdk.Service{
		ID:        "aaaa1111-2222-3333-4444-555555555555",
		UserID:    "u-2",
		UserEmail: "cust2@example.com",
		Hostname:  "vm-pro-01",
		Status:    "active",
		PlanID:    "plan-pro",
		PlanName:  "高阶 KVM 套餐 (10口/5IP)",
		IPv4:      []string{"100.64.100.20"},
		IPv6:      []string{"2408:8719:1200:123:129:211:231:8020/128"},
		Node:      fh.nodes[0],
		VMID:      102,
	}
	fh.services[svcStd.ID] = svcStd
	fh.services[svcPro.ID] = svcPro
	host = fh
	nowUTC = func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) }
	return fh
}

// ---- Tests -----------------------------------------------------------------

func TestManifestJSONStrict(t *testing.T) {
	raw, err := os.ReadFile("plugin.json")
	if err != nil {
		t.Fatalf("read plugin.json: %v", err)
	}
	var m sdk.Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("plugin.json failed strict decoding: %v", err)
	}
	if m.ABI != 1 || m.ID != "idc_nat_fortinet" || m.Version != "1.1.0" {
		t.Fatalf("unexpected id/abi/version: %+v", m)
	}
	if sdk.AnyHighRisk(m.Permissions) {
		t.Fatalf("plugin must not require L3 high-risk permissions, got %v", m.Permissions)
	}
	if len(m.HTTPHosts) != 1 || m.HTTPHosts[0] != "$config" {
		t.Fatalf("expected http_hosts=['$config'], got %v", m.HTTPHosts)
	}
	hasProvisioned := false
	for _, ev := range m.Events {
		if ev == sdk.EventServiceProvisioned {
			hasProvisioned = true
		}
	}
	if !hasProvisioned {
		t.Fatalf("expected service.provisioned event in manifest")
	}
	for _, f := range m.Config {
		if f.Key == "allow_custom_ext_port" {
			t.Fatalf("obsolete allow_custom_ext_port must be removed")
		}
		if f.Key == "port_range" && f.Default != "10000-65535" {
			t.Fatalf("expected port_range default 10000-65535, got %q", f.Default)
		}
	}
}

func TestValidatePublicIPv4(t *testing.T) {
	valid := []string{"1.1.1.1", "114.80.12.34", "223.5.5.5", " 8.8.8.8 "}
	for _, ip := range valid {
		norm, err := ValidatePublicIPv4(ip)
		if err != nil || norm == "" {
			t.Fatalf("expected valid public IPv4 %q, got err=%v", ip, err)
		}
	}
	invalid := []string{
		"", "0.0.0.0", "0.0.0.0/0", "1.2.3.0/24", "1.2.3.1-1.2.3.5", "1.2.3.4:80",
		"10.0.0.1", "100.64.100.1", "100.127.255.254", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "172.31.255.1", "192.0.2.1", "192.168.1.1", "198.51.100.10",
		"203.0.113.5", "224.0.0.1", "255.255.255.255", "2408:8719:1200::1",
	}
	for _, ip := range invalid {
		if got, err := ValidatePublicIPv4(ip); err == nil {
			t.Fatalf("expected %q to be rejected, but got %q", ip, got)
		}
	}
}

func TestQuotas_Standard5x3_Pro10x5_Override_NodeScope(t *testing.T) {
	fh := setupEnv(t)
	cfg, err := parseSettings(baseTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	eqStd := ResolveQuota(cfg, fh.services["11111111-2222-3333-4444-555555555555"], nil, nil, nil)
	if !eqStd.Enabled || eqStd.PortQuota != 5 || eqStd.WhitelistQuota != 3 {
		t.Fatalf("unexpected standard quota: %+v", eqStd)
	}
	eqPro := ResolveQuota(cfg, fh.services["aaaa1111-2222-3333-4444-555555555555"], nil, nil, nil)
	if !eqPro.Enabled || eqPro.PortQuota != 10 || eqPro.WhitelistQuota != 5 {
		t.Fatalf("unexpected pro quota: %+v", eqPro)
	}

	raw := baseTestConfig()
	raw["default_port_quota"] = "0"
	cfgStrict, _ := parseSettings(raw)
	svcOther := &sdk.Service{ID: "s-other", PlanID: "plan-free", Node: fh.nodes[0]}
	if eq := ResolveQuota(cfgStrict, svcOther, nil, nil, nil); eq.Enabled {
		t.Fatalf("expected plan-free disabled when default_port_quota=0")
	}

	raw["nodes"] = "node-99"
	cfgNode, _ := parseSettings(raw)
	if eq := ResolveQuota(cfgNode, fh.services["11111111-2222-3333-4444-555555555555"], nil, nil, nil); eq.Enabled {
		t.Fatalf("expected excluded node disabled")
	}
}

func TestProvisionAndLazyRandomSlotAllocation_NoOverlap(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svcStd := fh.services["11111111-2222-3333-4444-555555555555"] // 5 slots
	svcPro := fh.services["aaaa1111-2222-3333-4444-555555555555"] // 10 slots

	// 1. Trigger service.provisioned event for Standard VM -> 5 random fixed ports in 10000-65535.
	rEv := handle(&sdk.Request{
		Kind:    sdk.KindEvent,
		Config:  cfg,
		Service: svcStd,
		Event:   &sdk.Event{Name: sdk.EventServiceProvisioned},
	})
	if rEv.Error != "" {
		t.Fatalf("service.provisioned failed: %s", rEv.Error)
	}
	stStd, ok, _ := loadServiceState(svcStd.ID)
	if !ok || len(stStd.Slots) != 5 {
		t.Fatalf("expected 5 auto-allocated slots for standard plan, got %d", len(stStd.Slots))
	}

	// 2. Lazy open client_panel for Pro VM -> 10 random fixed ports, zero overlap with Standard VM!
	rPro := handle(&sdk.Request{
		Kind:    sdk.KindClientPanel,
		Config:  cfg,
		Service: svcPro,
		Actor:   sdk.Actor{Type: "customer", ID: "u-2"},
	})
	assertUIContract(t, rPro)
	stPro, ok, _ := loadServiceState(svcPro.ID)
	if !ok || len(stPro.Slots) != 10 {
		t.Fatalf("expected 10 auto-allocated slots for pro plan, got %d", len(stPro.Slots))
	}

	seen := map[int]string{}
	for _, s := range stStd.Slots {
		if s.ExtPort < 10000 || s.ExtPort > 65535 || s.Mapped {
			t.Fatalf("invalid initial std slot: %+v", s)
		}
		if prev, dup := seen[s.ExtPort]; dup {
			t.Fatalf("duplicate port %d across %s and std", s.ExtPort, prev)
		}
		seen[s.ExtPort] = "std"
	}
	for _, s := range stPro.Slots {
		if s.ExtPort < 10000 || s.ExtPort > 65535 || s.Mapped {
			t.Fatalf("invalid initial pro slot: %+v", s)
		}
		if prev, dup := seen[s.ExtPort]; dup {
			t.Fatalf("duplicate port %d across %s and pro", s.ExtPort, prev)
		}
		seen[s.ExtPort] = "pro"
	}

	// 3. Re-opening client_panel must NEVER alter or re-roll already allocated fixed external ports.
	origPorts := make([]int, len(stPro.Slots))
	for i, s := range stPro.Slots {
		origPorts[i] = s.ExtPort
	}
	rPro2 := handle(&sdk.Request{
		Kind:    sdk.KindClientPanel,
		Config:  cfg,
		Service: svcPro,
		Actor:   sdk.Actor{Type: "customer", ID: "u-2"},
	})
	assertUIContract(t, rPro2)
	stPro2, _, _ := loadServiceState(svcPro.ID)
	for i, s := range stPro2.Slots {
		if s.ExtPort != origPorts[i] {
			t.Fatalf("fixed external port mutated across refreshes: %d -> %d", origPorts[i], s.ExtPort)
		}
	}
}

func TestClient_BindEditUnbind_StrictExternalPortLock_And_Port65535(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["11111111-2222-3333-4444-555555555555"] // 5 slots

	// Seed initial panel so 5 fixed random slots exist.
	r0 := handle(&sdk.Request{Kind: sdk.KindClientPanel, Config: cfg, Service: svc, Actor: sdk.Actor{Type: "customer", ID: "u-1"}})
	assertUIContract(t, r0)
	st, _, _ := loadServiceState(svc.ID)
	slot0 := st.Slots[0]

	// 1. Customer binds slot0 -> internal SSH 22 (whitelist empty => must enforce 192.0.2.1 blackhole).
	rBind := handle(&sdk.Request{
		Kind:    sdk.KindClientPanel,
		Action:  "slot_bind",
		Config:  cfg,
		Service: svc,
		Actor:   sdk.Actor{Type: "customer", ID: "u-1"},
		Input:   map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "22", "remark": "SSH"},
	})
	if rBind.UserError != "" {
		t.Fatalf("slot_bind failed: %s", rBind.UserError)
	}
	assertUIContract(t, rBind)
	vipTCP := VIPName(svc.ID, slot0.ExtPort, "tcp")
	fv, ok := fh.fg.vips[vipTCP]
	if !ok || fv.MappedPort != "22" || fv.ExtPort != strconv.Itoa(slot0.ExtPort) {
		t.Fatalf("unexpected VIP state after bind: %+v", fv)
	}
	if len(fv.SrcFilter) != 1 || fv.SrcFilter[0].Range != blackholeWhitelistIP {
		t.Fatalf("expected 192.0.2.1 blackhole on empty whitelist, got %+v", fv.SrcFilter)
	}

	// 2. Customer updates internal port & upgrades protocol tcp -> tcp_udp -> udp without changing external port.
	rDual := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp_udp", "int_port": "25565", "remark": "MC"},
	})
	if rDual.UserError != "" {
		t.Fatalf("protocol upgrade tcp->tcp_udp failed: %s", rDual.UserError)
	}
	vipUDP := VIPName(svc.ID, slot0.ExtPort, "udp")
	if _, hasUDP := fh.fg.vips[vipUDP]; !hasUDP || fh.fg.vips[vipTCP].MappedPort != "25565" {
		t.Fatalf("expected both tcp and udp VIPs at port 25565 on %d", slot0.ExtPort)
	}

	rUDPOnly := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "udp", "int_port": "7777", "remark": "GameUDP"},
	})
	if rUDPOnly.UserError != "" {
		t.Fatalf("protocol change tcp_udp->udp failed: %s", rUDPOnly.UserError)
	}
	if _, stillTCP := fh.fg.vips[vipTCP]; stillTCP {
		t.Fatalf("expected old tcp VIP %s removed when switching to udp-only", vipTCP)
	}
	if fh.fg.vips[vipUDP].MappedPort != "7777" {
		t.Fatalf("expected udp VIP updated to 7777")
	}

	// 3. Customer attempts to tamper with external port -> MUST BE BLOCKED!
	rTamper1 := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "22", "ext_port": "19999"},
	})
	if rTamper1.UserError == "" {
		t.Fatalf("expected customer supplying ext_port in slot_bind to be refused")
	}
	for _, blockedAct := range []string{"admin_slot_change_ext", "admin_slot_reroll", "admin_reroll_all", "admin_slot_add", "admin_slot_delete"} {
		resp := handle(&sdk.Request{
			Kind: sdk.KindClientPanel, Action: blockedAct, Config: cfg, Service: svc,
			Actor: sdk.Actor{Type: "customer", ID: "u-1"},
			Input: map[string]string{"slot_id": slot0.ID, "ext_port": "19999"},
		})
		if resp.UserError == "" {
			t.Fatalf("customer action %q should be strictly blocked", blockedAct)
		}
	}
	stAfter, _, _ := loadServiceState(svc.ID)
	if stAfter.Slots[0].ExtPort != slot0.ExtPort {
		t.Fatalf("customer managed to change fixed external port %d -> %d", slot0.ExtPort, stAfter.Slots[0].ExtPort)
	}

	// 4. Customer unbinds slot0 -> deletes VIP cleanly (leaving primary placeholder on port 1!), keeps fixed slot!
	rUnbind := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_unbind", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": slot0.ID},
	})
	if rUnbind.UserError != "" {
		t.Fatalf("slot_unbind failed: %s", rUnbind.UserError)
	}
	if _, exists := fh.fg.vips[vipUDP]; exists {
		t.Fatalf("expected VIP %s removed after unbind", vipUDP)
	}
	ph, hasPH := fh.fg.vips[PlaceholderVIPName("123.129.211.233")]
	if !hasPH || ph.ExtPort != "1" {
		t.Fatalf("expected primary placeholder on port 1 (not 65535), got %+v", ph)
	}

	// Verify customer port 65535 can actually be allocated & bound alongside placeholder port 1!
	rStaffSet65535 := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_slot_change_ext", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "staff", Email: "admin@idc.local"},
		Input: map[string]string{"slot_id": slot0.ID, "ext_port": "65535"},
	})
	if rStaffSet65535.UserError != "" {
		t.Fatalf("admin setting slot to port 65535 failed: %s", rStaffSet65535.UserError)
	}
	rBind65535 := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "443", "remark": "HTTPS"},
	})
	if rBind65535.UserError != "" {
		t.Fatalf("binding external port 65535 failed (placeholder conflict?): %s", rBind65535.UserError)
	}
}

func TestWhitelist_Caps_And_Blackhole(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svcStd := fh.services["11111111-2222-3333-4444-555555555555"] // 3 IPs
	svcPro := fh.services["aaaa1111-2222-3333-4444-555555555555"] // 5 IPs

	handle(&sdk.Request{Kind: sdk.KindClientPanel, Config: cfg, Service: svcStd, Actor: sdk.Actor{Type: "customer", ID: "u-1"}})
	st, _, _ := loadServiceState(svcStd.ID)
	handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: svcStd,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": st.Slots[0].ID, "protocol": "tcp", "int_port": "22"},
	})
	vipName := VIPName(svcStd.ID, st.Slots[0].ExtPort, "tcp")

	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"} {
		if r := handle(&sdk.Request{
			Kind: sdk.KindClientPanel, Action: "wl_add", Config: cfg, Service: svcStd,
			Actor: sdk.Actor{Type: "customer", ID: "u-1"},
			Input: map[string]string{"ip": ip},
		}); r.UserError != "" {
			t.Fatalf("wl_add %s failed: %s", ip, r.UserError)
		}
	}
	if r := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_add", Config: cfg, Service: svcStd,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"ip": "223.5.5.5"},
	}); r.UserError == "" {
		t.Fatalf("expected 4th whitelist IP rejected on standard tier")
	}
	if got := fh.fg.vips[vipName].SrcFilter; len(got) != 3 {
		t.Fatalf("expected 3 src-filter IPs, got %+v", got)
	}

	if r := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_replace", Config: cfg, Service: svcStd,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"ips": ""},
	}); r.UserError != "" {
		t.Fatalf("wl_replace clear failed: %s", r.UserError)
	}
	if got := fh.fg.vips[vipName].SrcFilter; len(got) != 1 || got[0].Range != blackholeWhitelistIP {
		t.Fatalf("expected blackhole 192.0.2.1 after clearing whitelist, got %+v", got)
	}

	// Pro tier: 5 whitelist IPs allowed, 6th rejected.
	handle(&sdk.Request{Kind: sdk.KindClientPanel, Config: cfg, Service: svcPro, Actor: sdk.Actor{Type: "customer", ID: "u-2"}})
	if r := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_replace", Config: cfg, Service: svcPro,
		Actor: sdk.Actor{Type: "customer", ID: "u-2"},
		Input: map[string]string{"ips": "1.1.1.1,8.8.8.8,9.9.9.9,223.5.5.5,114.114.114.114"},
	}); r.UserError != "" {
		t.Fatalf("expected 5 IPs allowed on pro tier, got: %s", r.UserError)
	}
	if r := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_add", Config: cfg, Service: svcPro,
		Actor: sdk.Actor{Type: "customer", ID: "u-2"},
		Input: map[string]string{"ip": "119.29.29.29"},
	}); r.UserError == "" {
		t.Fatalf("expected 6th IP blocked on pro tier")
	}
}

func TestAdminOnly_ExtPortChange_Reroll_Add_Delete(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["11111111-2222-3333-4444-555555555555"]

	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceProvisioned}})
	st, _, _ := loadServiceState(svc.ID)
	s0 := st.Slots[0]
	s1 := st.Slots[1]

	// Bind s0 so it has a live FortiGate VIP.
	handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": s0.ID, "protocol": "tcp_udp", "int_port": "8888", "remark": "App"},
	})

	// 1. Non-staff actor calling admin_service_panel mutation MUST be blocked.
	if r := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_slot_change_ext", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": s0.ID, "ext_port": "30001"},
	}); r.UserError == "" {
		t.Fatalf("expected non-staff rejected on admin_service_panel")
	}

	// 2. Staff tries to collide s0 onto s1's already leased external port -> must fail without losing s0's VIP!
	if r := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_slot_change_ext", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "staff", Email: "ops@idc.local"},
		Input: map[string]string{"slot_id": s0.ID, "ext_port": strconv.Itoa(s1.ExtPort)},
	}); r.UserError == "" {
		t.Fatalf("expected collision refusal when changing to sibling's leased port")
	}
	if _, ok := fh.fg.vips[VIPName(svc.ID, s0.ExtPort, "tcp")]; !ok {
		t.Fatalf("old VIP disappeared on failed port change")
	}

	// 3. Staff changes s0 external port to 35555 -> migrates VIPs cleanly & swaps lease!
	targetPort := 35555
	if targetPort == s1.ExtPort {
		targetPort = 35556
	}
	rMig := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_slot_change_ext", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "staff", Email: "ops@idc.local"},
		Input: map[string]string{"slot_id": s0.ID, "ext_port": strconv.Itoa(targetPort)},
	})
	if rMig.UserError != "" {
		t.Fatalf("admin_slot_change_ext failed: %s", rMig.UserError)
	}
	assertUIContract(t, rMig)
	if _, oldStill := fh.fg.vips[VIPName(svc.ID, s0.ExtPort, "tcp")]; oldStill {
		t.Fatalf("expected old VIP removed after admin migration")
	}
	if _, newTCP := fh.fg.vips[VIPName(svc.ID, targetPort, "tcp")]; !newTCP {
		t.Fatalf("expected new TCP VIP created at %d", targetPort)
	}
	if _, newUDP := fh.fg.vips[VIPName(svc.ID, targetPort, "udp")]; !newUDP {
		t.Fatalf("expected new UDP VIP created at %d", targetPort)
	}
	if _, oldLeased, _ := loadPortLease("123.129.211.233", s0.ExtPort); oldLeased {
		t.Fatalf("expected old lease released")
	}
	if _, newLeased, _ := loadPortLease("123.129.211.233", targetPort); !newLeased {
		t.Fatalf("expected new lease committed at %d", targetPort)
	}

	// 4. Staff adds a 6th slot & rerolls all 6 slots & deletes the 6th slot.
	rAdd := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_slot_add", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "staff", Email: "ops@idc.local"},
		Input: map[string]string{"port_mode": "custom", "ext_port": "44444"},
	})
	if rAdd.UserError != "" {
		t.Fatalf("admin_slot_add failed: %s", rAdd.UserError)
	}
	rRerollAll := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_reroll_all", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "staff", Email: "ops@idc.local"},
	})
	if rRerollAll.UserError != "" {
		t.Fatalf("admin_reroll_all failed: %s", rRerollAll.UserError)
	}
	stNow, _, _ := loadServiceState(svc.ID)
	if len(stNow.Slots) != 6 {
		t.Fatalf("expected 6 slots after admin add + reroll, got %d", len(stNow.Slots))
	}
	rDel := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_slot_delete", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "staff", Email: "ops@idc.local"},
		Input: map[string]string{"slot_id": stNow.Slots[5].ID},
	})
	if rDel.UserError != "" {
		t.Fatalf("admin_slot_delete failed: %s", rDel.UserError)
	}
	stFinal, _, _ := loadServiceState(svc.ID)
	if len(stFinal.Slots) != 5 {
		t.Fatalf("expected 5 slots after delete, got %d", len(stFinal.Slots))
	}
}

func TestPlanUpgrade_Reconfigured_TopsUpSlotsAndSyncsIP(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := *fh.services["11111111-2222-3333-4444-555555555555"] // 5 slots

	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: &svc, Event: &sdk.Event{Name: sdk.EventServiceProvisioned}})
	stBefore, _, _ := loadServiceState(svc.ID)
	first5 := make([]int, 5)
	for i, s := range stBefore.Slots {
		first5[i] = s.ExtPort
	}
	// Map slot 0.
	handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: &svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": stBefore.Slots[0].ID, "protocol": "tcp", "int_port": "22"},
	})

	// Upgrade plan from plan-std (5) -> plan-pro (10) and move internal IP!
	svc.PlanID = "plan-pro"
	svc.IPv4 = []string{"100.64.100.99"}
	rUp := handle(&sdk.Request{
		Kind: sdk.KindEvent, Config: cfg, Service: &svc,
		Event: &sdk.Event{Name: sdk.EventServiceReconfigured},
	})
	if rUp.Error != "" {
		t.Fatalf("reconfigured event failed: %s", rUp.Error)
	}
	stAfter, _, _ := loadServiceState(svc.ID)
	if len(stAfter.Slots) != 10 {
		t.Fatalf("expected 10 slots after upgrade from std to pro, got %d", len(stAfter.Slots))
	}
	afterSet := map[int]bool{}
	for _, s := range stAfter.Slots {
		afterSet[s.ExtPort] = true
	}
	for _, p := range first5 {
		if !afterSet[p] {
			t.Fatalf("upgrade lost original fixed external port %d", p)
		}
	}
	vip0 := VIPName(svc.ID, first5[0], "tcp")
	if fh.fg.vips[vip0].MappedIP[0].Range != "100.64.100.99" {
		t.Fatalf("expected mappedip auto-updated to 100.64.100.99, got %+v", fh.fg.vips[vip0].MappedIP)
	}
}

func TestPartialRollback_OverflowBucketing_And_TerminateCleanup(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["11111111-2222-3333-4444-555555555555"]

	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceProvisioned}})
	st, _, _ := loadServiceState(svc.ID)
	slot0 := st.Slots[0]

	// 1. Partial failure rollback during tcp_udp bind.
	fh.fg.failVIPProto = "udp"
	rFail := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp_udp", "int_port": "5000"},
	})
	fh.fg.failVIPProto = ""
	if rFail.UserError == "" {
		t.Fatalf("expected injected udp error")
	}
	if _, leaked := fh.fg.vips[VIPName(svc.ID, slot0.ExtPort, "tcp")]; leaked {
		t.Fatalf("expected tcp VIP rolled back on partial udp failure")
	}

	// 2. Overflow bucketing at 900 members in primary group.
	grp := fh.fg.vipgrps["vipgrp-nat-233"]
	for i := 0; i < 900; i++ {
		grp.Member = append(grp.Member, FortiNamedItem{Name: fmt.Sprintf("pre-vip-%03d", i)})
	}
	rBind := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "80"},
	})
	if rBind.UserError != "" {
		t.Fatalf("bind with overflow bucket failed: %s", rBind.UserError)
	}
	b2, ok := fh.fg.vipgrps["vipgrp-nat-233-b2"]
	if !ok || len(b2.Member) != 1 || !fh.fg.policyDst[20]["vipgrp-nat-233-b2"] {
		t.Fatalf("expected overflow bucket vipgrp-nat-233-b2 bound to policy 20")
	}

	// 3. Suspend / Unsuspend / Terminate lifecycle -> releases ALL 5 slot leases (mapped AND unmapped)!
	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceSuspended}})
	vipName := VIPName(svc.ID, slot0.ExtPort, "tcp")
	if fh.fg.vips[vipName].Status != "disable" {
		t.Fatalf("expected disabled status after suspend")
	}
	handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceUnsuspended}})
	if fh.fg.vips[vipName].Status != "enable" {
		t.Fatalf("expected enable status after unsuspend")
	}

	if rTerm := handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceTerminated}}); rTerm.Error != "" {
		t.Fatalf("terminate failed: %s", rTerm.Error)
	}
	if _, stillVIP := fh.fg.vips[vipName]; stillVIP {
		t.Fatalf("expected VIP deleted on termination")
	}
	if _, stillB2 := fh.fg.vipgrps["vipgrp-nat-233-b2"]; stillB2 {
		t.Fatalf("expected empty overflow bucket torn down on termination")
	}
	if _, found, _ := loadServiceState(svc.ID); found {
		t.Fatalf("expected KV service state cleared on termination")
	}
	for _, s := range st.Slots {
		if _, leased, _ := loadPortLease("123.129.211.233", s.ExtPort); leased {
			t.Fatalf("expected port lease %d released on termination", s.ExtPort)
		}
	}
}

func TestAdminPage_Pools_Plans_Reconcile_And_LegacyMigration(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()

	// Seed legacy v1.0.0 KV record to ensure transparent upgrade to PortSlot!
	legacyID := "legacy11-2222-3333-4444-555555555555"
	fh.kv[svcKVKey(legacyID)] = `{"service_id":"legacy11-2222-3333-4444-555555555555","hostname":"vm-legacy","mappings":[{"id":"m_1","protocol":"tcp","ext_ip":"123.129.211.233","ext_port":12022,"int_ip":"100.64.100.50","int_port":22,"vip_names":["idc-legacy11-12022-tcp"],"vip_group":"vipgrp-nat-233","created_at":"2026-12-01"}]}`
	migrated, ok, err := loadServiceState(legacyID)
	if err != nil || !ok || len(migrated.Slots) != 1 || !migrated.Slots[0].Mapped || migrated.Slots[0].ExtPort != 12022 {
		t.Fatalf("legacy migration failed: ok=%v err=%v st=%+v", ok, err, migrated)
	}
	_ = host.KVDelete(svcKVKey(legacyID))

	// Seed orphan VIP
	fh.fg.vips["idc-orphan-10999-tcp"] = FortiVIP{
		Name: "idc-orphan-10999-tcp", ExtIP: "123.129.211.233", ExtPort: "10999",
		Protocol: "tcp", MappedPort: "22", MappedIP: []FortiRangeEntry{{Range: "100.64.100.88"}},
	}
	fh.fg.vipgrps["vipgrp-nat-233"].Member = append(fh.fg.vipgrps["vipgrp-nat-233"].Member, FortiNamedItem{Name: "idc-orphan-10999-tcp"})

	rHealth := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "health_check", Config: cfg, Actor: sdk.Actor{Type: "staff", Email: "admin@idc.local"}})
	assertUIContract(t, rHealth)
	if rHealth.Notice == nil || rHealth.Notice.Tone != "success" {
		t.Fatalf("expected healthy notice")
	}

	fh.fg.nextErr = errors.New("tls: failed to verify certificate: x509: cannot validate certificate for 123.129.211.232 because it doesn't contain any IP SANs")
	rTLS := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "health_check", Config: cfg, Actor: sdk.Actor{Type: "staff"}})
	if rTLS.Notice == nil || !strings.Contains(rTLS.Notice.Text, "scripts/setup-fortigate-tls") {
		t.Fatalf("expected actionable TLS SAN guidance, got %+v", rTLS.Notice)
	}

	rScan := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "reconcile_scan", Config: cfg, Actor: sdk.Actor{Type: "staff"}})
	assertUIContract(t, rScan)
	rep := loadReconcileReport()
	if rep == nil || len(rep.OrphanVIPs) != 1 {
		t.Fatalf("expected 1 orphan VIP, got %+v", rep)
	}
	rClean := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "orphan_cleanup", Config: cfg, Actor: sdk.Actor{Type: "staff"},
		Input: map[string]string{"vip_name": "idc-orphan-10999-tcp", "ext_ip": "123.129.211.233"},
	})
	assertUIContract(t, rClean)

	rPool := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "pool_add", Config: cfg, Actor: sdk.Actor{Type: "staff"},
		Input: map[string]string{"ip": "123.129.211.234", "ext_interface": "port1", "policy_id": "21", "note": "VIP池"},
	})
	if rPool.UserError != "" {
		t.Fatalf("pool_add failed: %s", rPool.UserError)
	}
	rPlan := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "plan_set", Config: cfg, Actor: sdk.Actor{Type: "staff"},
		Input: map[string]string{"plan_id": "plan-std", "plan_name": "基础 KVM", "ports": "12", "wl": "6", "public_ip": "123.129.211.234"},
	})
	assertUIContract(t, rPlan)

	parsedCfg, _ := parseSettings(cfg)
	svc := fh.services["11111111-2222-3333-4444-555555555555"]
	eq := ResolveQuota(parsedCfg, svc, loadPlanTiers(), nil, loadIPPools(parsedCfg))
	if eq.PortQuota != 12 || eq.WhitelistQuota != 6 || eq.PublicIP != "123.129.211.234" {
		t.Fatalf("expected overridden plan tier & pool .234 routing, got %+v", eq)
	}
}

// ---- Declarative UI Contract Validator -------------------------------------

var validActionRe = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

var validConsoleIcons = map[string]bool{
	"Home": true, "Server": true, "Store": true, "Wallet": true, "Person": true, "People": true,
	"Shield": true, "Check": true, "CheckCircle": true, "X": true, "Plus": true, "Minus": true,
	"ChevronRight": true, "ChevronLeft": true, "ChevronDown": true, "ChevronUp": true,
	"Refresh": true, "Power": true, "Search": true, "Gear": true, "Clipboard": true, "Grid": true,
	"Brush": true, "Send": true, "Telegram": true, "Tag": true, "List": true, "Warning": true,
	"Info": true, "Copy": true, "Eye": true, "EyeOff": true, "Logout": true, "ArrowUpRight": true,
	"ArrowRight": true, "Sparkles": true, "Bolt": true, "Disk": true, "Cpu": true, "Memory": true,
	"Globe": true, "Clock": true, "Lock": true, "Key": true, "Mail": true, "Phone": true,
	"IdCard": true, "Terminal": true, "Trash": true, "Menu": true, "Cart": true, "Receipt": true,
	"Bank": true, "Undo": true, "Bell": true, "Ticket": true, "Paperclip": true, "Image": true,
	"File": true, "Monitor": true, "Calendar": true, "Filter": true, "Chart": true, "Puzzle": true,
	"BookOpen": true, "Expand": true, "Spinner": true,
}

func assertUIContract(t *testing.T, resp *sdk.Response) {
	t.Helper()
	if resp == nil {
		t.Fatal("nil response")
	}
	if len([]rune(resp.UserError)) > 300 {
		t.Fatalf("UserError exceeds 300 runes")
	}
	if resp.Notice != nil && len([]rune(resp.Notice.Text)) > 300 {
		t.Fatalf("Notice.Text exceeds 300 runes")
	}
	if len(resp.Blocks) > 200 {
		t.Fatalf("Blocks exceed 200")
	}
	headings := 0
	for _, b := range resp.Blocks {
		if b.Type == "heading" {
			headings++
		}
		checkBlock(t, b)
	}
	if headings > 1 {
		t.Fatalf("top-level blocks must avoid multiple headings alongside tabs (found %d)", headings)
	}
}

func checkButton(t *testing.T, btn sdk.Button) {
	t.Helper()
	if btn.Action == "" || !validActionRe.MatchString(btn.Action) {
		t.Fatalf("button %q has invalid Action %q", btn.Label, btn.Action)
	}
	if len([]rune(btn.Label)) > 60 {
		t.Fatalf("button label too long: %q", btn.Label)
	}
	if len([]rune(btn.Confirm)) > 300 {
		t.Fatalf("button confirm too long: %q", btn.Confirm)
	}
	for _, sub := range btn.Menu {
		checkButton(t, sub)
	}
}

func checkBlock(t *testing.T, b sdk.Block) {
	t.Helper()
	if b.Hero != nil {
		if b.Hero.Address != "" {
			t.Fatalf("Hero.Address must stay empty")
		}
		if b.Hero.Icon != "" && !validConsoleIcons[b.Hero.Icon] {
			t.Fatalf("unknown Hero icon %q", b.Hero.Icon)
		}
		for _, a := range b.Hero.Actions {
			checkButton(t, a)
		}
	}
	for _, btn := range b.Buttons {
		checkButton(t, btn)
	}
	if b.Submit != nil {
		checkButton(t, *b.Submit)
	}
	for _, r := range b.Rows {
		for _, btn := range r.Buttons {
			checkButton(t, btn)
		}
	}
	for _, tab := range b.Tabs {
		if tab.Icon != "" && !validConsoleIcons[tab.Icon] {
			t.Fatalf("unknown Tab icon %q", tab.Icon)
		}
		for _, child := range tab.Blocks {
			checkBlock(t, child)
		}
	}
}
