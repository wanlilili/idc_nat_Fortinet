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
		// Enforce FortiOS: cannot delete a VIP still referenced in any vipgrp.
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
		// Enforce FortiOS: cannot remove last member if group is referenced by a policy.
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
		"port_range":                    "10000-10100",
		"reserved_ports":                "22,80,443,3389,8964",
		"internal_cidr":                 "100.64.100.0/22",
		"tier_standard_plans":           "plan-std",
		"tier_pro_plans":                "plan-pro",
		"default_port_quota":            "5",
		"default_whitelist_quota":       "3",
		"allow_custom_ext_port":         "true",
		"require_whitelist_before_open": "true",
	}
}

func setupEnv(t *testing.T) *fakeHost {
	t.Helper()
	fh := newFakeHost()
	fh.nodes = []sdk.Node{{ID: "node-1", Name: "axuan", Host: "123.129.211.231", Location: "CN"}}
	fh.plans = []sdk.Plan{
		{ID: "plan-std", Name: "基础 KVM 套餐", CPUCores: 2, MemoryMB: 2048, DiskGB: 40, Location: "CN", Active: true},
		{ID: "plan-pro", Name: "高阶 KVM 套餐", CPUCores: 4, MemoryMB: 4096, DiskGB: 80, Location: "CN", Active: true},
	}
	svcStd := &sdk.Service{
		ID:        "11111111-2222-3333-4444-555555555555",
		UserID:    "u-1",
		UserEmail: "cust1@example.com",
		Hostname:  "vm-std-01",
		Status:    "active",
		PlanID:    "plan-std",
		PlanName:  "基础 KVM 套餐",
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
		PlanName:  "高阶 KVM 套餐",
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
	if m.ABI != 1 || m.ID != "idc_nat_fortinet" {
		t.Fatalf("unexpected id/abi: %+v", m)
	}
	if sdk.AnyHighRisk(m.Permissions) {
		t.Fatalf("plugin must not require L3 high-risk permissions, got %v", m.Permissions)
	}
	if len(m.HTTPHosts) != 1 || m.HTTPHosts[0] != "$config" {
		t.Fatalf("expected http_hosts=['$config'], got %v", m.HTTPHosts)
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
		"",
		"0.0.0.0",
		"0.0.0.0/0",
		"1.2.3.0/24",
		"1.2.3.1-1.2.3.5",
		"1.2.3.4:80",
		"10.0.0.1",
		"100.64.100.1",
		"100.127.255.254",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"172.31.255.1",
		"192.0.2.1", // blackhole IP must be rejected from customer input
		"192.168.1.1",
		"198.51.100.10",
		"203.0.113.5",
		"224.0.0.1",
		"255.255.255.255",
		"2408:8719:1200::1",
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

	// Verify explicit default_port_quota=0 hides non-selected plans.
	raw := baseTestConfig()
	raw["default_port_quota"] = "0"
	cfgStrict, err := parseSettings(raw)
	if err != nil {
		t.Fatal(err)
	}
	svcOther := &sdk.Service{ID: "s-other", PlanID: "plan-free", Node: fh.nodes[0]}
	if eq := ResolveQuota(cfgStrict, svcOther, nil, nil, nil); eq.Enabled {
		t.Fatalf("expected plan-free disabled when default_port_quota=0, got %+v", eq)
	}

	// Verify node scoping excludes non-enabled nodes.
	raw["nodes"] = "node-99"
	cfgNode, _ := parseSettings(raw)
	if eq := ResolveQuota(cfgNode, fh.services["11111111-2222-3333-4444-555555555555"], nil, nil, nil); eq.Enabled {
		t.Fatalf("expected excluded node disabled")
	}
}

func TestClientPanel_PortsAndWhitelistLifecycle(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["11111111-2222-3333-4444-555555555555"] // 5 ports / 3 whitelist

	// 1. Render initial panel
	r0 := handle(&sdk.Request{Kind: sdk.KindClientPanel, Config: cfg, Service: svc, Actor: sdk.Actor{Type: "customer", ID: "u-1"}})
	assertUIContract(t, r0)
	if len(r0.Blocks) != 2 || r0.Blocks[0].Type != "hero" || r0.Blocks[1].Type != "tabs" {
		t.Fatalf("expected hero+tabs layout, got %#v", r0.Blocks)
	}

	// 2. Create first mapping with custom port 10022 while whitelist is still empty -> must enforce 192.0.2.1 blackhole!
	r1 := handle(&sdk.Request{
		Kind:    sdk.KindClientPanel,
		Action:  "port_create",
		Config:  cfg,
		Service: svc,
		Actor:   sdk.Actor{Type: "customer", ID: "u-1"},
		Input:   map[string]string{"protocol": "tcp", "int_port": "22", "port_mode": "custom", "ext_port": "10022", "remark": "SSH"},
	})
	if r1.UserError != "" {
		t.Fatalf("unexpected error: %s", r1.UserError)
	}
	assertUIContract(t, r1)
	vipSSH := VIPName(svc.ID, 10022, "tcp")
	fv, ok := fh.fg.vips[vipSSH]
	if !ok {
		t.Fatalf("expected FortiGate VIP %s to be created", vipSSH)
	}
	if len(fv.SrcFilter) != 1 || fv.SrcFilter[0].Range != blackholeWhitelistIP {
		t.Fatalf("SECURITY VIOLATION: expected blackhole 192.0.2.1 on empty whitelist, got %+v", fv.SrcFilter)
	}
	if fv.MappedIP[0].Range != "100.64.100.10" || fv.MappedPort != "22" {
		t.Fatalf("unexpected mapped target: %+v", fv)
	}

	// 3. Create tcp_udp dual mapping -> creates 2 VIPs, counts as 1 port quota slot.
	r2 := handle(&sdk.Request{
		Kind:    sdk.KindClientPanel,
		Action:  "port_create",
		Config:  cfg,
		Service: svc,
		Actor:   sdk.Actor{Type: "customer", ID: "u-1"},
		Input:   map[string]string{"protocol": "tcp_udp", "int_port": "25565", "port_mode": "auto", "remark": "MC"},
	})
	if r2.UserError != "" {
		t.Fatalf("tcp_udp create failed: %s", r2.UserError)
	}
	st, _, _ := loadServiceState(svc.ID)
	if len(st.Mappings) != 2 {
		t.Fatalf("expected 2 logical mappings, got %d", len(st.Mappings))
	}
	var dual *PortMappingRecord
	for i := range st.Mappings {
		if st.Mappings[i].Protocol == "tcp_udp" {
			dual = &st.Mappings[i]
			break
		}
	}
	if dual == nil || len(dual.VIPNames) != 2 {
		t.Fatalf("expected tcp_udp mapping with 2 VIP names, got %+v", st.Mappings)
	}

	// 4. Add 3 public whitelist IPs (capped at 3) and reject 4th.
	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"} {
		resp := handle(&sdk.Request{
			Kind: sdk.KindClientPanel, Action: "wl_add", Config: cfg, Service: svc,
			Actor: sdk.Actor{Type: "customer", ID: "u-1"},
			Input: map[string]string{"ip": ip},
		})
		if resp.UserError != "" {
			t.Fatalf("wl_add %s failed: %s", ip, resp.UserError)
		}
	}
	if resp := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_add", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"ip": "223.5.5.5"},
	}); resp.UserError == "" {
		t.Fatalf("expected 4th whitelist IP to be blocked at quota 3")
	}
	// Verify all VIPs received the 3 whitelist IPs in src-filter.
	if got := fh.fg.vips[vipSSH].SrcFilter; len(got) != 3 {
		t.Fatalf("expected 3 src-filter entries on %s, got %+v", vipSSH, got)
	}

	// 5. Fill remaining 3 ports up to quota 5, verify 6th fails.
	for i := 0; i < 3; i++ {
		resp := handle(&sdk.Request{
			Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
			Actor: sdk.Actor{Type: "customer", ID: "u-1"},
			Input: map[string]string{"protocol": "tcp", "int_port": strconv.Itoa(8080 + i), "port_mode": "auto"},
		})
		if resp.UserError != "" {
			t.Fatalf("port %d create failed: %s", i, resp.UserError)
		}
	}
	if resp := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"protocol": "tcp", "int_port": "9000", "port_mode": "auto"},
	}); resp.UserError == "" {
		t.Fatalf("expected 6th port to be rejected at standard quota 5")
	}

	// 6. Update first mapping's internal port to 2222.
	st, _, _ = loadServiceState(svc.ID)
	rUpd := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_update", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"mapping_id": st.Mappings[0].ID, "int_port": "2222", "remark": "SSH-Custom"},
	})
	if rUpd.UserError != "" || fh.fg.vips[st.Mappings[0].VIPNames[0]].MappedPort != "2222" {
		t.Fatalf("update failed: err=%s vip=%+v", rUpd.UserError, fh.fg.vips[st.Mappings[0].VIPNames[0]])
	}

	// 7. Batch clear whitelist -> must revert all VIPs back to blackhole 192.0.2.1!
	if rClr := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_replace", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"ips": ""},
	}); rClr.UserError != "" {
		t.Fatalf("wl_replace empty failed: %s", rClr.UserError)
	}
	if got := fh.fg.vips[st.Mappings[0].VIPNames[0]].SrcFilter; len(got) != 1 || got[0].Range != blackholeWhitelistIP {
		t.Fatalf("expected blackhole 192.0.2.1 after clearing whitelist, got %+v", got)
	}

	// 8. Delete ALL mappings -> last mapping triggers primary vipgrp placeholder guard cleanly!
	for _, m := range st.Mappings {
		rDel := handle(&sdk.Request{
			Kind: sdk.KindClientPanel, Action: "port_delete", Config: cfg, Service: svc,
			Actor: sdk.Actor{Type: "customer", ID: "u-1"},
			Input: map[string]string{"mapping_id": m.ID},
		})
		if rDel.UserError != "" {
			t.Fatalf("delete mapping %s failed: %s", m.ID, rDel.UserError)
		}
	}
	if _, hasPlaceholder := fh.fg.vips[PlaceholderVIPName("123.129.211.233")]; !hasPlaceholder {
		t.Fatalf("expected disabled placeholder VIP in primary vipgrp after deleting last customer VIP")
	}
}

func TestProTier10Ports5Whitelist(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["aaaa1111-2222-3333-4444-555555555555"] // 10 ports / 5 whitelist

	for i := 0; i < 10; i++ {
		r := handle(&sdk.Request{
			Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
			Actor: sdk.Actor{Type: "customer", ID: "u-2"},
			Input: map[string]string{"protocol": "tcp", "int_port": strconv.Itoa(3000 + i), "port_mode": "auto"},
		})
		if r.UserError != "" {
			t.Fatalf("pro port #%d failed: %s", i+1, r.UserError)
		}
	}
	if r := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-2"},
		Input: map[string]string{"protocol": "tcp", "int_port": "3999", "port_mode": "auto"},
	}); r.UserError == "" {
		t.Fatalf("expected 11th pro port to fail")
	}

	if r := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_replace", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-2"},
		Input: map[string]string{"ips": "1.1.1.1,8.8.8.8,9.9.9.9,223.5.5.5,114.114.114.114"},
	}); r.UserError != "" {
		t.Fatalf("expected 5 whitelist IPs on pro tier, got err=%s", r.UserError)
	}
	if r := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_add", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-2"},
		Input: map[string]string{"ip": "119.29.29.29"},
	}); r.UserError == "" {
		t.Fatalf("expected 6th pro whitelist IP to fail")
	}
}

func TestPartialRollbackAndReservedPort(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["11111111-2222-3333-4444-555555555555"]

	// Reserved port check
	rRes := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"protocol": "tcp", "int_port": "22", "port_mode": "custom", "ext_port": "10000"},
	})
	_ = rRes // 10000 is not reserved
	// Modify reserved_ports to include 10000
	cfg["reserved_ports"] = "22,80,443,10000"
	rRes2 := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"protocol": "tcp", "int_port": "22", "port_mode": "custom", "ext_port": "10000"},
	})
	if rRes2.UserError == "" {
		t.Fatalf("expected reserved ext_port 10000 to be rejected")
	}

	// Inject failure on UDP creation inside tcp_udp -> verify TCP VIP rolled back completely!
	fh.fg.failVIPProto = "udp"
	rFail := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"protocol": "tcp_udp", "int_port": "5000", "port_mode": "custom", "ext_port": "10055"},
	})
	fh.fg.failVIPProto = ""
	if rFail.UserError == "" {
		t.Fatalf("expected injected udp error")
	}
	tcpName := VIPName(svc.ID, 10055, "tcp")
	if _, leaked := fh.fg.vips[tcpName]; leaked {
		t.Fatalf("ROLLBACK BUG: leaked tcp VIP %s after udp failed", tcpName)
	}
	if _, leased, _ := loadPortLease("123.129.211.233", 10055); leased {
		t.Fatalf("ROLLBACK BUG: leaked KV port lease for 10055")
	}
}

func TestVIPGroupOverflowBucketingAndTeardown(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["11111111-2222-3333-4444-555555555555"]

	// Fill primary bucket with 900 existing members.
	grp := fh.fg.vipgrps["vipgrp-nat-233"]
	for i := 0; i < 900; i++ {
		grp.Member = append(grp.Member, FortiNamedItem{Name: fmt.Sprintf("pre-vip-%03d", i)})
	}

	r := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"protocol": "tcp", "int_port": "80", "port_mode": "custom", "ext_port": "10080"},
	})
	if r.UserError != "" {
		t.Fatalf("overflow bucket creation failed: %s", r.UserError)
	}
	b2, ok := fh.fg.vipgrps["vipgrp-nat-233-b2"]
	if !ok || len(b2.Member) != 1 {
		t.Fatalf("expected vipgrp-nat-233-b2 with 1 member, got %+v", b2)
	}
	if !fh.fg.policyDst[20]["vipgrp-nat-233-b2"] {
		t.Fatalf("expected vipgrp-nat-233-b2 to be bound to policy 20 dstaddr")
	}

	// Now delete that mapping -> empty overflow bucket must detach from policy 20 and delete itself!
	st, _, _ := loadServiceState(svc.ID)
	rDel := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_delete", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"mapping_id": st.Mappings[0].ID},
	})
	if rDel.UserError != "" {
		t.Fatalf("delete overflow mapping failed: %s", rDel.UserError)
	}
	if _, stillExists := fh.fg.vipgrps["vipgrp-nat-233-b2"]; stillExists {
		t.Fatalf("expected empty overflow bucket vipgrp-nat-233-b2 to be deleted")
	}
	if fh.fg.policyDst[20]["vipgrp-nat-233-b2"] {
		t.Fatalf("expected vipgrp-nat-233-b2 to be detached from policy 20")
	}
}

func TestLifecycleEvents(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["11111111-2222-3333-4444-555555555555"]

	// Seed a mapping
	handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "port_create", Config: cfg, Service: svc,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Input: map[string]string{"protocol": "tcp", "int_port": "22", "port_mode": "custom", "ext_port": "10022"},
	})
	vipName := VIPName(svc.ID, 10022, "tcp")

	// Suspend -> VIP disabled
	if r := handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceSuspended}}); r.Error != "" {
		t.Fatalf("suspend error: %s", r.Error)
	}
	if fh.fg.vips[vipName].Status != "disable" {
		t.Fatalf("expected disabled status after suspend")
	}

	// Unsuspend -> VIP enabled
	if r := handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceUnsuspended}}); r.Error != "" {
		t.Fatalf("unsuspend error: %s", r.Error)
	}
	if fh.fg.vips[vipName].Status != "enable" {
		t.Fatalf("expected enable status after unsuspend")
	}

	// Reconfigured IP -> mappedip updated
	svcMoved := *svc
	svcMoved.IPv4 = []string{"100.64.100.99"}
	if r := handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: &svcMoved, Event: &sdk.Event{Name: sdk.EventServiceReconfigured}}); r.Error != "" {
		t.Fatalf("reconfigure error: %s", r.Error)
	}
	if fh.fg.vips[vipName].MappedIP[0].Range != "100.64.100.99" {
		t.Fatalf("expected mappedip updated to 100.64.100.99, got %+v", fh.fg.vips[vipName].MappedIP)
	}

	// Terminated -> VIP deleted and KV purged
	if r := handle(&sdk.Request{Kind: sdk.KindEvent, Config: cfg, Service: svc, Event: &sdk.Event{Name: sdk.EventServiceTerminated}}); r.Error != "" {
		t.Fatalf("terminate error: %s", r.Error)
	}
	if _, exists := fh.fg.vips[vipName]; exists {
		t.Fatalf("expected VIP deleted on termination")
	}
	if _, found, _ := loadServiceState(svc.ID); found {
		t.Fatalf("expected KV service state removed on termination")
	}
	if _, leased, _ := loadPortLease("123.129.211.233", 10022); leased {
		t.Fatalf("expected port lease released on termination")
	}
}

func TestAdminPage_Plans_Pools_Reconcile_And_Override(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()

	// Seed an orphan VIP on FortiGate
	fh.fg.vips["idc-orphan-10999-tcp"] = FortiVIP{
		Name: "idc-orphan-10999-tcp", ExtIP: "123.129.211.233", ExtPort: "10999",
		Protocol: "tcp", MappedPort: "22", MappedIP: []FortiRangeEntry{{Range: "100.64.100.88"}},
	}
	fh.fg.vipgrps["vipgrp-nat-233"].Member = append(fh.fg.vipgrps["vipgrp-nat-233"].Member, FortiNamedItem{Name: "idc-orphan-10999-tcp"})

	// 1. Health check
	rHealth := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "health_check", Config: cfg, Actor: sdk.Actor{Type: "staff", Email: "admin@idc.local"}})
	assertUIContract(t, rHealth)
	if rHealth.Notice == nil || rHealth.Notice.Tone != "success" {
		t.Fatalf("expected success health check notice, got %+v", rHealth.Notice)
	}

	// 2. TLS guidance translation test
	fh.fg.nextErr = errors.New("tls: failed to verify certificate: x509: cannot validate certificate for 123.129.211.232 because it doesn't contain any IP SANs")
	rTLS := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "health_check", Config: cfg, Actor: sdk.Actor{Type: "staff"}})
	if rTLS.Notice == nil || !strings.Contains(rTLS.Notice.Text, "scripts/setup-fortigate-tls") {
		t.Fatalf("expected actionable TLS SAN guidance, got %+v", rTLS.Notice)
	}

	// 3. Reconcile scan & orphan cleanup
	rScan := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "reconcile_scan", Config: cfg, Actor: sdk.Actor{Type: "staff"}})
	assertUIContract(t, rScan)
	rep := loadReconcileReport()
	if rep == nil || len(rep.OrphanVIPs) != 1 || rep.OrphanVIPs[0].Name != "idc-orphan-10999-tcp" {
		t.Fatalf("expected 1 orphan VIP detected, got %+v", rep)
	}
	rClean := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "orphan_cleanup", Config: cfg, Actor: sdk.Actor{Type: "staff"},
		Input: map[string]string{"vip_name": "idc-orphan-10999-tcp", "ext_ip": "123.129.211.233"},
	})
	assertUIContract(t, rClean)
	if _, still := fh.fg.vips["idc-orphan-10999-tcp"]; still {
		t.Fatalf("expected orphan VIP deleted")
	}

	// 4. Add backup public IP pool .234 & set custom plan quota pointing to .234
	rPool := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "pool_add", Config: cfg, Actor: sdk.Actor{Type: "staff"},
		Input: map[string]string{"ip": "123.129.211.234", "ext_interface": "port1", "policy_id": "21", "note": "VIP池"},
	})
	if rPool.UserError != "" {
		t.Fatalf("pool_add failed: %s", rPool.UserError)
	}
	rPlan := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "plan_set", Config: cfg, Actor: sdk.Actor{Type: "staff"},
		Input: map[string]string{"plan_id": "plan-std", "plan_name": "基础 KVM 套餐", "ports": "12", "wl": "6", "public_ip": "123.129.211.234"},
	})
	assertUIContract(t, rPlan)

	parsedCfg, err := parseSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	svc := fh.services["11111111-2222-3333-4444-555555555555"]
	eq := ResolveQuota(parsedCfg, svc, loadPlanTiers(), nil, loadIPPools(parsedCfg))
	if eq.PortQuota != 12 || eq.WhitelistQuota != 6 || eq.PublicIP != "123.129.211.234" || eq.VIPGrpPrefix != "vipgrp-nat-234" || eq.PolicyID != 21 {
		t.Fatalf("expected overridden plan tier & pool .234 routing, got %+v", eq)
	}

	// 5. Admin service panel render & single-VM override
	rAS := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_override", Config: cfg, Service: svc, Actor: sdk.Actor{Type: "staff", Email: "ops@idc.local"},
		Input: map[string]string{"disabled": "false", "port_quota": "20", "whitelist_quota": "8", "public_ip": ""},
	})
	assertUIContract(t, rAS)
	st, _, _ := loadServiceState(svc.ID)
	eqOv := ResolveQuota(parsedCfg, svc, loadPlanTiers(), st.Override, loadIPPools(parsedCfg))
	if eqOv.PortQuota != 20 || eqOv.WhitelistQuota != 8 {
		t.Fatalf("expected override 20/8 to win over plan tier, got %+v", eqOv)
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
		t.Fatalf("button %q has invalid Action %q (would be dropped by host sanitize!)", btn.Label, btn.Action)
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
			t.Fatalf("Hero.Address must stay empty to avoid hardcoded game-server toast")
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
