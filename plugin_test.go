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
	mu            sync.Mutex
	hostname      string
	expectedToken string
	vips          map[string]FortiVIP
	vipgrps       map[string]*FortiVIPGroup
	policyDst     map[int]map[string]bool
	dnsLogs       []FortiDNSLog
	webLogs       []FortiWebFilterLog
	dns404        bool
	web404        bool
	nextErr       error
	failVIPProto  string
	failGroupAdd  bool
	calls         []string
}

type recordedNotify struct {
	Target  string
	Channel string
	Title   string
	Body    string
}

type recordedWebhook struct {
	URL     string
	Body    string
	Headers map[string]string
}

func newMockFortiGate() *mockFortiGate {
	return newMockFortiGateCustom("PVE-FGT-AUDIT", "vipgrp-nat-233", 20, "")
}

func newMockFortiGateCustom(hostname, vipgrpName string, policyID int, expectedToken string) *mockFortiGate {
	return &mockFortiGate{
		hostname:      hostname,
		expectedToken: expectedToken,
		vips:          map[string]FortiVIP{},
		vipgrps: map[string]*FortiVIPGroup{
			vipgrpName: {
				Name:      vipgrpName,
				Interface: "port1",
				Comments:  "default group",
				Member:    []FortiNamedItem{},
			},
		},
		policyDst: map[int]map[string]bool{
			policyID: {vipgrpName: true},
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
	if fg.expectedToken != "" && headers["Authorization"] != "Bearer "+fg.expectedToken {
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
				"hostname":     fg.hostname,
				"model_name":   "FortiGate",
				"model_number": "VM64-KVM",
			},
		})

	case method == "GET" && p == "/api/v2/log/disk/dns/dns":
		if fg.dns404 {
			return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404})
		}
		return fg.jsonResp(200, map[string]any{"status": "success", "results": fg.dnsLogs})

	case method == "GET" && p == "/api/v2/log/disk/webfilter/webfilter":
		if fg.web404 {
			return fg.jsonResp(404, map[string]any{"status": "error", "http_status": 404})
		}
		return fg.jsonResp(200, map[string]any{"status": "success", "results": fg.webLogs})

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
	mu              sync.Mutex
	kv              map[string]string
	locks           map[string]string
	services        map[string]*sdk.Service
	nodes           []sdk.Node
	plans           []sdk.Plan
	audits          []string
	logs            []string
	notifies        []recordedNotify
	notifyErr       error
	webhooks        []recordedWebhook
	webhookFail     bool
	fg              *mockFortiGate
	fgs             map[string]*mockFortiGate
	httpCalls       int
	nodesCalls      int
	plansCalls      int
	kvGetCalls      int
	kvListCalls     int
	portKVListCalls int
	kvBatchCalls    int
}

func (f *fakeHost) resetCounts() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.httpCalls = 0
	f.nodesCalls = 0
	f.plansCalls = 0
	f.kvGetCalls = 0
	f.kvListCalls = 0
	f.portKVListCalls = 0
	f.kvBatchCalls = 0
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		kv:       map[string]string{},
		locks:    map[string]string{},
		services: map[string]*sdk.Service{},
		fg:       newMockFortiGate(),
		fgs:      map[string]*mockFortiGate{},
	}
}

func (f *fakeHost) HTTP(method, rawURL string, headers map[string]string, body, _ string, _ int) (int, string, error) {
	f.mu.Lock()
	f.httpCalls++
	f.mu.Unlock()
	if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
		hl := strings.ToLower(u.Hostname())
		if target, ok := f.fgs[hl]; ok {
			return target.HandleHTTP(method, rawURL, headers, body)
		}
		if method == "POST" && !strings.HasPrefix(u.Path, "/api/v2/") {
			f.mu.Lock()
			f.webhooks = append(f.webhooks, recordedWebhook{URL: rawURL, Body: body, Headers: headers})
			fail := f.webhookFail
			f.mu.Unlock()
			if fail {
				return 502, `{"ok":false}`, nil
			}
			return 200, `{"ok":true}`, nil
		}
	}
	return f.fg.HandleHTTP(method, rawURL, headers, body)
}

func (f *fakeHost) KVGet(key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kvGetCalls++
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
	f.kvListCalls++
	if strings.HasPrefix(prefix, kvPortPrefix) {
		f.portKVListCalls++
	}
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
	f.kvBatchCalls++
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

func (f *fakeHost) Nodes() ([]sdk.Node, error) {
	f.mu.Lock()
	f.nodesCalls++
	out := f.nodes
	f.mu.Unlock()
	return out, nil
}
func (f *fakeHost) Plans() ([]sdk.Plan, error) {
	f.mu.Lock()
	f.plansCalls++
	out := f.plans
	f.mu.Unlock()
	return out, nil
}

func (f *fakeHost) Audit(action, targetType, targetID, detail, result string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, fmt.Sprintf("%s:%s:%s:%s:%s", action, targetType, targetID, detail, result))
}

func (f *fakeHost) Log(level, msg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, level+": "+msg)
}

func (f *fakeHost) NotifySend(targetUserID, channel, title, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.notifyErr != nil {
		return f.notifyErr
	}
	f.notifies = append(f.notifies, recordedNotify{
		Target:  targetUserID,
		Channel: channel,
		Title:   title,
		Body:    body,
	})
	return nil
}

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
	if m.ABI != 1 || m.ID != "idc_nat_fortinet" || m.Version != "1.6.0" {
		t.Fatalf("unexpected id/abi/version: %+v", m)
	}
	if len(m.Config) != 9 {
		t.Fatalf("expected v1.6.0 manifest with 9 config fields, got %d", len(m.Config))
	}
	hasExtraURLs := false
	hasAuditWebhook := false
	for _, f := range m.Config {
		if strings.ContainsAny(f.Label+f.Help, "()（）") {
			t.Fatalf("config field %q contains disallowed parentheses: label=%q help=%q", f.Key, f.Label, f.Help)
		}
		if f.Key == "extra_fortigate_urls" && f.Type == "url" {
			hasExtraURLs = true
		}
		if f.Key == "audit_webhook_url" && f.Type == "url" {
			hasAuditWebhook = true
		}
	}
	if !hasExtraURLs || !hasAuditWebhook {
		t.Fatalf("expected extra_fortigate_urls and audit_webhook_url config fields in v1.4.0 manifest")
	}
	hasNotifyPerm := false
	for _, perm := range m.Permissions {
		if perm == sdk.PermNotifySend {
			hasNotifyPerm = true
		}
	}
	if !hasNotifyPerm {
		t.Fatalf("expected notify.send permission in v1.4.0 manifest, got %v", m.Permissions)
	}
	if sdk.AnyHighRisk(m.Permissions) {
		t.Fatalf("plugin must not require L3 high-risk permissions, got %v", m.Permissions)
	}
	if len(m.HTTPHosts) != 1 || m.HTTPHosts[0] != "$config" {
		t.Fatalf("expected http_hosts=['$config'], got %v", m.HTTPHosts)
	}
	hasProvisioned, hasTick := false, false
	for _, ev := range m.Events {
		if ev == sdk.EventServiceProvisioned {
			hasProvisioned = true
		}
		if ev == sdk.EventTick {
			hasTick = true
		}
	}
	if !hasProvisioned || !hasTick {
		t.Fatalf("expected service.provisioned and tick events in manifest, got %v", m.Events)
	}
	for _, f := range m.Config {
		if f.Key == "allow_custom_ext_port" {
			t.Fatalf("obsolete allow_custom_ext_port must be removed")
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
		Input:   map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "22", "remark": "SSH", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp_udp", "int_port": "25565", "remark": "MC", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "udp", "int_port": "7777", "remark": "GameUDP", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "22", "ext_port": "19999", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "443", "remark": "HTTPS", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": st.Slots[0].ID, "protocol": "tcp", "int_port": "22", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": s0.ID, "protocol": "tcp_udp", "int_port": "8888", "remark": "App", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": stBefore.Slots[0].ID, "protocol": "tcp", "int_port": "22", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp_udp", "int_port": "5000", "agree_compliance": "true"},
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
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "80", "agree_compliance": "true"},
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

func TestMultiGateway_Routing_Isolation_And_TokenAuth(t *testing.T) {
	fh := setupEnv(t)
	sdFg := newMockFortiGateCustom("FGT-SHANDONG", "vipgrp-nat-233", 20, "token-sd")
	hkFg := newMockFortiGateCustom("FGT-HK", "vipgrp-hk", 30, "token-hk")
	sgFg := newMockFortiGateCustom("FGT-SG", "vipgrp-sg", 40, "token-sg")
	fh.fg = sdFg
	fh.fgs["123.129.211.232"] = sdFg
	fh.fgs["103.10.20.30"] = hkFg
	fh.fgs["45.10.20.30"] = sgFg

	// Register HK & SG PVE nodes and VMs.
	fh.nodes = append(fh.nodes,
		sdk.Node{ID: "node-hk", Name: "pve-hk-01", Host: "10.10.1.2", Location: "中国香港"},
		sdk.Node{ID: "node-sg", Name: "pve-sg-01", Host: "10.20.1.2", Location: "Singapore BGP"},
		sdk.Node{ID: "node-unbound", Name: "pve-other", Host: "10.30.1.2", Location: "Japan"},
	)
	svcHK := &sdk.Service{
		ID:       "svc-hk-1",
		UserID:   "u-hk",
		Hostname: "hk-vm-01",
		Status:   "active",
		PlanID:   "plan-std",
		PlanName: "基础 5端口",
		IPv4:     []string{"100.64.200.18"},
		Node:     sdk.Node{ID: "node-hk", Name: "pve-hk-01", Location: "中国香港"},
		VMID:     201,
	}
	svcSG := &sdk.Service{
		ID:       "svc-sg-1",
		UserID:   "u-sg",
		Hostname: "sg-vm-01",
		Status:   "active",
		PlanID:   "plan-pro",
		PlanName: "高阶 10端口",
		IPv4:     []string{"10.88.0.15"},
		Node:     sdk.Node{ID: "node-sg", Name: "pve-sg-01", Location: "Singapore BGP"},
		VMID:     301,
	}
	svcUnbound := &sdk.Service{
		ID:       "svc-unbound-1",
		UserID:   "u-ub",
		Hostname: "jp-vm-01",
		Status:   "active",
		PlanID:   "plan-std",
		IPv4:     []string{"100.64.100.99"},
		Node:     sdk.Node{ID: "node-unbound", Name: "pve-other", Location: "Japan"},
		VMID:     401,
	}
	fh.services[svcHK.ID] = svcHK
	fh.services[svcSG.ID] = svcSG
	fh.services[svcUnbound.ID] = svcUnbound

	// Configure base config with Shandong default token and restricted nodes=["node-1"] (so JP is unbound).
	cfgMap := baseTestConfig()
	cfgMap["fortigate_token"] = "token-sd"
	cfgMap["nodes"] = "node-1"

	// 1. Admin creates HK gateway via gw_save (exact NodeID bind -> node-hk).
	resp := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "gw_save",
		Actor:  sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap,
		Input: map[string]string{
			"name":              "香港节点-飞塔",
			"region":            "中国香港",
			"url":               "https://103.10.20.30",
			"token":             "token-hk",
			"nat_public_ip":     "103.10.20.31",
			"ext_interface":     "port1",
			"vipgrp_prefix":     "vipgrp-hk",
			"inbound_policy_id": "30",
			"port_range":        "20000-20099",
			"internal_cidr":     "100.64.200.0/22",
			"node_ids":          "node-hk",
			"enabled":           "true",
		},
	})
	assertUIContract(t, resp)
	if resp.Notice == nil || resp.Notice.Tone != "warning" {
		t.Fatalf("expected warning prompting to copy extra URL into extra_fortigate_urls, got %+v", resp.Notice)
	}

	// 2. Admin creates SG gateway via gw_save (Location keyword match -> "Singapore").
	resp = handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "gw_save",
		Actor:  sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap,
		Input: map[string]string{
			"name":              "新加坡节点-飞塔",
			"region":            "Singapore",
			"url":               "https://45.10.20.30",
			"token":             "token-sg",
			"nat_public_ip":     "45.10.20.31",
			"ext_interface":     "port1",
			"vipgrp_prefix":     "vipgrp-sg",
			"inbound_policy_id": "40",
			"port_range":        "30000-30099",
			"internal_cidr":     "10.88.0.0/24",
			"locations":         "Singapore,SG",
			"enabled":           "true",
		},
	})
	assertUIContract(t, resp)

	// Verify MissingExtraURLCSV reports both extra URLs until admin saves extra_fortigate_urls.
	cfgParsed, err := parseSettings(cfgMap)
	if err != nil {
		t.Fatalf("parseSettings failed: %v", err)
	}
	gws := loadAllGateways(cfgParsed)
	if len(gws) != 3 {
		t.Fatalf("expected 3 gateways (default + hk + sg), got %d", len(gws))
	}
	unallowed := UnallowedGatewayURLs(cfgParsed, gws)
	if len(unallowed) != 2 {
		t.Fatalf("expected 2 unallowed URLs before extra_fortigate_urls is set, got %v", unallowed)
	}
	csvSuggestion := MissingExtraURLCSV(cfgParsed, gws)
	if !strings.Contains(csvSuggestion, "https://103.10.20.30") || !strings.Contains(csvSuggestion, "https://45.10.20.30") {
		t.Fatalf("unexpected CSV suggestion: %q", csvSuggestion)
	}

	// Simulate admin saving extra_fortigate_urls in plugin settings.
	cfgMap["extra_fortigate_urls"] = csvSuggestion
	cfgParsed, _ = parseSettings(cfgMap)
	if rem := UnallowedGatewayURLs(cfgParsed, gws); len(rem) != 0 {
		t.Fatalf("expected 0 unallowed URLs after setting extra_fortigate_urls, got %v", rem)
	}

	// 3. Edit HK gateway without re-entering token -> must keep token-hk intact!
	hkID := gws[1].ID
	resp = handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "gw_save",
		Actor:  sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap,
		Input: map[string]string{
			"gw_id":             hkID,
			"name":              "香港节点-飞塔-BGP",
			"region":            "中国香港",
			"url":               "https://103.10.20.30",
			"token":             "", // left blank on edit
			"nat_public_ip":     "103.10.20.31",
			"ext_interface":     "port1",
			"vipgrp_prefix":     "vipgrp-hk",
			"inbound_policy_id": "30",
			"port_range":        "20000-20099",
			"internal_cidr":     "100.64.200.0/22",
			"node_ids":          "node-hk",
			"enabled":           "true",
		},
	})
	assertUIContract(t, resp)
	hkLoaded, ok := findGatewayByID(cfgParsed, hkID)
	if !ok || hkLoaded.Token != "token-hk" || hkLoaded.Name != "香港节点-飞塔-BGP" {
		t.Fatalf("expected blank-token edit to preserve token-hk and update name, got %+v", hkLoaded)
	}

	// 4. Provision all VMs: verify strict gateway isolation & port range/CIDR per region.
	svcSD := fh.services["11111111-2222-3333-4444-555555555555"]
	for _, s := range []*sdk.Service{svcSD, svcHK, svcSG} {
		evResp := handle(&sdk.Request{
			Kind:    sdk.KindEvent,
			Event:   &sdk.Event{Name: sdk.EventServiceProvisioned},
			Service: s,
			Config:  cfgMap,
		})
		if evResp.Error != "" {
			t.Fatalf("provision %s failed: %s", s.ID, evResp.Error)
		}
	}

	stSD, _, _ := loadServiceState(svcSD.ID)
	stHK, _, _ := loadServiceState(svcHK.ID)
	stSG, _, _ := loadServiceState(svcSG.ID)
	if stSD.GatewayID != "default" || stSD.PublicIP != "123.129.211.233" || stSD.InternalIP != "100.64.100.10" {
		t.Fatalf("Shandong VM routed wrong: %+v", stSD)
	}
	if stHK.GatewayID != hkID || stHK.PublicIP != "103.10.20.31" || stHK.InternalIP != "100.64.200.18" {
		t.Fatalf("HK VM routed wrong: %+v", stHK)
	}
	for _, sl := range stHK.Slots {
		if sl.ExtPort < 20000 || sl.ExtPort > 20099 {
			t.Fatalf("HK slot port %d outside HK port_range 20000-20099", sl.ExtPort)
		}
	}
	if stSG.PublicIP != "45.10.20.31" || stSG.InternalIP != "10.88.0.15" || len(stSG.Slots) != 10 {
		t.Fatalf("SG VM routed wrong (location match or pro quota): gw=%s ip=%s int=%s slots=%d", stSG.GatewayID, stSG.PublicIP, stSG.InternalIP, len(stSG.Slots))
	}

	// Unbound JP node must fail closed (client panel hidden, no slots created).
	ubClient := handle(&sdk.Request{
		Kind:    sdk.KindClientPanel,
		Actor:   sdk.Actor{Type: "customer", ID: "u-ub"},
		Service: svcUnbound,
		Config:  cfgMap,
	})
	if !ubClient.Hidden {
		t.Fatalf("expected unbound node client panel to remain Hidden, got %+v", ubClient)
	}
	if _, foundUB, _ := loadServiceState(svcUnbound.ID); foundUB {
		t.Fatalf("unbound node must not allocate slots")
	}

	// 5. Bind one slot on Shandong & one slot on HK & one slot on SG -> verify VIPs land ONLY on the respective FortiGate!
	bind := func(svc *sdk.Service, uid string, st *ServiceNATState, intPort string) {
		r := handle(&sdk.Request{
			Kind:    sdk.KindClientPanel,
			Action:  "slot_bind",
			Actor:   sdk.Actor{Type: "customer", ID: uid},
			Service: svc,
			Config:  cfgMap,
			Input:   map[string]string{"slot_id": st.Slots[0].ID, "protocol": "tcp", "int_port": intPort, "remark": "web", "agree_compliance": "true"},
		})
		if r.UserError != "" {
			t.Fatalf("bind %s failed: %s", svc.ID, r.UserError)
		}
	}
	bind(svcSD, "u-1", stSD, "22")
	bind(svcHK, "u-hk", stHK, "3389")
	bind(svcSG, "u-sg", stSG, "80")

	if len(sdFg.vips) != 1 || len(hkFg.vips) != 1 || len(sgFg.vips) != 1 {
		t.Fatalf("expected strict 1 VIP per FortiGate mock, got sd=%d hk=%d sg=%d", len(sdFg.vips), len(hkFg.vips), len(sgFg.vips))
	}
	if len(hkFg.vipgrps["vipgrp-hk"].Member) != 1 {
		t.Fatalf("expected HK VIP added to vipgrp-hk, got %+v", hkFg.vipgrps["vipgrp-hk"])
	}
	if len(sgFg.vipgrps["vipgrp-sg"].Member) != 1 {
		t.Fatalf("expected SG VIP added to vipgrp-sg, got %+v", sgFg.vipgrps["vipgrp-sg"])
	}

	// 6. Token isolation test: corrupting HK token triggers HTTP 401 ONLY for HK without touching SD/SG.
	hkGws := loadExtraGateways()
	hkGws[0].Token = "wrong-token"
	_ = saveExtraGateways(hkGws)
	hkBadBind := handle(&sdk.Request{
		Kind:    sdk.KindClientPanel,
		Action:  "slot_bind",
		Actor:   sdk.Actor{Type: "customer", ID: "u-hk"},
		Service: svcHK,
		Config:  cfgMap,
		Input:   map[string]string{"slot_id": stHK.Slots[1].ID, "protocol": "tcp", "int_port": "443", "agree_compliance": "true"},
	})
	if !strings.Contains(hkBadBind.UserError, "401") {
		t.Fatalf("expected 401 error with wrong HK token, got %q", hkBadBind.UserError)
	}
	hkGws[0].Token = "token-hk"
	_ = saveExtraGateways(hkGws)

	// 7. gw_delete must fail while HK still manages svc-hk-1, then succeed after termination cleanup!
	delBusy := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "gw_delete",
		Actor:  sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap,
		Input:  map[string]string{"gw_id": hkID},
	})
	if delBusy.UserError == "" {
		t.Fatalf("expected gw_delete to block while instances remain on HK gateway")
	}
	termHK := handle(&sdk.Request{
		Kind:    sdk.KindEvent,
		Event:   &sdk.Event{Name: sdk.EventServiceTerminated},
		Service: svcHK,
		Config:  cfgMap,
	})
	if termHK.Error != "" {
		t.Fatalf("terminate HK VM failed: %s", termHK.Error)
	}
	for vn := range hkFg.vips {
		if !strings.HasPrefix(vn, "idc-ph-") {
			t.Fatalf("expected all HK customer VIPs deleted on terminate, remaining=%v", vn)
		}
	}
	delOK := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "gw_delete",
		Actor:  sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap,
		Input:  map[string]string{"gw_id": hkID},
	})
	assertUIContract(t, delOK)
	if _, stillExists := findGatewayByID(cfgParsed, hkID); stillExists {
		t.Fatalf("expected HK gateway deleted after instance cleanup")
	}
}

func TestMultiGateway_Reconcile_OrphanCleanup_PlanAndServiceOverride(t *testing.T) {
	fh := setupEnv(t)
	sdFg := newMockFortiGateCustom("FGT-SHANDONG", "vipgrp-nat-233", 20, "token-sd")
	hkFg := newMockFortiGateCustom("FGT-HK", "vipgrp-hk", 30, "token-hk")
	fh.fg = sdFg
	fh.fgs["123.129.211.232"] = sdFg
	fh.fgs["103.10.20.30"] = hkFg

	fh.nodes = append(fh.nodes, sdk.Node{ID: "node-hk", Name: "pve-hk-01", Location: "HK"})
	svcHK := &sdk.Service{
		ID:       "svc-hk-2",
		UserID:   "u-hk2",
		Hostname: "hk-vm-02",
		Status:   "active",
		PlanID:   "plan-std",
		IPv4:     []string{"100.64.200.88"},
		Node:     sdk.Node{ID: "node-hk", Name: "pve-hk-01", Location: "HK"},
		VMID:     202,
	}
	fh.services[svcHK.ID] = svcHK

	cfgMap := baseTestConfig()
	cfgMap["fortigate_token"] = "token-sd"
	cfgMap["extra_fortigate_urls"] = "https://103.10.20.30"

	// Create HK gateway.
	_ = handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "gw_save",
		Actor:  sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap,
		Input: map[string]string{
			"name": "HK网关", "url": "https://103.10.20.30", "token": "token-hk",
			"nat_public_ip": "103.10.20.31", "vipgrp_prefix": "vipgrp-hk", "inbound_policy_id": "30",
			"node_ids": "node-hk", "internal_cidr": "100.64.200.0/22", "enabled": "true",
		},
	})
	cfgParsed, _ := parseSettings(cfgMap)
	hkGw := loadExtraGateways()[0]

	// Inject one orphan VIP on HK FortiGate and test cluster-wide health check & reconcile.
	hkFg.vips["idc-stale99-25000-tcp"] = FortiVIP{Name: "idc-stale99-25000-tcp", ExtIP: "103.10.20.31", ExtPort: "25000", MappedPort: "22", Protocol: "tcp", MappedIP: []FortiRangeEntry{{Range: "100.64.200.2"}}}
	hkFg.vipgrps["vipgrp-hk"].Member = append(hkFg.vipgrps["vipgrp-hk"].Member, FortiNamedItem{Name: "idc-stale99-25000-tcp"})

	hcResp := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "health_check_all", Actor: sdk.Actor{Type: "staff"}, Config: cfgMap})
	assertUIContract(t, hcResp)
	if hcResp.Notice == nil || hcResp.Notice.Tone != "success" {
		t.Fatalf("expected all-gateway health check success, got %+v", hcResp.Notice)
	}

	recResp := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "reconcile_scan_all", Actor: sdk.Actor{Type: "staff"}, Config: cfgMap})
	assertUIContract(t, recResp)
	rep := loadReconcileReport()
	if rep == nil || rep.GatewayCount != 2 || len(rep.OrphanVIPs) != 1 || rep.OrphanVIPs[0].GatewayID != hkGw.ID {
		t.Fatalf("expected 1 orphan VIP tagged to %s across 2 gateways, got %+v", hkGw.ID, rep)
	}

	// Clean up HK orphan specifically on hkGw without touching default.
	cleanResp := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "orphan_cleanup",
		Actor:  sdk.Actor{Type: "staff"},
		Config: cfgMap,
		Input:  map[string]string{"gateway_id": hkGw.ID, "vip_name": "idc-stale99-25000-tcp", "ext_ip": "103.10.20.31"},
	})
	assertUIContract(t, cleanResp)
	if _, still := hkFg.vips["idc-stale99-25000-tcp"]; still {
		t.Fatalf("expected HK orphan VIP deleted")
	}

	// Test pool_add on HK gateway + admin_service_panel + client_panel contract.
	poolAdd := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "pool_add",
		Actor:  sdk.Actor{Type: "staff"},
		Config: cfgMap,
		Input:  map[string]string{"gateway_id": hkGw.ID, "ip": "103.10.20.32", "vipgrp_prefix": "vipgrp-hk-32", "policy_id": "31"},
	})
	assertUIContract(t, poolAdd)
	if len(loadIPPoolsForGateway(cfgParsed, &hkGw)) != 2 {
		t.Fatalf("expected 2 IP pools scoped to HK gateway")
	}

	// Provision HK VM, render admin service panel & client panel, verify UI contract and override guard.
	admSvcResp := handle(&sdk.Request{Kind: sdk.KindAdminServicePanel, Service: svcHK, Actor: sdk.Actor{Type: "staff"}, Config: cfgMap})
	assertUIContract(t, admSvcResp)
	cliResp := handle(&sdk.Request{Kind: sdk.KindClientPanel, Service: svcHK, Actor: sdk.Actor{Type: "customer", ID: "u-hk2"}, Config: cfgMap})
	assertUIContract(t, cliResp)
	if cliResp.Data["gateway_id"] != hkGw.ID || cliResp.Data["public_ip"] != "103.10.20.31" {
		t.Fatalf("expected client panel bound to HK gateway, got %v", cliResp.Data)
	}

	// Staff must be blocked from switching gateway_id while slots already exist.
	badSwitch := handle(&sdk.Request{
		Kind:    sdk.KindAdminServicePanel,
		Action:  "admin_override",
		Service: svcHK,
		Actor:   sdk.Actor{Type: "staff"},
		Config:  cfgMap,
		Input:   map[string]string{"port_quota": "5", "whitelist_quota": "3", "gateway_id": "default"},
	})
	if badSwitch.UserError == "" {
		t.Fatalf("expected UserError blocking live gateway switch while slots remain")
	}

	// Render every admin tab cleanly under multi-gateway data.
	for _, tab := range []string{"overview", "dns_audit", "gateways", "plans", "ledger", "pools"} {
		r := handle(&sdk.Request{Kind: sdk.KindAdminPage, Actor: sdk.Actor{Type: "staff"}, Config: cfgMap, Input: map[string]string{"tab": tab}})
		assertUIContract(t, r)
	}
}

func collectUIStrings(resp *sdk.Response) []string {
	var out []string
	var walkButtons func(btns []sdk.Button)
	walkButtons = func(btns []sdk.Button) {
		for _, btn := range btns {
			out = append(out, btn.Label, btn.Description, btn.Badge, btn.Confirm, btn.DisabledReason)
			if btn.Modal != nil {
				out = append(out, btn.Modal.Title, btn.Modal.Description, btn.Modal.SubmitLabel)
				for _, f := range btn.Modal.Fields {
					out = append(out, f.Label, f.Help, f.Placeholder)
					for _, opt := range f.Options {
						out = append(out, opt.Label)
					}
				}
			}
			walkButtons(btn.Menu)
		}
	}
	var walkBlocks func(blocks []sdk.Block)
	walkBlocks = func(blocks []sdk.Block) {
		for _, b := range blocks {
			out = append(out, b.Title, b.Text)
			if b.Hero != nil {
				out = append(out, b.Hero.Eyebrow, b.Hero.Title, b.Hero.Subtitle, b.Hero.StatusLabel, b.Hero.GuideTitle, b.Hero.GuideText)
				out = append(out, b.Hero.Badges...)
				out = append(out, b.Hero.GuideSteps...)
				for _, m := range b.Hero.Metrics {
					out = append(out, m.Label, m.Value, m.Sub)
				}
				walkButtons(b.Hero.Actions)
			}
			out = append(out, b.Columns...)
			for _, it := range b.Items {
				out = append(out, it.Label, it.Value)
			}
			for _, row := range b.Rows {
				for _, cell := range row.Cells {
					out = append(out, cell.Text, cell.Sub)
				}
				walkButtons(row.Buttons)
			}
			for _, f := range b.Fields {
				out = append(out, f.Label, f.Help, f.Placeholder)
			}
			if b.Submit != nil {
				walkButtons([]sdk.Button{*b.Submit})
			}
			walkButtons(b.Buttons)
			for _, tab := range b.Tabs {
				out = append(out, tab.Label)
				walkBlocks(tab.Blocks)
			}
		}
	}
	if resp.Notice != nil {
		out = append(out, resp.Notice.Text)
	}
	walkBlocks(resp.Blocks)
	return out
}

func TestV130_UIHygiene_NoVendorLeak_NoParentheses_CompactTables(t *testing.T) {
	fh := setupEnv(t)
	fh.plans = []sdk.Plan{
		{ID: "plan-std", Name: "基础 KVM 套餐", CPUCores: 2, MemoryMB: 2048, DiskGB: 40, Location: "CN", Active: true},
		{ID: "plan-pro", Name: "高阶 KVM 套餐", CPUCores: 4, MemoryMB: 4096, DiskGB: 80, Location: "CN", Active: true},
	}
	sdFg := newMockFortiGateCustom("FGT-DEFAULT", "vipgrp-nat-233", 20, "test-bearer-token")
	fh.fg = sdFg
	fh.fgs["123.129.211.232"] = sdFg

	// Minimal 8-field v1.3.0 config.
	cfgMap := map[string]string{
		"fortigate_url":       "https://123.129.211.232",
		"fortigate_token":     "test-bearer-token",
		"nat_public_ip":       "123.129.211.233",
		"internal_cidr":       "100.64.100.0/22",
		"tier_standard_plans": "plan-std",
		"tier_pro_plans":      "plan-pro",
	}

	svcStd := fh.services["11111111-2222-3333-4444-555555555555"]
	// Allocate + bind one slot + add one whitelist IP so all branches render.
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventServiceProvisioned}, Service: svcStd, Config: cfgMap})
	st, _, _ := loadServiceState(svcStd.ID)
	_ = handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svcStd, Config: cfgMap,
		Input: map[string]string{"slot_id": st.Slots[0].ID, "protocol": "tcp", "int_port": "22", "remark": "SSH 远程", "agree_compliance": "true"},
	})
	_ = handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "wl_add", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svcStd, Config: cfgMap, Input: map[string]string{"ip": "114.80.12.34"},
	})

	// 1. Check Client Panel UI Hygiene (populated + empty whitelist states).
	assertNoTableMenusAndNoDupUnconfigured := func(t *testing.T, resp *sdk.Response) {
		t.Helper()
		var walk func(blocks []sdk.Block)
		walk = func(blocks []sdk.Block) {
			for _, blk := range blocks {
				if blk.Type == "table" {
					for ri, r := range blk.Rows {
						for _, btn := range r.Buttons {
							if len(btn.Menu) > 0 {
								t.Fatalf("table %q row %d button %q must not embed Menu dropdown (clipped by host overflow-auto)", blk.Title, ri, btn.Label)
							}
						}
						for ci := 0; ci < len(r.Cells)-1; ci++ {
							if strings.TrimSpace(r.Cells[ci].Text) == "未配置" && strings.TrimSpace(r.Cells[ci+1].Text) == "未配置" {
								t.Fatalf("table %q row %d duplicates 未配置 across adjacent cells", blk.Title, ri)
							}
						}
					}
				}
				for _, tab := range blk.Tabs {
					walk(tab.Blocks)
				}
			}
		}
		walk(resp.Blocks)
	}

	clientForbidden := []string{"飞塔", "防御网关", "vipgrp", "192.0.2.1", "src-filter", "mappedip", "审计策略", "固定不可改"}
	for _, tab := range []string{"ports", "whitelist", "connect"} {
		cliResp := handle(&sdk.Request{
			Kind: sdk.KindClientPanel, Actor: sdk.Actor{Type: "customer", ID: "u-1"},
			Service: svcStd, Config: cfgMap, Input: map[string]string{"tab": tab},
		})
		assertUIContract(t, cliResp)
		assertNoTableMenusAndNoDupUnconfigured(t, cliResp)
		for _, s := range collectUIStrings(cliResp) {
			for _, bad := range clientForbidden {
				if strings.Contains(s, bad) {
					t.Fatalf("client panel tab %q leaked internal term %q in %q", tab, bad, s)
				}
			}
			if strings.ContainsAny(s, "()（）") {
				t.Fatalf("client panel tab %q contains disallowed parentheses in %q", tab, s)
			}
		}
		if tab == "ports" {
			tabsBlk := cliResp.Blocks[1].Tabs[0]
			var portTbl *sdk.Block
			for i := range tabsBlk.Blocks {
				if tabsBlk.Blocks[i].Type == "table" {
					portTbl = &tabsBlk.Blocks[i]
					break
				}
			}
			if portTbl == nil || len(portTbl.Columns) > 3 {
				t.Fatalf("client port table must stay compact (<= 3 columns), got %+v", portTbl)
			}
			for _, r := range portTbl.Rows {
				if len(r.Buttons) > 3 {
					t.Fatalf("client port row must stay compact (<= 3 buttons), got %d", len(r.Buttons))
				}
			}
		}
	}

	// 2. Check Admin Default Meta & Default Quota Workbench actions + zero parentheses across Admin UI.
	dqResp := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "default_quota_set", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap, Input: map[string]string{"port_quota": "0", "whitelist_quota": "0"},
	})
	assertUIContract(t, dqResp)
	cfgParsed, _ := parseSettings(cfgMap)
	effCfg := effectiveSettingsWithDefaultQuota(cfgParsed)
	if effCfg.DefaultPortQuota != 0 {
		t.Fatalf("expected default_quota_set to set unmatched quota to 0, got %d", effCfg.DefaultPortQuota)
	}

	dmResp := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "gw_default_meta", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap, Input: map[string]string{
			"name": "主区域网关", "region": "华北", "vdom": "root",
			"ext_interface": "port2", "vipgrp_prefix": "vipgrp-custom", "inbound_policy_id": "25",
			"port_range": "20000-30000", "reserved_ports": "22,80",
		},
	})
	assertUIContract(t, dmResp)
	defGw, _ := findGatewayByID(cfgParsed, "default")
	if defGw.Name != "主区域网关" || defGw.ExtInterface != "port2" || defGw.InboundPolicyID != 25 || defGw.PortMin != 20000 {
		t.Fatalf("default gateway advanced meta override failed: %+v", defGw)
	}

	for _, tab := range []string{"overview", "dns_audit", "gateways", "plans", "ledger", "pools"} {
		r := handle(&sdk.Request{
			Kind: sdk.KindAdminPage, Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
			Config: cfgMap, Input: map[string]string{"tab": tab},
		})
		assertUIContract(t, r)
		assertNoTableMenusAndNoDupUnconfigured(t, r)
		for _, s := range collectUIStrings(r) {
			if strings.ContainsAny(s, "()（）") {
				t.Fatalf("admin tab %q contains disallowed parentheses in %q", tab, s)
			}
		}
	}

	// 3. Check Admin Service Panel zero parentheses & compact slot table (<= 4 columns, <= 3 row buttons, zero table menus).
	admSvc := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Service: svcStd, Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfgMap,
	})
	assertUIContract(t, admSvc)
	assertNoTableMenusAndNoDupUnconfigured(t, admSvc)
	for _, s := range collectUIStrings(admSvc) {
		if strings.ContainsAny(s, "()（）") {
			t.Fatalf("admin service panel contains disallowed parentheses in %q", s)
		}
	}
	var slotTbl *sdk.Block
	for _, blk := range admSvc.Blocks {
		if blk.Type == "tabs" && len(blk.Tabs) > 0 {
			for i := range blk.Tabs[0].Blocks {
				if blk.Tabs[0].Blocks[i].Type == "table" {
					slotTbl = &blk.Tabs[0].Blocks[i]
				}
			}
		}
	}
	if slotTbl == nil || len(slotTbl.Columns) > 4 {
		t.Fatalf("admin service slot table must stay compact (<= 4 columns), got %+v", slotTbl)
	}
	for _, r := range slotTbl.Rows {
		if len(r.Buttons) > 3 {
			t.Fatalf("admin service slot row must stay compact (<= 3 buttons), got %d", len(r.Buttons))
		}
	}
}

func TestDNSAudit_RuleMatching_And_IPv6ExactIndex(t *testing.T) {
	fh := setupEnv(t)
	rules := []string{"weixin", "weibo", "*.gov.cn", "mil.cn"}
	ignores := []string{"open.weixin.qq.com"}

	cases := []struct {
		raw   string
		match bool
		rule  string
	}{
		{"WEIXIN.QQ.COM.", true, "weixin"},
		{"mp.weixin.qq.com", true, "weixin"},
		{"m.weibo.cn", true, "weibo"},
		{"www.beijing.gov.cn", true, "*.gov.cn"},
		{"gov.cn.", true, "*.gov.cn"},
		{"www.mod.mil.cn", true, "mil.cn"},
		{"open.weixin.qq.com", false, ""},
		{"sub.open.weixin.qq.com", false, ""},
		{"deb.debian.org", false, ""},
		{"notgov.cn", false, ""},
	}
	for _, tc := range cases {
		dom := normalizeAuditDomain(tc.raw)
		rule, ok := matchAuditRule(dom, rules, ignores)
		if ok != tc.match || rule != tc.rule {
			t.Fatalf("matchAuditRule(%q -> %q) = (%q, %v), want (%q, %v)", tc.raw, dom, rule, ok, tc.rule, tc.match)
		}
	}

	// Host-annotated IPv6 CIDR (e.g. :8003/113) must match ONLY :8003 and NOT neighboring :8004!
	fh.services["svc-v6-host"] = &sdk.Service{
		ID:        "svc-v6-host",
		UserID:    "u-v6",
		UserEmail: "v6@example.com",
		Hostname:  "sdlt-v6-vm",
		Status:    "active",
		IPv4:      []string{"100.64.100.12/22"},
		IPv6:      []string{"2408:8719:1200:123:129:211:231:8003/113"},
		Node:      sdk.Node{ID: "node-1", Name: "axuan"},
		VMID:      102,
	}
	fh.services["svc-v6-delegated"] = &sdk.Service{
		ID:        "svc-v6-delegated",
		UserID:    "u-del",
		UserEmail: "del@example.com",
		Hostname:  "delegated-v6-vm",
		Status:    "active",
		IPv6:      []string{"2001:db8:abcd:1::/64"},
		Node:      sdk.Node{ID: "node-1", Name: "axuan"},
		VMID:      103,
	}

	idx := buildServiceIPIndex()
	if got := idx.Lookup("100.64.100.12"); got.ServiceID != "svc-v6-host" || got.VMID != 102 {
		t.Fatalf("IPv4 lookup failed: %+v", got)
	}
	if got := idx.Lookup("2408:8719:1200:123:129:211:231:8003"); got.ServiceID != "svc-v6-host" {
		t.Fatalf("exact IPv6 host CIDR lookup failed: %+v", got)
	}
	if got := idx.Lookup("2408:8719:1200:123:129:211:231:8004"); got.ServiceID != "" || got.Hostname != "未纳管主机" {
		t.Fatalf("neighboring IPv6 :8004 falsely matched :8003/113: %+v", got)
	}
	if got := idx.Lookup("2001:db8:abcd:1::999"); got.ServiceID != "svc-v6-delegated" {
		t.Fatalf("delegated IPv6 /64 prefix lookup failed: %+v", got)
	}
}

func TestDNSAudit_DualSourceScan_Dedup_Notify_Webhook_And_AdminUI(t *testing.T) {
	fh := setupEnv(t)
	fh.plans = []sdk.Plan{
		{ID: "plan-std", Name: "基础 KVM 套餐", CPUCores: 2, MemoryMB: 2048, DiskGB: 40, Location: "CN", Active: true},
		{ID: "plan-pro", Name: "高阶 KVM 套餐", CPUCores: 4, MemoryMB: 4096, DiskGB: 80, Location: "CN", Active: true},
	}
	oldNow := nowUTC
	fixedNow := time.Date(2026, 12, 14, 10, 30, 0, 0, time.UTC)
	nowUTC = func() time.Time { return fixedNow }
	defer func() { nowUTC = oldNow }()

	fg := newMockFortiGateCustom("FGT-AUDIT", "vipgrp-nat-233", 20, "test-bearer-token")
	fh.fg = fg
	fh.fgs["123.129.211.232"] = fg

	// VM std (100.64.100.10) triggers plaintext DNS weixin + query/response dedup;
	// VM pro (2408:...:8020) triggers HTTPS SNI weibo over IPv6;
	// WAN inbound (port1) should be ignored; stale old log > 1h ignored on first auto tick.
	tNow := fixedNow.UnixNano()
	tOld := fixedNow.Add(-2 * time.Hour).UnixNano()
	fg.dnsLogs = []FortiDNSLog{
		{
			Date: "2026-12-14", Time: "10:29:10", EventTime: flexInt64(tNow - 20),
			EventType: "dns-query", SessionID: 1001, SrcIP: "100.64.100.10",
			SrcIntf: "port2", SrcMAC: "bc:24:11:10:ed:c9", QName: "weixin.qq.com", Action: "pass",
		},
		{
			Date: "2026-12-14", Time: "10:29:11", EventTime: flexInt64(tNow - 10),
			EventType: "dns-response", SessionID: 1001, SrcIP: "100.64.100.10",
			SrcIntf: "port2", SrcMAC: "bc:24:11:10:ed:c9", QName: "weixin.qq.com", Action: "block",
		},
		{
			Date: "2026-12-14", Time: "10:29:12", EventTime: flexInt64(tNow - 5),
			EventType: "dns-query", SessionID: 1002, SrcIP: "8.8.8.8",
			SrcIntf: "port1", QName: "weibo.com", Action: "pass",
		},
		{
			Date: "2026-12-14", Time: "08:00:00", EventTime: flexInt64(tOld),
			EventType: "dns-query", SessionID: 999, SrcIP: "100.64.100.10",
			SrcIntf: "port2", QName: "zhihu.com", Action: "pass",
		},
	}
	fg.webLogs = []FortiWebFilterLog{
		{
			Date: "2026-12-14", Time: "10:29:50", EventTime: flexInt64(tNow),
			EventType: "urlmonitor", SessionID: 2001, SrcIP: "2408:8719:1200:123:129:211:231:8020",
			SrcIntf: "port2", Hostname: "m.weibo.cn", URL: "https://m.weibo.cn/", Action: "block",
		},
	}

	cfg := baseTestConfig()
	cfg["audit_webhook_url"] = "https://api.telegram.org"

	// Non-staff user must never trigger admin audit actions.
	denyResp := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "audit_scan_now",
		Actor:  sdk.Actor{Type: "customer", ID: "u-1"},
		Config: cfg,
	})
	if denyResp.UserError == "" {
		t.Fatalf("expected non-staff rejection on audit_scan_now")
	}

	// Bind staff recipient & save external TG settings.
	staffID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	bindResp := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "audit_bind_self",
		Actor:  sdk.Actor{Type: "staff", ID: staffID, Email: "admin@idc.test"},
		Config: cfg,
	})
	assertUIContract(t, bindResp)

	saveResp := handle(&sdk.Request{
		Kind:   sdk.KindAdminPage,
		Action: "audit_config_save",
		Actor:  sdk.Actor{Type: "staff", ID: staffID, Email: "admin@idc.test"},
		Config: cfg,
		Input: map[string]string{
			"enabled":            "true",
			"enable_dns":         "true",
			"enable_sni":         "true",
			"poll_interval_sec":  "60",
			"cooldown_min":       "15",
			"rules":              "weixin\nweibo\ngov.cn\nzhihu",
			"notify_inbox":       "true",
			"telegram_bot_token": "123456:TEST-TG-TOKEN",
			"telegram_chat_id":   "-100123456",
		},
	})
	assertUIContract(t, saveResp)

	// Run auto tick!
	tickResp := handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	if tickResp.Error != "" {
		t.Fatalf("tick must not return error: %s", tickResp.Error)
	}

	alerts := loadDNSAuditAlerts()
	if len(alerts) != 2 {
		t.Fatalf("expected exactly 2 deduplicated alerts (1 dns weixin, 1 sni weibo), got %d: %+v", len(alerts), alerts)
	}
	if len(fh.notifies) != 1 {
		t.Fatalf("expected 1 aggregated notify.send call, got %d", len(fh.notifies))
	}
	n := fh.notifies[0]
	if n.Target != staffID || n.Channel != "dns_audit_alert" {
		t.Fatalf("unexpected notify metadata: %+v", n)
	}
	if !strings.Contains(n.Body, "vm-std-01") || !strings.Contains(n.Body, "weixin.qq.com") || !strings.Contains(n.Body, "vm-pro-01") || !strings.Contains(n.Body, "m.weibo.cn") {
		t.Fatalf("aggregated notify missing server or domain attribution: %s", n.Body)
	}
	if len(fh.webhooks) != 1 || !strings.Contains(fh.webhooks[0].URL, "/bot123456:TEST-TG-TOKEN/sendMessage") || !strings.Contains(fh.webhooks[0].Body, `"-100123456"`) {
		t.Fatalf("unexpected Telegram webhook dispatch: %+v", fh.webhooks)
	}

	// Second tick 15s later must be throttled by PollIntervalSec (60s).
	fixedNow = fixedNow.Add(15 * time.Second)
	res2, err := RunDNSAuditScan(mustParseSettings(t, cfg), false)
	if err != nil || !res2.Skipped {
		t.Fatalf("expected 15s tick to be throttled, got skipped=%v err=%v", res2, err)
	}

	// Next poll at +70s with same hits within 15m cooldown merges hits cleanly without spamming notify.send.
	fixedNow = fixedNow.Add(70 * time.Second)
	fg.dnsLogs = append(fg.dnsLogs, FortiDNSLog{
		Date: "2026-12-14", Time: "10:31:10", EventTime: flexInt64(fixedNow.UnixNano()),
		EventType: "dns-query", SessionID: 1003, SrcIP: "100.64.100.10",
		SrcIntf: "port2", QName: "weixin.qq.com", Action: "pass",
	})
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	alerts = loadDNSAuditAlerts()
	if len(alerts) != 2 || len(fh.notifies) != 1 {
		t.Fatalf("expected cooldown to merge hit without duplicate notify, alerts=%d notifies=%d", len(alerts), len(fh.notifies))
	}
	foundHits2 := false
	for _, a := range alerts {
		if a.Domain == "weixin.qq.com" && a.Hits == 2 {
			foundHits2 = true
		}
	}
	if !foundHits2 {
		t.Fatalf("expected weixin.qq.com hits to merge to 2, got %+v", alerts)
	}

	// HTTP 404 on webfilter endpoint when logs not generated yet must not fail scan, and transient error on tick must not trip circuit breaker!
	fg.web404 = true
	fixedNow = fixedNow.Add(70 * time.Second)
	tick404 := handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	if tick404.Error != "" {
		t.Fatalf("404 webfilter must yield empty tick response, got %s", tick404.Error)
	}
	fg.nextErr = errors.New("network timeout")
	fixedNow = fixedNow.Add(70 * time.Second)
	tickErr := handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	if tickErr.Error != "" {
		t.Fatalf("tick transient gateway error must be recorded in state instead of Response.Error, got %s", tickErr.Error)
	}

	// Render admin dns_audit & overview tabs with active alerts: must have zero parentheses & valid contracts!
	for _, tab := range []string{"overview", "dns_audit"} {
		adm := handle(&sdk.Request{
			Kind: sdk.KindAdminPage, Actor: sdk.Actor{Type: "staff", ID: staffID, Email: "admin@idc.test"},
			Config: cfg, Input: map[string]string{"tab": tab},
		})
		assertUIContract(t, adm)
		for _, s := range collectUIStrings(adm) {
			if strings.ContainsAny(s, "()（）") {
				t.Fatalf("admin tab %q contains parentheses with live alerts: %q", tab, s)
			}
			if strings.Contains(s, "123456:TEST-TG-TOKEN") {
				t.Fatalf("telegram bot token leaked in admin UI: %q", s)
			}
		}
	}

	// Admin Service Panel on vm-std-01 must surface danger callout banner, while Client Panel leaks NOTHING.
	svcStd := fh.services["11111111-2222-3333-4444-555555555555"]
	admSvc := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Service: svcStd,
		Actor: sdk.Actor{Type: "staff", ID: staffID, Email: "admin@idc.test"}, Config: cfg,
	})
	assertUIContract(t, admSvc)
	if len(admSvc.Blocks) == 0 || admSvc.Blocks[0].Type != "callout" || admSvc.Blocks[0].Tone != "danger" {
		t.Fatalf("expected danger audit callout on admin_service_panel, got %+v", admSvc.Blocks)
	}
	cliResp := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Service: svcStd,
		Actor: sdk.Actor{Type: "customer", ID: "u-1"}, Config: cfg,
	})
	for _, s := range collectUIStrings(cliResp) {
		if strings.Contains(s, "weixin") || strings.Contains(s, "域名审计") {
			t.Fatalf("client panel must never expose audit findings: %q", s)
		}
	}

	// Test DingTalk / Feishu / WeCom / generic webhook formatting + Test notification action + Ignore & Ack flows.
	for _, whURL := range []string{
		"https://oapi.dingtalk.com/robot/send?access_token=abc",
		"https://open.feishu.cn/open-apis/bot/v2/hook/xyz",
		"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1",
		"https://hooks.example.com/audit",
	} {
		cfg["audit_webhook_url"] = whURL
		testNotif := handle(&sdk.Request{
			Kind: sdk.KindAdminPage, Action: "audit_test_notify",
			Actor: sdk.Actor{Type: "staff", ID: staffID, Email: "admin@idc.test"}, Config: cfg,
		})
		assertUIContract(t, testNotif)
	}
	if len(fh.webhooks) != 5 {
		t.Fatalf("expected 5 total webhook calls (1 TG + 4 test hooks), got %d", len(fh.webhooks))
	}

	// Ignore domain and ack remaining, then clear.
	var weixinID string
	for _, a := range loadDNSAuditAlerts() {
		if a.Domain == "weixin.qq.com" {
			weixinID = a.ID
		}
	}
	ignResp := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "audit_ignore_domain",
		Actor:  sdk.Actor{Type: "staff", ID: staffID, Email: "admin@idc.test"},
		Config: cfg, Input: map[string]string{"alert_id": weixinID},
	})
	assertUIContract(t, ignResp)
	if countOpenAuditAlerts(loadDNSAuditAlerts()) != 1 {
		t.Fatalf("expected 1 open alert remaining after ignoring weixin.qq.com")
	}

	ackAll := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "audit_ack_all",
		Actor: sdk.Actor{Type: "staff", ID: staffID, Email: "admin@idc.test"}, Config: cfg,
	})
	assertUIContract(t, ackAll)
	if countOpenAuditAlerts(loadDNSAuditAlerts()) != 0 {
		t.Fatalf("expected 0 open alerts after ack_all")
	}

	clearResp := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "audit_clear_acked",
		Actor: sdk.Actor{Type: "staff", ID: staffID, Email: "admin@idc.test"}, Config: cfg,
	})
	assertUIContract(t, clearResp)
	if len(loadDNSAuditAlerts()) != 0 {
		t.Fatalf("expected 0 alerts after clear_acked")
	}
}

func TestDNSAudit_KVCapEnforcement(t *testing.T) {
	_ = setupEnv(t)
	var big []DNSAuditAlert
	longDom := strings.Repeat("sub.", 120) + "weixin.qq.com"
	for i := 0; i < 120; i++ {
		big = append(big, DNSAuditAlert{
			ID: fmt.Sprintf("aud-%d", i), GatewayID: "default", GatewayName: "默认网关",
			Source: "dns", ServiceID: "svc-1", Hostname: "vm-01", SrcIP: "100.64.100.10",
			Domain: longDom, MatchedRule: "weixin", LastSeen: "2026-12-14 10:00:00", LastEventTime: int64(i), Hits: 1,
		})
	}
	if err := saveDNSAuditAlerts(big); err != nil {
		t.Fatalf("saveDNSAuditAlerts failed: %v", err)
	}
	raw, ok, _ := host.KVGet(kvKeyDNSAuditAlert)
	if !ok || len(raw) > maxAuditKVBytes {
		t.Fatalf("expected saved audit alerts JSON <= %d bytes, got %d", maxAuditKVBytes, len(raw))
	}
}

func mustParseSettings(t *testing.T, raw map[string]string) *Settings {
	t.Helper()
	s, err := parseSettings(raw)
	if err != nil {
		t.Fatalf("parseSettings: %v", err)
	}
	return effectiveSettingsWithDefaultQuota(s)
}

func TestAdminPage_FastRender_ZeroBlockingRPCs(t *testing.T) {
	fh := setupEnv(t)
	fh.nodes = []sdk.Node{
		{ID: "node-1", Name: "pve-cn-01", Location: "CN"},
		{ID: "node-2", Name: "pve-hk-01", Location: "HK"},
	}
	fh.plans = []sdk.Plan{
		{ID: "plan-std", Name: "基础 KVM 套餐", CPUCores: 2, MemoryMB: 2048, DiskGB: 40, Location: "CN", Active: true},
		{ID: "plan-pro", Name: "高阶 KVM 套餐", CPUCores: 4, MemoryMB: 4096, DiskGB: 80, Location: "CN", Active: true},
	}

	cfg := baseTestConfig()
	svcStd := fh.services["11111111-2222-3333-4444-555555555555"]
	svcPro := fh.services["aaaa1111-2222-3333-4444-555555555555"]
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventServiceProvisioned}, Service: svcStd, Config: cfg})
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventServiceProvisioned}, Service: svcPro, Config: cfg})

	// 1. Cold admin render (before any cache or pool_add): MUST make 0 host.Nodes(), 0 FortiGate HTTP calls, 0 port: KVList calls.
	// Plans cache misses once and auto-populates obs:plans_cache for subsequent renders.
	fh.resetCounts()
	coldResp := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfg, Input: map[string]string{"tab": "gateways"},
	})
	assertUIContract(t, coldResp)
	if fh.nodesCalls != 0 || fh.httpCalls != 0 || fh.portKVListCalls != 0 {
		t.Fatalf("cold admin render must perform zero blocking RPCs or N+1 port scans: nodes=%d http=%d portKVList=%d", fh.nodesCalls, fh.httpCalls, fh.portKVListCalls)
	}
	if fh.plansCalls != 1 {
		t.Fatalf("expected 1 cold-miss host.Plans call, got %d", fh.plansCalls)
	}
	if !strings.Contains(strings.Join(collectUIStrings(coldResp), "\n"), "同步计算节点") {
		t.Fatalf("expected gateways tab to offer sync_nodes button")
	}

	_ = handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "pool_add", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfg, Input: map[string]string{"ip": "123.129.211.234", "note": "备用入口"},
	})

	// 2. Warm render across ALL 6 tabs: zero Nodes, zero Plans, zero HTTP, zero N+1 port KVList, single KVBatchGet per render!
	fh.resetCounts()
	var poolsTabResp *sdk.Response
	for _, tab := range []string{"overview", "dns_audit", "gateways", "plans", "ledger", "pools"} {
		r := handle(&sdk.Request{
			Kind: sdk.KindAdminPage, Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
			Config: cfg, Input: map[string]string{"tab": tab},
		})
		assertUIContract(t, r)
		if tab == "pools" {
			poolsTabResp = r
		}
	}
	if fh.nodesCalls != 0 || fh.plansCalls != 0 || fh.httpCalls != 0 || fh.portKVListCalls != 0 {
		t.Fatalf("warm multi-tab admin renders must execute 0 slow RPCs: nodes=%d plans=%d http=%d portList=%d", fh.nodesCalls, fh.plansCalls, fh.httpCalls, fh.portKVListCalls)
	}
	if fh.kvBatchCalls != 12 { // 6 renders * (1 admin snapshot batch + 1 service states batch)
		t.Fatalf("expected 2 KVBatchGet calls per render (12 across 6 tabs), got %d", fh.kvBatchCalls)
	}
	if !strings.Contains(strings.Join(collectUIStrings(poolsTabResp), "\n"), "已用 15 端口") {
		t.Fatalf("expected pools tab O(1) port usage count to reflect 5+10=15 ports")
	}

	// 3. Explicit sync_nodes & sync_plans actions (+ non-staff RBAC refusal).
	denyNodes := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "sync_nodes", Actor: sdk.Actor{Type: "customer", ID: "u-1"}, Config: cfg})
	denyPlans := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "sync_plans", Actor: sdk.Actor{Type: "customer", ID: "u-1"}, Config: cfg})
	if denyNodes.UserError == "" || denyPlans.UserError == "" {
		t.Fatalf("expected non-staff sync actions to be denied")
	}
	fh.resetCounts()
	snResp := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "sync_nodes", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"}, Config: cfg})
	spResp := handle(&sdk.Request{Kind: sdk.KindAdminPage, Action: "sync_plans", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"}, Config: cfg})
	assertUIContract(t, snResp)
	assertUIContract(t, spResp)
	if fh.nodesCalls != 1 || fh.plansCalls != 1 {
		t.Fatalf("expected 1 Nodes + 1 Plans call for manual sync, got nodes=%d plans=%d", fh.nodesCalls, fh.plansCalls)
	}

	// 4. EventTick background cache warmup & TTL throttling (nodes 30m, plans 10m, health 5m).
	oldNow := nowUTC
	fixedNow := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	nowUTC = func() time.Time { return fixedNow }
	defer func() { nowUTC = oldNow }()

	_ = saveDNSAuditConfig(DNSAuditConfig{Enabled: false})
	_ = host.KVDelete(kvKeyNodesCache)
	_ = host.KVDelete(kvKeyPlansCache)
	_ = host.KVDelete(kvKeyHealthTickAt)
	_ = host.KVDelete(kvKeyHealthMap)
	_ = host.KVDelete(kvKeyHealth)

	fh.resetCounts()
	t1 := handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	if t1.Error != "" {
		t.Fatalf("tick1 failed: %s", t1.Error)
	}
	if fh.nodesCalls != 1 || fh.plansCalls != 1 || fh.httpCalls == 0 {
		t.Fatalf("expected initial tick to warm nodes, plans, and health: nodes=%d plans=%d http=%d", fh.nodesCalls, fh.plansCalls, fh.httpCalls)
	}

	// +2m: all within TTL -> 0 refreshes
	fixedNow = fixedNow.Add(2 * time.Minute)
	fh.resetCounts()
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	if fh.nodesCalls != 0 || fh.plansCalls != 0 || fh.httpCalls != 0 {
		t.Fatalf("expected +2m tick to skip all fresh caches, got nodes=%d plans=%d http=%d", fh.nodesCalls, fh.plansCalls, fh.httpCalls)
	}

	// +6m total (+8m): health (5m TTL) expires; nodes (30m) & plans (10m) stay cached!
	fixedNow = fixedNow.Add(6 * time.Minute)
	fh.resetCounts()
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	if fh.nodesCalls != 0 || fh.plansCalls != 0 || fh.httpCalls == 0 {
		t.Fatalf("expected +8m tick to refresh health only, got nodes=%d plans=%d http=%d", fh.nodesCalls, fh.plansCalls, fh.httpCalls)
	}

	// +5m total (+13m): plans (10m TTL) expires; nodes (30m) stays cached!
	fixedNow = fixedNow.Add(5 * time.Minute)
	fh.resetCounts()
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	if fh.nodesCalls != 0 || fh.plansCalls != 1 {
		t.Fatalf("expected +13m tick to refresh plans only, got nodes=%d plans=%d", fh.nodesCalls, fh.plansCalls)
	}

	// +20m total (+33m): nodes (30m TTL) expires!
	fixedNow = fixedNow.Add(20 * time.Minute)
	fh.resetCounts()
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventTick}, Config: cfg})
	if fh.nodesCalls != 1 {
		t.Fatalf("expected +33m tick to refresh nodes cache, got nodes=%d", fh.nodesCalls)
	}
}

func TestClient_ComplianceAgreement_CustomCopy_And_Enforcement(t *testing.T) {
	fh := setupEnv(t)
	cfg := baseTestConfig()
	svc := fh.services["11111111-2222-3333-4444-555555555555"]
	svcPro := fh.services["aaaa1111-2222-3333-4444-555555555555"]

	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventServiceProvisioned}, Service: svc, Config: cfg})
	_ = handle(&sdk.Request{Kind: sdk.KindEvent, Event: &sdk.Event{Name: sdk.EventServiceProvisioned}, Service: svcPro, Config: cfg})
	st0, _, _ := loadServiceState(svc.ID)
	slot0 := st0.Slots[0]
	slot1 := st0.Slots[1]

	// Helper to inspect client row buttons and slot_bind modal on ports tab (zero clipped table menus!).
	inspectClientModals := func(targetSvc *sdk.Service) (bindBtn sdk.Button, rowBtns []sdk.Button) {
		resp := handle(&sdk.Request{
			Kind: sdk.KindClientPanel, Actor: sdk.Actor{Type: "customer", ID: "u-1"},
			Service: targetSvc, Config: cfg, Input: map[string]string{"tab": "ports"},
		})
		assertUIContract(t, resp)
		row := resp.Blocks[1].Tabs[0].Blocks[0].Rows[0]
		return row.Buttons[0], row.Buttons
	}

	// 1. Default every_bind mode: bind modal uses native checkbox (multiselect with 1 "true" option), preset field + DependsOn, zero Menu in row buttons.
	bindBtn, rowBtns := inspectClientModals(svc)
	findField := func(fields []sdk.FormField, key string) *sdk.FormField {
		for i := range fields {
			if fields[i].Key == key {
				return &fields[i]
			}
		}
		return nil
	}
	for _, btn := range rowBtns {
		if len(btn.Menu) > 0 {
			t.Fatalf("client row button %q must not contain Menu dropdown", btn.Label)
		}
	}
	cf := findField(bindBtn.Modal.Fields, "agree_compliance")
	if cf == nil || cf.Type != "multiselect" || !cf.Required || cf.Value != "" || len(cf.Options) != 1 || cf.Options[0].Value != "true" {
		t.Fatalf("expected required single-option multiselect checkbox agree_compliance, got %+v", cf)
	}
	pf := findField(bindBtn.Modal.Fields, "preset")
	if pf == nil || pf.Type != "select" || len(pf.Options) != 5 {
		t.Fatalf("expected preset field with 5 options in client bind modal, got %+v", pf)
	}
	protoF := findField(bindBtn.Modal.Fields, "protocol")
	portF := findField(bindBtn.Modal.Fields, "int_port")
	if protoF == nil || protoF.DependsOn == nil || protoF.DependsOn.Field != "preset" || protoF.DependsOn.Equals != "custom" ||
		portF == nil || portF.DependsOn == nil || portF.DependsOn.Field != "preset" || portF.DependsOn.Equals != "custom" {
		t.Fatalf("expected protocol & int_port to depend on preset=custom, got proto=%+v port=%+v", protoF, portF)
	}
	if !strings.Contains(bindBtn.Modal.Description, "端口映射合规使用承诺书") {
		t.Fatalf("expected default compliance title inside bind modal description: %q", bindBtn.Modal.Description)
	}

	// 2. Customer slot_bind (custom OR preset) without agree_compliance=true MUST be rejected with 0 FortiGate HTTP calls.
	fh.resetCounts()
	noAgree := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "22"},
	})
	presetNoAgree := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot0.ID, "preset": "rdp"},
	})
	badAgree := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot0.ID, "protocol": "tcp", "int_port": "22", "agree_compliance": "no"},
	})
	if noAgree.UserError == "" || presetNoAgree.UserError == "" || badAgree.UserError == "" || fh.httpCalls != 0 {
		t.Fatalf("expected compliance rejection with 0 FortiGate calls, noAgree=%q presetNoAgree=%q badAgree=%q http=%d", noAgree.UserError, presetNoAgree.UserError, badAgree.UserError, fh.httpCalls)
	}

	// 3. Valid customer agreement via preset ("ssh") succeeds, stores metadata, renders in connect tab, and writes audit log.
	okBind := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot0.ID, "preset": "ssh", "agree_compliance": "true"},
	})
	if okBind.UserError != "" {
		t.Fatalf("expected slot_bind preset=ssh with agree_compliance=true to succeed, got %s", okBind.UserError)
	}
	assertUIContract(t, okBind)
	stAfter, _, _ := loadServiceState(svc.ID)
	if stAfter.ComplianceAcceptedAt == "" || stAfter.ComplianceVersion == "" || stAfter.ComplianceActor != "customer:u-1" {
		t.Fatalf("expected compliance acceptance recorded on state, got %+v", stAfter)
	}
	if stAfter.Slots[0].IntPort != 22 || stAfter.Slots[0].Protocol != "tcp" || stAfter.Slots[0].Remark != "SSH 远程" {
		t.Fatalf("expected preset ssh to bind TCP 22 SSH 远程, got %+v", stAfter.Slots[0])
	}
	connResp := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg, Input: map[string]string{"tab": "connect"},
	})
	if !strings.Contains(strings.Join(collectUIStrings(connResp), "\n"), "已签署 · "+stAfter.ComplianceAcceptedAt) {
		t.Fatalf("expected compliance acceptance status on client connect tab")
	}
	foundCompAudit := false
	for _, a := range loadAuditLogs() {
		if a.Action == "签署合规承诺" && a.ServiceID == svc.ID {
			foundCompAudit = true
			break
		}
	}
	if !foundCompAudit {
		t.Fatalf("expected 签署合规承诺 audit entry")
	}
	// Still blocked on 2nd bind in every_bind mode when missing agree_compliance!
	bind2Block := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot1.ID, "protocol": "tcp", "int_port": "80"},
	})
	if bind2Block.UserError == "" {
		t.Fatalf("expected 2nd bind in every_bind mode to still require compliance agreement")
	}

	// 4. Staff AdminServicePanel bind bypasses customer compliance prompt seamlessly.
	staffBind := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "slot_bind", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot1.ID, "protocol": "tcp", "int_port": "80"},
	})
	if staffBind.UserError != "" {
		t.Fatalf("expected staff admin_service_panel bind to succeed without compliance input, got %s", staffBind.UserError)
	}

	// 5. Non-staff cannot call compliance_save; staff customization preserves copy & enforces versioned first_per_service.
	denySave := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "compliance_save", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Config: cfg, Input: map[string]string{"require_mode": "off"},
	})
	if denySave.UserError == "" {
		t.Fatalf("expected non-staff compliance_save to fail")
	}

	customSave := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "compliance_save", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfg,
		Input: map[string]string{
			"require_mode":   "first_per_service",
			"title":          "数据中心合规公约",
			"content":        "严禁未经许可穿透内网或从事违法代理（法律条款）",
			"checkbox_label": "合规确认",
		},
	})
	if customSave.UserError != "" {
		t.Fatalf("compliance_save failed: %s", customSave.UserError)
	}
	assertUIContract(t, customSave)
	ccSaved := loadComplianceConfig()
	if ccSaved.Title != "数据中心合规公约" || !strings.Contains(ccSaved.Content, "（法律条款）") || ccSaved.Version == stAfter.ComplianceVersion {
		t.Fatalf("unexpected saved custom compliance config: %+v", ccSaved)
	}

	// Customer prompt returns after version bump, shows custom text, and once accepted skips 2nd bind on same VM!
	customBindBtn, _ := inspectClientModals(svc)
	if !strings.Contains(customBindBtn.Modal.Description, "数据中心合规公约") {
		t.Fatalf("expected updated compliance title in client modal: %q", customBindBtn.Modal.Description)
	}
	needReSign := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot1.ID, "protocol": "tcp", "int_port": "8080"},
	})
	if needReSign.UserError == "" {
		t.Fatalf("expected version change to require re-signing in first_per_service mode")
	}
	reSigned := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot1.ID, "protocol": "tcp", "int_port": "8080", "agree_compliance": "true"},
	})
	if reSigned.UserError != "" {
		t.Fatalf("re-signing failed: %s", reSigned.UserError)
	}
	// Now already agreed on current version -> bind modal omits agree_compliance checkbox & slot_bind succeeds without it!
	bindBtnAfter, _ := inspectClientModals(svc)
	if findField(bindBtnAfter.Modal.Fields, "agree_compliance") != nil {
		t.Fatalf("expected no agree_compliance field after signing in first_per_service mode")
	}
	bindNoPrompt := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-1"},
		Service: svc, Config: cfg,
		Input: map[string]string{"slot_id": slot1.ID, "protocol": "tcp", "int_port": "8443"},
	})
	if bindNoPrompt.UserError != "" {
		t.Fatalf("expected subsequent bind in first_per_service mode to succeed without re-agreeing, got %s", bindNoPrompt.UserError)
	}

	// 6. Mode "off" disables compliance requirement completely on fresh VMs.
	offSave := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "compliance_save", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfg, Input: map[string]string{"require_mode": "off"},
	})
	assertUIContract(t, offSave)
	stPro, _, _ := loadServiceState(svcPro.ID)
	proBindBtn, _ := inspectClientModals(svcPro)
	if findField(proBindBtn.Modal.Fields, "agree_compliance") != nil {
		t.Fatalf("expected no compliance field when mode=off")
	}
	proBind := handle(&sdk.Request{
		Kind: sdk.KindClientPanel, Action: "slot_bind", Actor: sdk.Actor{Type: "customer", ID: "u-2"},
		Service: svcPro, Config: cfg,
		Input: map[string]string{"slot_id": stPro.Slots[0].ID, "protocol": "tcp", "int_port": "22"},
	})
	if proBind.UserError != "" {
		t.Fatalf("expected bind to succeed in off mode, got %s", proBind.UserError)
	}

	// 7. Admin enhancements: plan_set tier_preset, admin_slot_change_ext ext_mode=reroll, admin slot_bind preset=unbind.
	tierPro := handle(&sdk.Request{
		Kind: sdk.KindAdminPage, Action: "plan_set", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Config: cfg, Input: map[string]string{"plan_id": "plan-custom", "plan_name": "自定义测试", "tier_preset": "pro"},
	})
	if tierPro.UserError != "" {
		t.Fatalf("plan_set tier_preset=pro failed: %s", tierPro.UserError)
	}
	tiers := loadPlanTiers()
	if tiers["plan-custom"].PortQuota != 10 || tiers["plan-custom"].WhitelistQuota != 5 {
		t.Fatalf("expected plan_set tier_preset=pro to set 10/5, got %+v", tiers["plan-custom"])
	}

	prevPort := stAfter.Slots[0].ExtPort
	rerollResp := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "admin_slot_change_ext", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Service: svc, Config: cfg, Input: map[string]string{"slot_id": slot0.ID, "ext_mode": "reroll"},
	})
	if rerollResp.UserError != "" {
		t.Fatalf("admin_slot_change_ext ext_mode=reroll failed: %s", rerollResp.UserError)
	}
	stReroll, _, _ := loadServiceState(svc.ID)
	var foundNew bool
	for _, sl := range stReroll.Slots {
		if sl.ID == slot0.ID && sl.ExtPort != prevPort {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("expected ext_mode=reroll to change slot0 port away from %d", prevPort)
	}

	unbindPreset := handle(&sdk.Request{
		Kind: sdk.KindAdminServicePanel, Action: "slot_bind", Actor: sdk.Actor{Type: "staff", Email: "ops@idc.test"},
		Service: svc, Config: cfg, Input: map[string]string{"slot_id": slot0.ID, "preset": "unbind"},
	})
	if unbindPreset.UserError != "" {
		t.Fatalf("admin slot_bind preset=unbind failed: %s", unbindPreset.UserError)
	}
	stUnbound, _, _ := loadServiceState(svc.ID)
	for _, sl := range stUnbound.Slots {
		if sl.ID == slot0.ID && sl.Mapped {
			t.Fatalf("expected preset=unbind to unmap slot0, got %+v", sl)
		}
	}
}
