package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// FortiClient speaks FortiOS v7.4+ REST CMDB/Monitor APIs over Host.HTTP.
type FortiClient struct {
	baseURL string
	token   string
	caPEM   string
	vdom    string
}

func newFortiClient(cfg *Settings) (*FortiClient, error) {
	if err := cfg.ReadyForAPI(); err != nil {
		return nil, err
	}
	return &FortiClient{
		baseURL: strings.TrimRight(cfg.FortigateURL, "/"),
		token:   cfg.FortigateToken,
		caPEM:   cfg.FortigateCAPEM,
		vdom:    cfg.FortigateVDOM,
	}, nil
}

func newFortiClientForGateway(gw *FortiGateway) (*FortiClient, error) {
	if err := gw.ReadyForAPI(); err != nil {
		return nil, err
	}
	return &FortiClient{
		baseURL: strings.TrimRight(strings.TrimSpace(gw.URL), "/"),
		token:   strings.TrimSpace(gw.Token),
		caPEM:   strings.TrimSpace(gw.CAPEM),
		vdom:    gw.EffectiveVDOM(),
	}, nil
}

func newFortiClientForGatewayAllowDisabled(gw *FortiGateway) (*FortiClient, error) {
	if err := gw.ReadyForCleanupAPI(); err != nil {
		return nil, err
	}
	return &FortiClient{
		baseURL: strings.TrimRight(strings.TrimSpace(gw.URL), "/"),
		token:   strings.TrimSpace(gw.Token),
		caPEM:   strings.TrimSpace(gw.CAPEM),
		vdom:    gw.EffectiveVDOM(),
	}, nil
}

type FortiSystemStatus struct {
	Version  string
	Model    string
	Hostname string
	Serial   string
}

type FortiVIP struct {
	Name       string            `json:"name"`
	ExtIP      string            `json:"extip"`
	ExtIntf    string            `json:"extintf"`
	Protocol   string            `json:"protocol"`
	ExtPort    string            `json:"extport"`
	MappedPort string            `json:"mappedport"`
	Status     string            `json:"status"`
	Comment    string            `json:"comment"`
	MappedIP   []FortiRangeEntry `json:"mappedip"`
	SrcFilter  []FortiRangeEntry `json:"src-filter"`
}

type FortiRangeEntry struct {
	Range string `json:"range"`
}

type FortiVIPGroup struct {
	Name      string           `json:"name"`
	Interface string           `json:"interface"`
	Comments  string           `json:"comments"`
	Member    []FortiNamedItem `json:"member"`
}

type FortiNamedItem struct {
	Name string `json:"name"`
}

type fortiAPIEnvelope struct {
	HTTPMethod string          `json:"http_method"`
	Status     string          `json:"status"`
	HTTPStatus int             `json:"http_status"`
	Error      int             `json:"error"`
	CLIError   string          `json:"cli_error"`
	Version    string          `json:"version"`
	Serial     string          `json:"serial"`
	Results    json.RawMessage `json:"results"`
}

var errNotFound = errors.New("fortigate object not found")
var errConflict = errors.New("fortigate object conflict or duplicate")

func (c *FortiClient) endpoint(path string) string {
	if c.vdom == "" {
		return c.baseURL + path
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return c.baseURL + path + sep + "vdom=" + url.QueryEscape(c.vdom)
}

func (c *FortiClient) doJSON(method, path string, payload any) (int, *fortiAPIEnvelope, string, error) {
	var bodyStr string
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, "", err
		}
		bodyStr = string(b)
	}
	hdr := map[string]string{
		"Authorization": "Bearer " + c.token,
		"Accept":        "application/json",
	}
	if payload != nil {
		hdr["Content-Type"] = "application/json"
	}
	status, raw, err := host.HTTP(method, c.endpoint(path), hdr, bodyStr, c.caPEM, 15000)
	if err != nil {
		return 0, nil, "", translateHTTPError(err)
	}
	var env fortiAPIEnvelope
	_ = json.Unmarshal([]byte(raw), &env)
	return status, &env, raw, nil
}

func translateHTTPError(err error) error {
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "x509") || strings.Contains(low, "certificate") || strings.Contains(low, "ip sans") || strings.Contains(low, "unknown authority"):
		return fmt.Errorf("网关 HTTPS 证书校验失败，请使用 scripts/setup-fortigate-tls 签发含 IP SAN 的证书并在设置中填写信任根证书 PEM：%s", msg)
	case strings.Contains(low, "not allowed to connect"):
		return fmt.Errorf("宿主安全策略拒绝连接 %s，请将该 HTTPS 地址保存至插件设置中的网关地址或扩展白名单", msg)
	default:
		return fmt.Errorf("请求网关接口失败: %s", msg)
	}
}

func formatFortiFailure(action string, status int, env *fortiAPIEnvelope, raw string) error {
	switch status {
	case 401:
		return fmt.Errorf("%s被飞塔拒绝 (HTTP 401)：REST API Token 无效或过期", action)
	case 403:
		return fmt.Errorf("%s被飞塔拒绝 (HTTP 403)：API 管理员信任主机 (trusthost) 或权限组 (api-nat) 不足", action)
	case 404:
		return errNotFound
	}
	detail := ""
	if env != nil && env.CLIError != "" {
		detail = env.CLIError
	} else if raw != "" {
		detail = strings.TrimSpace(raw)
		if len(detail) > 220 {
			detail = detail[:220]
		}
	}
	if status == 409 || status == 424 || strings.Contains(strings.ToLower(detail), "duplicate") || (env != nil && env.Error == -5) {
		return fmt.Errorf("%w: %s (HTTP %d: %s)", errConflict, action, status, detail)
	}
	return fmt.Errorf("%s失败 (HTTP %d): %s", action, status, detail)
}

func (c *FortiClient) SystemStatus() (*FortiSystemStatus, error) {
	status, env, raw, err := c.doJSON("GET", "/api/v2/monitor/system/status", nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, formatFortiFailure("查询飞塔系统状态", status, env, raw)
	}
	out := &FortiSystemStatus{
		Version: env.Version,
		Serial:  env.Serial,
	}
	var res struct {
		ModelName   string `json:"model_name"`
		ModelNumber string `json:"model_number"`
		Model       string `json:"model"`
		Hostname    string `json:"hostname"`
	}
	if len(env.Results) > 0 && json.Unmarshal(env.Results, &res) == nil {
		out.Hostname = res.Hostname
		if res.ModelName != "" && res.ModelNumber != "" {
			out.Model = res.ModelName + " " + res.ModelNumber
		} else {
			out.Model = res.Model
		}
	}
	return out, nil
}

func (c *FortiClient) ListVIPs() ([]FortiVIP, error) {
	status, env, raw, err := c.doJSON("GET", "/api/v2/cmdb/firewall/vip", nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, formatFortiFailure("读取飞塔 VIP 列表", status, env, raw)
	}
	var vips []FortiVIP
	if len(env.Results) > 0 {
		if err := json.Unmarshal(env.Results, &vips); err != nil {
			return nil, fmt.Errorf("解析飞塔 VIP 响应失败: %w", err)
		}
	}
	return vips, nil
}

func (c *FortiClient) ListVIPGroups() ([]FortiVIPGroup, error) {
	status, env, raw, err := c.doJSON("GET", "/api/v2/cmdb/firewall/vipgrp", nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, formatFortiFailure("读取飞塔 VIP 组", status, env, raw)
	}
	var grps []FortiVIPGroup
	if len(env.Results) > 0 {
		if err := json.Unmarshal(env.Results, &grps); err != nil {
			return nil, fmt.Errorf("解析飞塔 VIP 组失败: %w", err)
		}
	}
	return grps, nil
}

func (c *FortiClient) GetVIPGroup(name string) (*FortiVIPGroup, error) {
	status, env, raw, err := c.doJSON("GET", "/api/v2/cmdb/firewall/vipgrp/"+url.PathEscape(name), nil)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return nil, errNotFound
	}
	if status < 200 || status >= 300 {
		return nil, formatFortiFailure("查询 VIP 组 "+name, status, env, raw)
	}
	var grps []FortiVIPGroup
	if len(env.Results) > 0 {
		if err := json.Unmarshal(env.Results, &grps); err != nil {
			return nil, err
		}
	}
	if len(grps) == 0 {
		return nil, errNotFound
	}
	return &grps[0], nil
}

type vipCreateBody struct {
	Name        string              `json:"name"`
	Comment     string              `json:"comment,omitempty"`
	Type        string              `json:"type"`
	ExtIP       string              `json:"extip"`
	ExtIntf     string              `json:"extintf"`
	ArpReply    string              `json:"arp-reply"`
	PortForward string              `json:"portforward"`
	Protocol    string              `json:"protocol"`
	ExtPort     string              `json:"extport"`
	MappedPort  string              `json:"mappedport"`
	MappedIP    []map[string]string `json:"mappedip"`
	SrcFilter   []map[string]string `json:"src-filter"`
	Status      string              `json:"status"`
}

func (c *FortiClient) CreateVIP(name, extIP, extIntf, proto string, extPort int, intIP string, intPort int, srcFilter []map[string]string, statusVal, comment string) error {
	if statusVal == "" {
		statusVal = "enable"
	}
	body := vipCreateBody{
		Name:        name,
		Comment:     comment,
		Type:        "static-nat",
		ExtIP:       extIP,
		ExtIntf:     extIntf,
		ArpReply:    "enable",
		PortForward: "enable",
		Protocol:    proto,
		ExtPort:     strconv.Itoa(extPort),
		MappedPort:  strconv.Itoa(intPort),
		MappedIP:    []map[string]string{{"range": intIP}},
		SrcFilter:   srcFilter,
		Status:      statusVal,
	}
	status, env, raw, err := c.doJSON("POST", "/api/v2/cmdb/firewall/vip", body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatFortiFailure("创建飞塔 VIP "+name, status, env, raw)
	}
	return nil
}

func (c *FortiClient) UpdateVIP(name string, patch map[string]any) error {
	status, env, raw, err := c.doJSON("PUT", "/api/v2/cmdb/firewall/vip/"+url.PathEscape(name), patch)
	if err != nil {
		return err
	}
	if status == 404 {
		return errNotFound
	}
	if status < 200 || status >= 300 {
		return formatFortiFailure("更新飞塔 VIP "+name, status, env, raw)
	}
	return nil
}

func (c *FortiClient) DeleteVIP(name string) error {
	status, env, raw, err := c.doJSON("DELETE", "/api/v2/cmdb/firewall/vip/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	if status == 404 {
		return nil
	}
	if status < 200 || status >= 300 {
		return formatFortiFailure("删除飞塔 VIP "+name, status, env, raw)
	}
	return nil
}

func (c *FortiClient) AddVIPToGroup(grpName, extIntf string, policyID int, vipName string) error {
	path := fmt.Sprintf("/api/v2/cmdb/firewall/vipgrp/%s/member", url.PathEscape(grpName))
	status, env, raw, err := c.doJSON("POST", path, map[string]string{"name": vipName})
	if err != nil {
		return err
	}
	if status >= 200 && status < 300 {
		return nil
	}
	if status == 404 {
		// Group does not exist yet: create group with first member and bind to inbound policy.
		grpBody := map[string]any{
			"name":      grpName,
			"interface": extIntf,
			"comments":  "Auto-managed by idc_nat_fortinet",
			"member":    []map[string]string{{"name": vipName}},
		}
		gSt, gEnv, gRaw, gErr := c.doJSON("POST", "/api/v2/cmdb/firewall/vipgrp", grpBody)
		if gErr != nil {
			return gErr
		}
		if gSt < 200 || gSt >= 300 {
			return formatFortiFailure("创建 VIP 组 "+grpName, gSt, gEnv, gRaw)
		}
		if policyID > 0 {
			if err := c.AttachGroupToPolicy(policyID, grpName); err != nil {
				return err
			}
		}
		return nil
	}
	if errors.Is(formatFortiFailure("加入 VIP 组", status, env, raw), errConflict) {
		return nil // already in group
	}
	return formatFortiFailure("加入 VIP 组 "+grpName, status, env, raw)
}

func (c *FortiClient) AttachGroupToPolicy(policyID int, grpName string) error {
	path := fmt.Sprintf("/api/v2/cmdb/firewall/policy/%d/dstaddr", policyID)
	status, env, raw, err := c.doJSON("POST", path, map[string]string{"name": grpName})
	if err != nil {
		return err
	}
	if status >= 200 && status < 300 {
		return nil
	}
	if errors.Is(formatFortiFailure("绑定策略 dstaddr", status, env, raw), errConflict) {
		return nil
	}
	return formatFortiFailure(fmt.Sprintf("将 %s 绑定到策略 %d", grpName, policyID), status, env, raw)
}

func (c *FortiClient) DetachGroupFromPolicy(policyID int, grpName string) error {
	if policyID <= 0 {
		return nil
	}
	path := fmt.Sprintf("/api/v2/cmdb/firewall/policy/%d/dstaddr/%s", policyID, url.PathEscape(grpName))
	status, env, raw, err := c.doJSON("DELETE", path, nil)
	if err != nil {
		return err
	}
	if status == 404 || (status >= 200 && status < 300) {
		return nil
	}
	return formatFortiFailure(fmt.Sprintf("从策略 %d 解绑 %s", policyID, grpName), status, env, raw)
}

func (c *FortiClient) DeleteVIPGroup(grpName string) error {
	status, env, raw, err := c.doJSON("DELETE", "/api/v2/cmdb/firewall/vipgrp/"+url.PathEscape(grpName), nil)
	if err != nil {
		return err
	}
	if status == 404 || (status >= 200 && status < 300) {
		return nil
	}
	return formatFortiFailure("删除 VIP 组 "+grpName, status, env, raw)
}

// PlaceholderVIPName builds a disabled dummy VIP name to preserve a primary vipgrp
// when all customer VIPs are removed (FortiOS forbids empty vipgrp when used in a policy).
func PlaceholderVIPName(extIP string) string {
	digits := strings.ReplaceAll(extIP, ".", "")
	return "idc-ph-" + digits
}

// RemoveVIPFromGroup safely removes vipName from grpName, handling FortiOS's
// "last member of referenced vipgrp cannot be deleted" constraint seamlessly.
func (c *FortiClient) RemoveVIPFromGroup(grpName, extIP, extIntf string, policyID int, prefix, vipName string) error {
	if grpName == "" {
		grpName = prefix
	}
	path := fmt.Sprintf("/api/v2/cmdb/firewall/vipgrp/%s/member/%s", url.PathEscape(grpName), url.PathEscape(vipName))
	status, env, raw, err := c.doJSON("DELETE", path, nil)
	if err != nil {
		return err
	}
	if status == 404 || (status >= 200 && status < 300) {
		return nil
	}

	// Inspect group members: if vipName is the last remaining member in this group
	grp, gErr := c.GetVIPGroup(grpName)
	if gErr != nil {
		if errors.Is(gErr, errNotFound) {
			return nil
		}
		return formatFortiFailure("移出 VIP 组 "+grpName, status, env, raw)
	}
	hasTarget := false
	others := 0
	for _, m := range grp.Member {
		if m.Name == vipName {
			hasTarget = true
		} else {
			others++
		}
	}
	if !hasTarget {
		return nil
	}
	isOverflow := prefix != "" && grpName != prefix && strings.HasPrefix(grpName, prefix+"-b")
	if others == 0 && isOverflow {
		// Overflow bucket is empty after removing this member: detach from policy & remove bucket.
		if err := c.DetachGroupFromPolicy(policyID, grpName); err != nil {
			return err
		}
		return c.DeleteVIPGroup(grpName)
	}
	if others == 0 {
		// Primary bucket still referenced by inbound policy: add disabled RFC5737 blackhole placeholder first.
		// Port 1 stays outside the 10000-65535 customer NAT pool so it never collides with 65535.
		phName := PlaceholderVIPName(extIP)
		_ = c.CreateVIP(
			phName,
			extIP,
			extIntf,
			"tcp",
			1,
			blackholeWhitelistIP,
			1,
			[]map[string]string{{"range": blackholeWhitelistIP}},
			"disable",
			"Placeholder keeping vipgrp non-empty",
		)
		if err := c.AddVIPToGroup(grpName, extIntf, policyID, phName); err != nil {
			return err
		}
		st2, env2, raw2, err2 := c.doJSON("DELETE", path, nil)
		if err2 != nil {
			return err2
		}
		if st2 == 404 || (st2 >= 200 && st2 < 300) {
			return nil
		}
		return formatFortiFailure("移出 VIP 组 "+grpName, st2, env2, raw2)
	}
	return formatFortiFailure("移出 VIP 组 "+grpName, status, env, raw)
}

type bucketCandidate struct {
	name    string
	idx     int
	members int
}

// ChooseTargetBucket selects an existing vipgrp bucket under maxVIPsPerBucket, or names the next -bN bucket.
func (c *FortiClient) ChooseTargetBucket(prefix string, maxPerBucket int) (string, []string, error) {
	if maxPerBucket <= 0 {
		maxPerBucket = maxVIPsPerBucket
	}
	grps, err := c.ListVIPGroups()
	if err != nil {
		return "", nil, err
	}
	var buckets []bucketCandidate
	maxIdx := 1
	for _, g := range grps {
		if g.Name == prefix {
			buckets = append(buckets, bucketCandidate{name: g.Name, idx: 1, members: len(g.Member)})
		} else if strings.HasPrefix(g.Name, prefix+"-b") {
			suffix := strings.TrimPrefix(g.Name, prefix+"-b")
			if n, err := strconv.Atoi(suffix); err == nil && n >= 2 {
				buckets = append(buckets, bucketCandidate{name: g.Name, idx: n, members: len(g.Member)})
				if n > maxIdx {
					maxIdx = n
				}
			}
		}
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].idx < buckets[j].idx })
	summaries := make([]string, 0, len(buckets))
	chosen := ""
	for _, b := range buckets {
		summaries = append(summaries, fmt.Sprintf("%s (%d/%d)", b.name, b.members, maxPerBucket))
		if chosen == "" && b.members < maxPerBucket {
			chosen = b.name
		}
	}
	if chosen == "" {
		if len(buckets) == 0 {
			chosen = prefix
		} else {
			chosen = fmt.Sprintf("%s-b%d", prefix, maxIdx+1)
		}
	}
	return chosen, summaries, nil
}

// flexInt64 accepts either JSON numbers or quoted numeric strings returned across FortiOS minor builds.
type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if strings.HasPrefix(s, "\"") {
		unq, err := strconv.Unquote(s)
		if err != nil {
			return err
		}
		s = strings.TrimSpace(unq)
	}
	if s == "" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt64(n)
	return nil
}

// FortiDNSLog matches FortiOS /api/v2/log/disk/dns/dns log entries.
type FortiDNSLog struct {
	Date      string    `json:"date"`
	Time      string    `json:"time"`
	EventTime flexInt64 `json:"eventtime"`
	EventType string    `json:"eventtype"`
	SessionID flexInt64 `json:"sessionid"`
	XID       flexInt64 `json:"xid"`
	SrcIP     string    `json:"srcip"`
	SrcIntf   string    `json:"srcintf"`
	SrcMAC    string    `json:"srcmac"`
	DstIP     string    `json:"dstip"`
	QName     string    `json:"qname"`
	QType     string    `json:"qtype"`
	Action    string    `json:"action"`
	Msg       string    `json:"msg"`
	PolicyID  flexInt64 `json:"policyid"`
}

// FortiWebFilterLog matches FortiOS /api/v2/log/disk/webfilter/webfilter log entries.
type FortiWebFilterLog struct {
	Date      string    `json:"date"`
	Time      string    `json:"time"`
	EventTime flexInt64 `json:"eventtime"`
	EventType string    `json:"eventtype"`
	SessionID flexInt64 `json:"sessionid"`
	SrcIP     string    `json:"srcip"`
	SrcIntf   string    `json:"srcintf"`
	DstIP     string    `json:"dstip"`
	Hostname  string    `json:"hostname"`
	URL       string    `json:"url"`
	Action    string    `json:"action"`
	Msg       string    `json:"msg"`
	PolicyID  flexInt64 `json:"policyid"`
}

func clampLogRows(rows int) int {
	if rows <= 0 {
		return 200
	}
	if rows > 500 {
		return 500
	}
	return rows
}

// ListDNSLogs fetches recent disk DNS filter logs; HTTP 404 (no log file yet) yields an empty slice.
func (c *FortiClient) ListDNSLogs(rows int) ([]FortiDNSLog, error) {
	path := fmt.Sprintf("/api/v2/log/disk/dns/dns?rows=%d", clampLogRows(rows))
	status, env, raw, err := c.doJSON("GET", path, nil)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return nil, nil
	}
	if status < 200 || status >= 300 {
		return nil, formatFortiFailure("读取飞塔 DNS 审计日志", status, env, raw)
	}
	var items []FortiDNSLog
	if len(env.Results) > 0 && string(env.Results) != "null" {
		if err := json.Unmarshal(env.Results, &items); err != nil {
			return nil, fmt.Errorf("解析飞塔 DNS 日志失败: %w", err)
		}
	}
	return items, nil
}

// ListWebFilterLogs fetches recent disk webfilter logs (capturing HTTPS SNI); HTTP 404 yields empty.
func (c *FortiClient) ListWebFilterLogs(rows int) ([]FortiWebFilterLog, error) {
	path := fmt.Sprintf("/api/v2/log/disk/webfilter/webfilter?rows=%d", clampLogRows(rows))
	status, env, raw, err := c.doJSON("GET", path, nil)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return nil, nil
	}
	if status < 200 || status >= 300 {
		return nil, formatFortiFailure("读取飞塔 HTTPS/WebFilter 审计日志", status, env, raw)
	}
	var items []FortiWebFilterLog
	if len(env.Results) > 0 && string(env.Results) != "null" {
		if err := json.Unmarshal(env.Results, &items); err != nil {
			return nil, fmt.Errorf("解析飞塔 HTTPS 审计日志失败: %w", err)
		}
	}
	return items, nil
}
