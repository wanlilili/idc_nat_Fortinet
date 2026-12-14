package main

import (
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

func handleAdminPage(cfg *Settings, req *sdk.Request) *sdk.Response {
	activeTab := TrimInput(req.Input, "tab")
	searchQuery := TrimInput(req.Input, "query")
	staffLabel := actorName(req)

	if req.Action != "" && req.Action != "refresh" && req.Action != "copy" && req.Action != "ledger_search" && req.Actor.Type != "staff" {
		return &sdk.Response{UserError: "仅管理员账号可执行后台配置变更"}
	}

	switch req.Action {
	case "", "refresh", "copy":
		if activeTab == "" {
			activeTab = "overview"
		}
		return renderAdminPage(cfg, activeTab, searchQuery, nil, "")

	case "health_check", "health_check_all":
		snaps := RunAllHealthChecks(cfg)
		if len(snaps) == 0 {
			return renderAdminPage(cfg, "overview", searchQuery, &sdk.Notice{Tone: "warning", Text: "当前暂无启用状态的网关节点"}, "")
		}
		okCnt, failCnt, vipCnt := 0, 0, 0
		var lastErr string
		for _, s := range snaps {
			if s.OK {
				okCnt++
				vipCnt += s.ManagedVIPs
			} else {
				failCnt++
				if lastErr == "" {
					lastErr = fmt.Sprintf("%s：%s", s.GatewayName, s.Error)
				}
			}
		}
		tone := "success"
		msg := fmt.Sprintf("全集群 %d 台网关均在线，累计托管 %d 条转发规则", okCnt, vipCnt)
		if failCnt > 0 {
			tone = "warning"
			if okCnt == 0 {
				tone = "danger"
			}
			msg = fmt.Sprintf("检测 %d 台网关：%d 台在线，%d 台异常，详情：%s", len(snaps), okCnt, failCnt, lastErr)
		}
		if len([]rune(msg)) > 260 {
			msg = string([]rune(msg)[:260])
		}
		return renderAdminPage(cfg, emptyFallback(activeTab, "overview"), searchQuery, &sdk.Notice{Tone: tone, Text: msg}, "health check all")

	case "health_check_gw":
		gwID := TrimInput(req.Input, "gw_id")
		gw, ok := findGatewayByID(cfg, gwID)
		if !ok {
			return &sdk.Response{UserError: "未找到指定的网关节点"}
		}
		snap := RunGatewayHealthCheck(cfg, gw)
		tone := "success"
		msg := fmt.Sprintf("网关 %s 连接正常，设备名 %s，版本 %s，托管规则 %d 条", gw.Name, snap.Hostname, snap.Version, snap.ManagedVIPs)
		if !snap.OK {
			tone = "danger"
			msg = fmt.Sprintf("网关 %s 检测异常：%s", gw.Name, snap.Error)
		}
		if len([]rune(msg)) > 260 {
			msg = string([]rune(msg)[:260])
		}
		return renderAdminPage(cfg, emptyFallback(activeTab, "gateways"), searchQuery, &sdk.Notice{Tone: tone, Text: msg}, "health check gw "+gw.ID)

	case "gw_default_meta":
		cur := loadDefaultGatewayMeta()
		meta := DefaultGatewayMeta{
			Name:             SanitizeRemark(TrimInput(req.Input, "name")),
			Region:           SanitizeRemark(TrimInput(req.Input, "region")),
			NodeIDs:          splitCSVList(TrimInput(req.Input, "node_ids")),
			Locations:        splitCSVList(TrimInput(req.Input, "locations")),
			VDOM:             emptyFallback(TrimInput(req.Input, "vdom"), cur.VDOM),
			ExtInterface:     emptyFallback(TrimInput(req.Input, "ext_interface"), cur.ExtInterface),
			VIPGrpPrefix:     emptyFallback(TrimInput(req.Input, "vipgrp_prefix"), cur.VIPGrpPrefix),
			InboundPolicyID:  cur.InboundPolicyID,
			ReservedPortsRaw: cur.ReservedPortsRaw,
			Disabled:         TrimInput(req.Input, "enabled") == "false",
			Note:             SanitizeRemark(TrimInput(req.Input, "note")),
			UpdatedAt:        nowUTC().Format("2006-01-02 15:04:05 UTC"),
		}
		if pidStr := TrimInput(req.Input, "inbound_policy_id"); pidStr != "" {
			pid, err := strconv.Atoi(pidStr)
			if err != nil || pid < 0 {
				return &sdk.Response{UserError: "入站放行策略 ID 必须为非负整数"}
			}
			meta.InboundPolicyID = &pid
		}
		if pr := TrimInput(req.Input, "port_range"); pr != "" {
			minP, maxP, err := parsePortRange(pr)
			if err != nil {
				return &sdk.Response{UserError: err.Error()}
			}
			meta.PortMin = minP
			meta.PortMax = maxP
		} else if cur.PortMin > 0 {
			meta.PortMin = cur.PortMin
			meta.PortMax = cur.PortMax
		}
		if _, ok := req.Input["reserved_ports"]; ok {
			meta.ReservedPortsRaw = TrimInput(req.Input, "reserved_ports")
		}
		if err := saveDefaultGatewayMeta(meta); err != nil {
			return &sdk.Response{UserError: "保存默认网关配置失败：" + err.Error()}
		}
		label := emptyFallback(meta.Name, "默认网关")
		appendAuditLogWithGw(staffLabel, "", "", "default", label, "更新默认网关配置", fmt.Sprintf("地域=%s，绑定节点=%d", meta.Region, len(meta.NodeIDs)), "info")
		return renderAdminPage(cfg, "gateways", searchQuery, &sdk.Notice{Tone: "success", Text: "已保存默认网关配置：" + label}, "gw default meta")

	case "gw_save":
		gwID := TrimInput(req.Input, "gw_id")
		isEdit := gwID != ""
		extras := loadExtraGateways()
		var existing *FortiGateway
		extIdx := -1
		if isEdit {
			if gwID == "default" {
				return &sdk.Response{UserError: "默认网关请点击编辑绑定与参数修改"}
			}
			for i := range extras {
				if extras[i].ID == gwID {
					existing = &extras[i]
					extIdx = i
					break
				}
			}
			if existing == nil {
				return &sdk.Response{UserError: "待编辑的网关节点不存在"}
			}
		}

		name := SanitizeRemark(TrimInput(req.Input, "name"))
		if name == "" {
			return &sdk.Response{UserError: "请填写网关名称"}
		}
		rawURL := strings.TrimRight(TrimInput(req.Input, "url"), "/")
		u, uErr := url.Parse(rawURL)
		if uErr != nil || u.Scheme != "https" || u.Hostname() == "" {
			return &sdk.Response{UserError: "网关管理地址必须是以 https:// 开头的有效地址"}
		}
		tok := TrimInput(req.Input, "token")
		if tok == "" && existing != nil {
			tok = existing.Token
		}
		if tok == "" {
			return &sdk.Response{UserError: "请填写网关接口访问令牌"}
		}
		caPEM := TrimInput(req.Input, "ca_pem")
		if caPEM == "" && existing != nil && TrimInput(req.Input, "clear_ca") != "true" {
			caPEM = existing.CAPEM
		}
		natIP, ipErr := ValidatePublicIPv4(TrimInput(req.Input, "nat_public_ip"))
		if ipErr != nil {
			return &sdk.Response{UserError: "公网入口地址无效：" + ipErr.Error()}
		}
		vdom := emptyFallback(TrimInput(req.Input, "vdom"), "root")
		extIntf := emptyFallback(TrimInput(req.Input, "ext_interface"), "port1")
		vipPrefix := TrimInput(req.Input, "vipgrp_prefix")
		if vipPrefix == "" {
			parts := strings.Split(natIP, ".")
			if len(parts) == 4 && parts[3] != "" {
				vipPrefix = "vipgrp-nat-" + parts[3]
			} else {
				vipPrefix = "vipgrp-nat"
			}
		}
		policyID := defaultPolicyID
		if pidStr := TrimInput(req.Input, "inbound_policy_id"); pidStr != "" {
			pid, pErr := strconv.Atoi(pidStr)
			if pErr != nil || pid < 0 {
				return &sdk.Response{UserError: "入站策略 ID 必须为非负整数"}
			}
			policyID = pid
		}
		minP, maxP := defaultPortMin, defaultPortMax
		if pr := TrimInput(req.Input, "port_range"); pr != "" {
			var prErr error
			minP, maxP, prErr = parsePortRange(pr)
			if prErr != nil {
				return &sdk.Response{UserError: prErr.Error()}
			}
		}
		cidrStr := TrimInput(req.Input, "internal_cidr")
		if cidrStr != "" {
			p, cErr := netip.ParsePrefix(cidrStr)
			if cErr != nil || !p.Addr().Is4() {
				return &sdk.Response{UserError: "内网网段 CIDR 格式无效，示例：100.64.200.0/22"}
			}
			cidrStr = netip.PrefixFrom(p.Masked().Addr(), p.Bits()).String()
		}

		if !isEdit {
			gwID = randomID("gw")
		}
		gw := FortiGateway{
			ID:               gwID,
			Name:             name,
			Region:           SanitizeRemark(TrimInput(req.Input, "region")),
			URL:              rawURL,
			Token:            tok,
			CAPEM:            caPEM,
			VDOM:             vdom,
			NATPublicIP:      natIP,
			ExtInterface:     extIntf,
			VIPGrpPrefix:     vipPrefix,
			InboundPolicyID:  policyID,
			PortMin:          minP,
			PortMax:          maxP,
			ReservedPortsRaw: TrimInput(req.Input, "reserved_ports"),
			InternalCIDR:     cidrStr,
			NodeIDs:          splitCSVList(TrimInput(req.Input, "node_ids")),
			Locations:        splitCSVList(TrimInput(req.Input, "locations")),
			Enabled:          parseBoolDefault(req.Input["enabled"], true),
			Note:             SanitizeRemark(TrimInput(req.Input, "note")),
			UpdatedAt:        nowUTC().Format("2006-01-02 15:04:05 UTC"),
		}

		if isEdit {
			extras[extIdx] = gw
		} else {
			extras = append(extras, gw)
		}
		if err := saveExtraGateways(extras); err != nil {
			return &sdk.Response{UserError: "保存网关节点失败：" + err.Error()}
		}

		host.Audit("nat.gateway.save", "gateway", gw.ID, gw.Name+" "+gw.URL, "ok")
		appendAuditLogWithGw(staffLabel, "", "", gw.ID, gw.Name, "保存网关节点", fmt.Sprintf("%s，公网 %s，节点 %d 个", gw.URL, gw.NATPublicIP, len(gw.NodeIDs)), "success")

		notice := &sdk.Notice{Tone: "success", Text: fmt.Sprintf("已保存网关节点 %s：%s", gw.Name, gw.URL)}
		if unallowed := UnallowedGatewayURLs(cfg, loadAllGateways(cfg)); len(unallowed) > 0 {
			notice = &sdk.Notice{
				Tone: "warning",
				Text: fmt.Sprintf("已保存 %s，请复制页面上方地址列表并在插件设置「扩展网关地址白名单」中保存放行", gw.Name),
			}
		}
		return renderAdminPage(cfg, "gateways", searchQuery, notice, "gateway save "+gw.ID)

	case "gw_delete":
		gwID := TrimInput(req.Input, "gw_id")
		if gwID == "" || gwID == "default" {
			return &sdk.Response{UserError: "默认主网关不支持删除"}
		}
		states, _ := loadAllServiceStates()
		inUse := 0
		for _, st := range states {
			usedBySvc := st.GatewayID == gwID
			if !usedBySvc {
				for _, s := range st.Slots {
					if s.GatewayID == gwID {
						usedBySvc = true
						break
					}
				}
			}
			if usedBySvc {
				inUse++
			}
		}
		if inUse > 0 {
			return &sdk.Response{UserError: fmt.Sprintf("该网关仍关联 %d 台实例，请先清理实例规则后再移除", inUse)}
		}
		pools := loadIPPools(cfg)
		for _, p := range pools {
			if p.GatewayID == gwID {
				used, _ := loadUsedPorts(p.IP)
				if len(used) > 0 {
					return &sdk.Response{UserError: fmt.Sprintf("入口地址 %s 仍有 %d 个端口租约，禁止删除", p.IP, len(used))}
				}
			}
		}
		extras := loadExtraGateways()
		var next []FortiGateway
		var removedName string
		for _, g := range extras {
			if g.ID == gwID {
				removedName = g.Name
				continue
			}
			next = append(next, g)
		}
		if removedName == "" {
			return &sdk.Response{UserError: "未找到待移除的网关节点"}
		}
		if err := saveExtraGateways(next); err != nil {
			return &sdk.Response{UserError: "移除网关节点失败：" + err.Error()}
		}
		var keptPools []PublicIPPool
		for _, p := range pools {
			if p.GatewayID != gwID {
				keptPools = append(keptPools, p)
			}
		}
		_ = saveIPPools(keptPools)
		appendAuditLogWithGw(staffLabel, "", "", gwID, removedName, "移除网关节点", removedName, "warning")
		return renderAdminPage(cfg, "gateways", searchQuery, &sdk.Notice{Tone: "warning", Text: "已移除网关节点：" + removedName}, "gateway delete "+gwID)

	case "default_quota_set":
		ports, err1 := strconv.Atoi(TrimInput(req.Input, "port_quota"))
		wl, err2 := strconv.Atoi(TrimInput(req.Input, "whitelist_quota"))
		if err1 != nil || err2 != nil || ports < 0 || ports > 1000 || wl < 0 || wl > 200 {
			return &sdk.Response{UserError: "固定端口配额需在 0–1000，白名单配额需在 0–200"}
		}
		dc := DefaultQuotaConfig{
			Configured:     true,
			PortQuota:      ports,
			WhitelistQuota: wl,
			UpdatedAt:      nowUTC().Format("2006-01-02 15:04:05 UTC"),
		}
		if err := saveDefaultQuotaConfig(dc); err != nil {
			return &sdk.Response{UserError: "保存默认配额失败：" + err.Error()}
		}
		cfg = effectiveSettingsWithDefaultQuota(cfg)
		detail := fmt.Sprintf("%d 端口 / %d 白名单", ports, wl)
		appendAuditLog(staffLabel, "", "全局默认", "配置默认配额", detail, "info")
		return renderAdminPage(cfg, "plans", searchQuery, &sdk.Notice{Tone: "success", Text: "已更新未匹配套餐的默认配额：" + detail}, "default quota set")

	case "reconcile_scan", "reconcile_scan_all":
		rep, err := ScanReconcileAll(cfg)
		if err != nil {
			return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "danger", Text: "全网对账扫描失败：" + err.Error()}, "")
		}
		tone := "success"
		msg := fmt.Sprintf("全网 %d 台网关对账完成：一致 %d 条，游离规则 %d 条，缺失规则 %d 条", rep.GatewayCount, rep.MatchedCount, len(rep.OrphanVIPs), len(rep.MissingVIPs))
		if len(rep.OrphanVIPs) > 0 || len(rep.MissingVIPs) > 0 || len(rep.Warnings) > 0 {
			tone = "warning"
		}
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: tone, Text: msg}, "reconcile scan all")

	case "orphan_cleanup":
		gwID := emptyFallback(TrimInput(req.Input, "gateway_id"), "default")
		vipName := TrimInput(req.Input, "vip_name")
		extIP := TrimInput(req.Input, "ext_ip")
		if extIP == "" {
			if gw, ok := findGatewayByID(cfg, gwID); ok {
				extIP = gw.NATPublicIP
			} else {
				extIP = cfg.NATPublicIP
			}
		}
		if err := CleanupOrphanVIPForGateway(cfg, gwID, vipName, extIP, staffLabel); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		_, _ = ScanReconcileAll(cfg)
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "success", Text: "已清理游离规则：" + vipName}, "cleanup orphan "+vipName)

	case "ledger_search":
		return renderAdminPage(cfg, "ledger", searchQuery, nil, "")

	case "plan_set":
		planID := TrimInput(req.Input, "plan_id")
		if planID == "" {
			return &sdk.Response{UserError: "缺少套餐 ID"}
		}
		var ports, wl int
		var presetLabel string
		switch strings.ToLower(TrimInput(req.Input, "tier_preset")) {
		case "standard":
			ports, wl, presetLabel = 5, 3, "基础套餐"
		case "pro":
			ports, wl, presetLabel = 10, 5, "高阶套餐"
		case "disable":
			ports, wl, presetLabel = 0, 0, "已禁用"
		case "", "custom":
			var err1, err2 error
			ports, err1 = strconv.Atoi(TrimInput(req.Input, "ports"))
			wl, err2 = strconv.Atoi(TrimInput(req.Input, "wl"))
			if err1 != nil || err2 != nil || ports < 0 || ports > 1000 || wl < 0 || wl > 200 {
				return &sdk.Response{UserError: "固定端口配额需在 0–1000，白名单配额需在 0–200"}
			}
		default:
			return &sdk.Response{UserError: "无效的套餐档位预设"}
		}
		gwID := TrimInput(req.Input, "gateway_id")
		if gwID != "" {
			if _, ok := findGatewayByID(cfg, gwID); !ok {
				return &sdk.Response{UserError: "指定的网关节点不存在"}
			}
		}
		pubIP := TrimInput(req.Input, "public_ip")
		if pubIP != "" {
			norm, err := ValidatePublicIPv4(pubIP)
			if err != nil {
				return &sdk.Response{UserError: "入口地址无效：" + err.Error()}
			}
			pubIP = norm
		}
		label := SanitizeRemark(TrimInput(req.Input, "label"))
		if label == "" {
			if presetLabel != "" {
				label = presetLabel
			} else if ports == 0 {
				label = "已禁用端口映射"
			} else {
				label = fmt.Sprintf("%d 端口 · %d 白名单", ports, wl)
			}
		}
		tiers := loadPlanTiers()
		tiers[planID] = PlanTierRule{
			PlanID:         planID,
			PlanName:       TrimInput(req.Input, "plan_name"),
			PortQuota:      ports,
			WhitelistQuota: wl,
			GatewayID:      gwID,
			PublicIP:       pubIP,
			Label:          label,
			UpdatedAt:      nowUTC().Format("2006-01-02 15:04:05 UTC"),
		}
		if err := savePlanTiers(tiers); err != nil {
			return &sdk.Response{UserError: "保存套餐配额失败：" + err.Error()}
		}
		host.Audit("nat.plan.set", "plan", planID, label, "ok")
		appendAuditLog(staffLabel, "", planID, "配置套餐档位", label, "success")
		return renderAdminPage(cfg, "plans", searchQuery, &sdk.Notice{Tone: "success", Text: "已更新套餐配额：" + label}, "plan set "+planID)

	case "plan_clear":
		planID := TrimInput(req.Input, "plan_id")
		tiers := loadPlanTiers()
		delete(tiers, planID)
		if err := savePlanTiers(tiers); err != nil {
			return &sdk.Response{UserError: "清除失败：" + err.Error()}
		}
		appendAuditLog(staffLabel, "", planID, "恢复默认档位", planID, "info")
		return renderAdminPage(cfg, "plans", searchQuery, &sdk.Notice{Tone: "info", Text: "已清除独立覆盖，恢复继承系统默认规则"}, "plan clear "+planID)

	case "svc_sync_admin":
		sid := TrimInput(req.Input, "service_id")
		svc, err := host.Service(sid)
		if err != nil {
			return &sdk.Response{UserError: "读取实例失败：" + err.Error()}
		}
		if _, err := EnsureServiceSlots(cfg, svc, staffLabel); err != nil {
			return &sdk.Response{UserError: "补充端口槽位失败：" + err.Error()}
		}
		if err := SyncServiceToFortiGate(cfg, svc, staffLabel); err != nil {
			return &sdk.Response{UserError: "同步失败：" + err.Error()}
		}
		_, _ = ScanReconcileAll(cfg)
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "success", Text: fmt.Sprintf("已完成实例 %s 网关规则同步", svc.Hostname)}, "admin sync "+sid)

	case "svc_purge_admin":
		sid := TrimInput(req.Input, "service_id")
		svc, _ := host.Service(sid)
		if svc == nil {
			svc = &sdk.Service{ID: sid}
		}
		if err := terminateServiceNAT(cfg, svc); err != nil {
			return &sdk.Response{UserError: "清理失败：" + err.Error()}
		}
		_, _ = ScanReconcileAll(cfg)
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "warning", Text: "已清理该实例全部转发规则并回收端口租约"}, "admin purge "+sid)

	case "pool_add":
		gwID := emptyFallback(TrimInput(req.Input, "gateway_id"), "default")
		gw, ok := findGatewayByID(cfg, gwID)
		if !ok {
			return &sdk.Response{UserError: "目标网关节点不存在"}
		}
		ip, err := ValidatePublicIPv4(TrimInput(req.Input, "ip"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		extIntf := emptyFallback(TrimInput(req.Input, "ext_interface"), gw.EffectiveExtInterface())
		prefix := TrimInput(req.Input, "vipgrp_prefix")
		if prefix == "" {
			parts := strings.Split(ip, ".")
			prefix = "vipgrp-nat-" + parts[3]
		}
		policyID := gw.EffectivePolicyID()
		if pidStr := TrimInput(req.Input, "policy_id"); pidStr != "" {
			n, err := strconv.Atoi(pidStr)
			if err != nil || n < 0 {
				return &sdk.Response{UserError: "入站策略 ID 必须为非负整数"}
			}
			policyID = n
		}
		note := SanitizeRemark(TrimInput(req.Input, "note"))
		pools := loadIPPools(cfg)
		for _, p := range pools {
			pGw := emptyFallback(p.GatewayID, "default")
			if p.IP == ip && pGw == gw.ID {
				return &sdk.Response{UserError: fmt.Sprintf("网关 %s 下公网地址 %s 已存在", gw.Name, ip)}
			}
		}
		pools = append(pools, PublicIPPool{
			IP:           ip,
			GatewayID:    gw.ID,
			ExtInterface: extIntf,
			VIPGrpPrefix: prefix,
			PolicyID:     policyID,
			Enabled:      true,
			Note:         note,
		})
		if err := saveIPPools(pools); err != nil {
			return &sdk.Response{UserError: "保存公网地址池失败：" + err.Error()}
		}
		appendAuditLogWithGw(staffLabel, "", ip, gw.ID, gw.Name, "新增公网入口", fmt.Sprintf("%s / %s", ip, prefix), "success")
		return renderAdminPage(cfg, "pools", searchQuery, &sdk.Notice{Tone: "success", Text: fmt.Sprintf("已为网关 %s 新增公网入口 %s", gw.Name, ip)}, "pool add "+ip)

	case "pool_delete":
		gwID := emptyFallback(TrimInput(req.Input, "gateway_id"), "default")
		ip := TrimInput(req.Input, "ip")
		if gw, ok := findGatewayByID(cfg, gwID); ok && ip == gw.NATPublicIP {
			return &sdk.Response{UserError: "网关默认公网入口不支持删除"}
		}
		used, _ := loadUsedPorts(ip)
		if len(used) > 0 {
			return &sdk.Response{UserError: fmt.Sprintf("公网入口 %s 仍有 %d 个已分配端口租约，禁止删除", ip, len(used))}
		}
		pools := loadIPPools(cfg)
		var next []PublicIPPool
		for _, p := range pools {
			pGw := emptyFallback(p.GatewayID, "default")
			if !(p.IP == ip && pGw == gwID) {
				next = append(next, p)
			}
		}
		if err := saveIPPools(next); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		appendAuditLogWithGw(staffLabel, "", ip, gwID, gwID, "移除公网入口", ip, "warning")
		return renderAdminPage(cfg, "pools", searchQuery, &sdk.Notice{Tone: "warning", Text: "已移除备用公网入口 " + ip}, "pool delete "+ip)

	case "audit_scan_now":
		scanRes, err := RunDNSAuditScan(cfg, true)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		tone := "success"
		if len(scanRes.Errors) > 0 {
			tone = "warning"
		} else if scanRes.NewAlerts > 0 {
			tone = "danger"
		}
		msg := emptyFallback(scanRes.Message, "域名审计扫描已完成")
		if scanRes.NotifyStatus != "" {
			msg += " · " + scanRes.NotifyStatus
		}
		if len([]rune(msg)) > 260 {
			msg = string([]rune(msg)[:260])
		}
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: tone, Text: msg}, "dns audit scan now")

	case "audit_bind_self":
		added, err := BindAuditRecipient(req.Actor.ID, req.Actor.Email)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		msg := "当前管理员已在告警接收列表中，信息已同步更新"
		if added {
			msg = fmt.Sprintf("已绑定当前账号 %s 接收站内与邮箱审计告警", emptyFallback(req.Actor.Email, req.Actor.ID))
		}
		appendAuditLog(staffLabel, "", "", "绑定告警接收人", emptyFallback(req.Actor.Email, req.Actor.ID), "info")
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: "success", Text: msg}, "dns audit bind self")

	case "audit_recipient_add":
		uid := TrimInput(req.Input, "user_id")
		if !looksLikeUUID(uid) {
			return &sdk.Response{UserError: "请填写有效的管理员 UUID 标识"}
		}
		email := SanitizeRemark(TrimInput(req.Input, "email"))
		added, err := BindAuditRecipient(uid, email)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		msg := "接收人已存在，备注邮箱已更新"
		if added {
			msg = "已新增管理员告警接收人：" + emptyFallback(email, uid)
		}
		appendAuditLog(staffLabel, "", "", "新增告警接收人", emptyFallback(email, uid), "info")
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: "success", Text: msg}, "dns audit recipient add")

	case "audit_recipient_remove":
		uid := TrimInput(req.Input, "user_id")
		removed, err := RemoveAuditRecipient(uid)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		if !removed {
			return &sdk.Response{UserError: "未找到待移除的告警接收人"}
		}
		appendAuditLog(staffLabel, "", "", "移除告警接收人", uid, "warning")
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: "warning", Text: "已移除告警接收人 " + uid}, "dns audit recipient remove")

	case "audit_test_notify":
		msg, err := SendTestAuditNotification(cfg)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		appendAuditLog(staffLabel, "", "", "测试告警推送", msg, "info")
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: "success", Text: msg}, "dns audit test notify")

	case "audit_config_save":
		cur := loadDNSAuditConfig()
		pollSec := cur.PollIntervalSec
		if v := TrimInput(req.Input, "poll_interval_sec"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 30 || n > 3600 {
				return &sdk.Response{UserError: "巡检周期必须在 30 至 3600 秒之间"}
			}
			pollSec = n
		}
		coolMin := cur.CooldownMin
		if v := TrimInput(req.Input, "cooldown_min"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 1440 {
				return &sdk.Response{UserError: "重复告警冷却时间必须在 1 至 1440 分钟之间"}
			}
			coolMin = n
		}
		rules := cur.Rules
		if rawRules, ok := req.Input["rules"]; ok {
			rules = parseMultilineRuleList(rawRules)
		}
		ignores := cur.IgnoreDomains
		if rawIg, ok := req.Input["ignore_domains"]; ok {
			ignores = parseMultilineRuleList(rawIg)
		}
		tgToken := cur.TelegramBotToken
		if TrimInput(req.Input, "clear_tg_token") == "true" {
			tgToken = ""
		} else if tok := TrimInput(req.Input, "telegram_bot_token"); tok != "" {
			tgToken = tok
		}
		tgChat := cur.TelegramChatID
		if v, ok := req.Input["telegram_chat_id"]; ok {
			tgChat = strings.TrimSpace(v)
		}
		next := DNSAuditConfig{
			Enabled:          parseBoolDefault(req.Input["enabled"], cur.Enabled),
			EnableDNS:        parseBoolDefault(req.Input["enable_dns"], cur.EnableDNS),
			EnableSNI:        parseBoolDefault(req.Input["enable_sni"], cur.EnableSNI),
			PollIntervalSec:  pollSec,
			CooldownMin:      coolMin,
			Rules:            rules,
			IgnoreDomains:    ignores,
			NotifyInbox:      parseBoolDefault(req.Input["notify_inbox"], cur.NotifyInbox),
			Recipients:       cur.Recipients,
			TelegramBotToken: tgToken,
			TelegramChatID:   tgChat,
		}
		if err := saveDNSAuditConfig(next); err != nil {
			return &sdk.Response{UserError: "保存审计配置失败：" + err.Error()}
		}
		appendAuditLog(staffLabel, "", "", "保存域名审计配置", fmt.Sprintf("规则 %d 条 · 周期 %d 秒 · 冷却 %d 分钟", len(next.Rules), next.PollIntervalSec, next.CooldownMin), "info")
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: "success", Text: "已保存域名审计与告警推送规则"}, "dns audit config save")

	case "audit_ack_one":
		id := TrimInput(req.Input, "alert_id")
		ok, err := AckAuditAlert(id, staffLabel)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		if !ok {
			return &sdk.Response{UserError: "该告警已处理或不存在"}
		}
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: "success", Text: "已将该条审计告警标记为已处理"}, "dns audit ack "+id)

	case "audit_ack_all":
		cnt, err := AckAllAuditAlerts(staffLabel)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		msg := "当前没有待处理的告警记录"
		if cnt > 0 {
			msg = fmt.Sprintf("已批量确认处理 %d 条待处理告警", cnt)
			appendAuditLog(staffLabel, "", "", "批量消警", msg, "info")
		}
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: "success", Text: msg}, "dns audit ack all")

	case "audit_ignore_domain":
		id := TrimInput(req.Input, "alert_id")
		dom, acked, err := IgnoreDomainAndAck(id, staffLabel)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		appendAuditLog(staffLabel, "", "", "加入审计忽略白名单", fmt.Sprintf("域名 %s · 消除 %d 条待处理告警", dom, acked), "info")
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已将 %s 加入忽略白名单，并消除 %d 条关联告警", dom, acked),
		}, "dns audit ignore "+dom)

	case "audit_clear_acked":
		removed, err := ClearAckedAuditAlerts()
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		msg := "暂无可清理的已处理记录"
		if removed > 0 {
			msg = fmt.Sprintf("已清理 %d 条历史已处理告警", removed)
		}
		return renderAdminPage(cfg, "dns_audit", searchQuery, &sdk.Notice{Tone: "info", Text: msg}, "dns audit clear acked")

	case "sync_nodes":
		nodes, err := RefreshNodesCache()
		if err != nil {
			return &sdk.Response{UserError: "同步计算节点失败：" + err.Error()}
		}
		msg := fmt.Sprintf("已同步 %d 个计算节点至本地缓存", len(nodes))
		appendAuditLog(staffLabel, "", "", "同步计算节点", msg, "info")
		return renderAdminPage(cfg, "gateways", searchQuery, &sdk.Notice{Tone: "success", Text: msg}, "sync nodes")

	case "sync_plans":
		plans, err := RefreshPlansCache()
		if err != nil {
			return &sdk.Response{UserError: "同步套餐目录失败：" + err.Error()}
		}
		msg := fmt.Sprintf("已同步 %d 个产品套餐至本地缓存", len(plans))
		appendAuditLog(staffLabel, "", "", "同步套餐目录", msg, "info")
		return renderAdminPage(cfg, "plans", searchQuery, &sdk.Notice{Tone: "success", Text: msg}, "sync plans")

	case "compliance_save":
		cur := loadComplianceConfig()
		mode := TrimInput(req.Input, "require_mode")
		if mode == "" {
			mode = cur.RequireMode
		}
		enabled := mode != complianceModeOff
		if strings.EqualFold(TrimInput(req.Input, "enabled"), "false") {
			enabled = false
			mode = complianceModeOff
		}
		title := cur.Title
		if v, ok := req.Input["title"]; ok {
			title = v
		}
		content := cur.Content
		if v, ok := req.Input["content"]; ok {
			content = v
		}
		cbLabel := cur.CheckboxLabel
		if v, ok := req.Input["checkbox_label"]; ok {
			cbLabel = v
		}
		next := normalizeComplianceConfig(ComplianceConfig{
			Enabled:       enabled,
			Title:         title,
			Content:       content,
			CheckboxLabel: cbLabel,
			RequireMode:   mode,
		})
		if err := saveComplianceConfig(next); err != nil {
			return &sdk.Response{UserError: "保存合规协议配置失败：" + err.Error()}
		}
		appendAuditLog(staffLabel, "", "", "更新合规协议", complianceModeLabel(next)+" · 版本 "+next.Version, "info")
		return renderAdminPage(cfg, "overview", searchQuery, &sdk.Notice{Tone: "success", Text: "已保存端口映射合规使用承诺配置，规则版本 " + next.Version}, "compliance save")
	}

	return renderAdminPage(cfg, "overview", searchQuery, nil, "")
}

func renderAdminPage(cfg *Settings, activeTab, searchQuery string, notice *sdk.Notice, audit string) *sdk.Response {
	snap := loadAdminPageSnapshot(cfg)
	cfg = snap.EffectiveCfg
	gws := snap.Gateways
	states := snap.States
	tiers := snap.Tiers
	pools := snap.Pools
	healthMap := snap.HealthMap
	nodes := snap.Nodes
	usedByIP := BuildUsedPortsByIPFromStates(states)
	unallowedURLs := UnallowedGatewayURLs(cfg, gws)

	totalSlots, totalMapped, totalWhitelist := 0, 0, 0
	for _, st := range states {
		totalSlots += len(st.Slots)
		totalMapped += st.MappedCount()
		totalWhitelist += len(st.Whitelist)
	}

	readyGw, onlineGw := 0, 0
	for i := range gws {
		gw := &gws[i]
		if !gw.Enabled {
			continue
		}
		if gw.ReadyForAPI() == nil {
			readyGw++
		}
		if snap := healthMap[gw.ID]; snap != nil && snap.OK {
			onlineGw++
		}
	}

	apiStatus := "待配置"
	apiTone := "warning"
	subText := "请先在插件设置中完善主网关管理地址与访问令牌"
	switch {
	case len(unallowedURLs) > 0:
		apiStatus = fmt.Sprintf("%d 个地址待放行", len(unallowedURLs))
		apiTone = "warning"
		subText = "检测到扩展网关地址尚未加入系统白名单，请前往网关节点页签复制并保存到插件设置"
	case readyGw == 0:
		apiStatus = "待完善配置"
		apiTone = "warning"
	case onlineGw == readyGw:
		apiStatus = fmt.Sprintf("%d 台网关在线", onlineGw)
		apiTone = "success"
		subText = fmt.Sprintf("统一纳管 %d 台多区域网关，自动完成端口随机分配与源地址白名单隔离", len(gws))
	case onlineGw > 0:
		apiStatus = fmt.Sprintf("%d/%d 台在线", onlineGw, readyGw)
		apiTone = "warning"
		subText = "部分网关节点最近探测异常，请检查网络连通性与证书配置"
	default:
		if snap := healthMap["default"]; snap != nil && snap.Error != "" {
			apiStatus = "连接异常"
			apiTone = "danger"
			subText = snap.Error
		} else {
			apiStatus = fmt.Sprintf("%d 台就绪", readyGw)
			apiTone = "info"
		}
	}

	allPoolIPs := map[string]bool{}
	for _, gw := range gws {
		if gw.NATPublicIP != "" {
			allPoolIPs[gw.ID+":"+gw.NATPublicIP] = true
		}
	}
	for _, p := range pools {
		allPoolIPs[emptyFallback(p.GatewayID, "default")+":"+p.IP] = true
	}

	auditCfg := snap.DNSAuditCfg
	auditState := snap.DNSAuditState
	auditAlerts := snap.DNSAuditAlerts
	openAlerts := countOpenAuditAlerts(auditAlerts)

	auditMetricVal := "已启用 · 0 告警"
	auditMetricTone := "success"
	if !auditCfg.Enabled {
		auditMetricVal = "已停用"
		auditMetricTone = "neutral"
	} else if openAlerts > 0 {
		auditMetricVal = fmt.Sprintf("%d 条待处理", openAlerts)
		auditMetricTone = "danger"
	}
	auditMetricSub := fmt.Sprintf("规则 %d 条 · 接收人 %d 位", len(auditCfg.Rules), len(auditCfg.Recipients))

	auditTabBadge := ""
	if openAlerts > 0 {
		auditTabBadge = strconv.Itoa(openAlerts)
	}

	nodeSub := fmt.Sprintf("在线 %d 台 · 计算节点 %d 个", onlineGw, len(nodes))
	if !snap.NodesCached {
		nodeSub = fmt.Sprintf("在线 %d 台 · 节点缓存待同步", onlineGw)
	}

	hero := &sdk.HeroSpec{
		Icon:        "Shield",
		Eyebrow:     "多区域网关调度",
		Title:       "NAT 端口映射管理",
		Subtitle:    subText,
		StatusLabel: apiStatus,
		StatusTone:  apiTone,
		Metrics: []sdk.HeroMetric{
			{
				Label: "网关集群",
				Value: fmt.Sprintf("%d 台节点", len(gws)),
				Sub:   nodeSub,
				Tone:  boolTone(len(unallowedURLs) == 0 && readyGw > 0),
			},
			{
				Label: "端口槽位",
				Value: fmt.Sprintf("%d / %d", totalMapped, totalSlots),
				Sub:   fmt.Sprintf("纳管实例 %d 台 · 白名单 %d 条", len(states), totalWhitelist),
				Tone:  "info",
			},
			{
				Label: "公网入口",
				Value: fmt.Sprintf("%d 个地址", len(allPoolIPs)),
				Sub:   "默认入口 " + emptyFallback(cfg.NATPublicIP, "未配置"),
				Tone:  "info",
			},
			{
				Label: "域名审计",
				Value: auditMetricVal,
				Sub:   auditMetricSub,
				Tone:  auditMetricTone,
			},
		},
		Actions: []sdk.Button{
			{
				Label:  "检测全部网关",
				Action: "health_check_all",
				Style:  "primary",
				Values: map[string]string{"tab": emptyFallback(activeTab, "overview")},
			},
			{
				Label:  "域名审计扫描",
				Action: "audit_scan_now",
				Style:  "secondary",
			},
			{
				Label:  "全网对账扫描",
				Action: "reconcile_scan_all",
				Style:  "secondary",
			},
			{
				Label:  "刷新",
				Action: "refresh",
				Values: map[string]string{"tab": emptyFallback(activeTab, "overview")},
				Style:  "ghost",
			},
		},
	}

	if activeTab == "" {
		activeTab = "overview"
	}

	return &sdk.Response{
		Blocks: []sdk.Block{
			{Type: "hero", Hero: hero},
			{
				Type:      "tabs",
				ActiveTab: activeTab,
				Tabs: []sdk.TabSpec{
					{
						ID:     "overview",
						Label:  "概览与审计",
						Icon:   "CheckCircle",
						Blocks: buildAdminOverviewTab(cfg, gws, healthMap, nodes, unallowedURLs, auditAlerts, snap.Compliance, snap.AuditLogs),
					},
					{
						ID:     "dns_audit",
						Label:  "域名审计",
						Icon:   "Warning",
						Badge:  auditTabBadge,
						Blocks: buildAdminDNSAuditTab(cfg, auditCfg, auditState, auditAlerts),
					},
					{
						ID:     "gateways",
						Label:  "网关节点",
						Icon:   "Server",
						Badge:  strconv.Itoa(len(gws)),
						Blocks: buildAdminGatewaysTab(cfg, gws, healthMap, states, nodes, snap.NodesCached, snap.NodesUpdatedAt, unallowedURLs),
					},
					{
						ID:     "plans",
						Label:  "套餐配额",
						Icon:   "Grid",
						Badge:  strconv.Itoa(len(tiers) + len(cfg.StandardPlans) + len(cfg.ProPlans)),
						Blocks: buildAdminPlansTab(cfg, gws, tiers, pools, snap.Plans, snap.PlansErr, snap.PlansUpdatedAt),
					},
					{
						ID:     "ledger",
						Label:  "实例台账",
						Icon:   "List",
						Badge:  strconv.Itoa(totalSlots),
						Blocks: buildAdminLedgerTab(cfg, gws, states, searchQuery, snap.ReconcileReport),
					},
					{
						ID:     "pools",
						Label:  "公网地址池",
						Icon:   "Globe",
						Badge:  strconv.Itoa(len(allPoolIPs)),
						Blocks: buildAdminPoolsTab(cfg, gws, pools, usedByIP),
					},
				},
			},
		},
		Notice: notice,
		Audit:  audit,
	}
}

func buildAdminDNSAuditTab(cfg *Settings, auditCfg DNSAuditConfig, state DNSAuditRuntimeState, alerts []DNSAuditAlert) []sdk.Block {
	var blocks []sdk.Block

	openCnt := countOpenAuditAlerts(alerts)
	hasExternal := cfg != nil && strings.TrimSpace(cfg.AuditWebhookURL) != ""
	if len(auditCfg.Recipients) == 0 && !hasExternal {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "尚未配置告警接收渠道",
			Text:  "请点击下方绑定当前账号接收通知，或在插件设置填写外部推送地址，否则审计命中仅保留在后台列表中。",
		})
	}
	if state.LastError != "" {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "最近一次巡检存在节点异常",
			Text:  state.LastError,
		})
	}

	sourceLabel := "未开启"
	switch {
	case auditCfg.EnableDNS && auditCfg.EnableSNI:
		sourceLabel = "明文 DNS · HTTPS SNI"
	case auditCfg.EnableDNS:
		sourceLabel = "仅明文 DNS"
	case auditCfg.EnableSNI:
		sourceLabel = "仅 HTTPS SNI"
	}

	statusVal := "已停用"
	statusTone := "neutral"
	if auditCfg.Enabled {
		statusVal = fmt.Sprintf("启用 · 每 %d 秒", auditCfg.PollIntervalSec)
		statusTone = "success"
	}

	channelVal := fmt.Sprintf("站内 %d 人 · 外部%s", len(auditCfg.Recipients), boolText(hasExternal, "已启用", "未配置"))
	blocks = append(blocks, sdk.Block{
		Type:  "stats",
		Title: "域名审计运行状态",
		Items: []sdk.KV{
			{Label: "待处理告警", Value: fmt.Sprintf("%d 条", openCnt), Tone: boolText(openCnt > 0, "danger", "success")},
			{Label: "自动巡检", Value: statusVal, Tone: statusTone},
			{Label: "监控数据源", Value: sourceLabel, Tone: "info"},
			{Label: "通知渠道", Value: channelVal, Tone: boolText(len(auditCfg.Recipients) > 0 || hasExternal, "success", "warning")},
		},
	})

	if state.LastScanAt != "" || state.LastScanSummary != "" {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "最近巡检摘要 · " + emptyFallback(state.LastScanAt, "待执行"),
			Text:  emptyFallback(state.LastScanSummary, "系统后台每分钟自动巡检一次在线网关日志，也可手动点击立即扫描。"),
		})
	}

	tgPlaceholder := "未设置，留空不修改"
	if auditCfg.TelegramBotToken != "" {
		tgPlaceholder = "已保存 " + MaskToken(auditCfg.TelegramBotToken) + "，留空保持不变"
	}

	configModal := &sdk.ModalSpec{
		Title:       "域名审计与推送设置",
		Description: "配置需要监控的敏感关键词与后缀白名单，以及站内和外部机器人通知方式。",
		SubmitLabel: "保存配置",
		Fields: []sdk.FormField{
			{
				Key:      "enabled",
				Label:    "自动巡检总开关",
				Type:     "select",
				Value:    strconv.FormatBool(auditCfg.Enabled),
				Required: true,
				Options: []sdk.SelectOption{
					{Value: "true", Label: "开启后台自动巡检"},
					{Value: "false", Label: "暂停后台自动巡检"},
				},
			},
			{
				Key:      "enable_dns",
				Label:    "审计明文 DNS 查询",
				Type:     "select",
				Value:    strconv.FormatBool(auditCfg.EnableDNS),
				Required: true,
				Options: []sdk.SelectOption{
					{Value: "true", Label: "启用明文 DNS 审计"},
					{Value: "false", Label: "关闭明文 DNS 审计"},
				},
			},
			{
				Key:      "enable_sni",
				Label:    "审计 HTTPS SNI 域名",
				Type:     "select",
				Value:    strconv.FormatBool(auditCfg.EnableSNI),
				Required: true,
				Options: []sdk.SelectOption{
					{Value: "true", Label: "启用 HTTPS SNI 审计"},
					{Value: "false", Label: "关闭 HTTPS SNI 审计"},
				},
			},
			{
				Key:      "poll_interval_sec",
				Label:    "自动巡检间隔秒数",
				Type:     "number",
				Value:    strconv.Itoa(auditCfg.PollIntervalSec),
				Required: true,
				Help:     "支持 30 至 3600 秒，默认 60 秒",
			},
			{
				Key:      "cooldown_min",
				Label:    "重复告警冷却分钟",
				Type:     "number",
				Value:    strconv.Itoa(auditCfg.CooldownMin),
				Required: true,
				Help:     "同一实例同一规则在该窗口内仅推送一次",
			},
			{
				Key:   "rules",
				Label: "审计关键词或域名规则",
				Type:  "textarea",
				Value: strings.Join(auditCfg.Rules, "\n"),
				Help:  "每行或英文逗号分隔；不含点号按子串匹配，含点号按域名后缀匹配",
			},
			{
				Key:   "ignore_domains",
				Label: "忽略域名白名单",
				Type:  "textarea",
				Value: strings.Join(auditCfg.IgnoreDomains, "\n"),
				Help:  "命中忽略列表的域名及子域名不会生成告警",
			},
			{
				Key:      "notify_inbox",
				Label:    "站内通知中心推送",
				Type:     "select",
				Value:    strconv.FormatBool(auditCfg.NotifyInbox),
				Required: true,
				Options: []sdk.SelectOption{
					{Value: "true", Label: "启用 · 自动扇出站内信、邮箱及已绑定的 Telegram"},
					{Value: "false", Label: "关闭站内通知中心推送"},
				},
			},
			{
				Key:         "telegram_bot_token",
				Label:       "外部 Telegram Bot 令牌",
				Type:        "password",
				Value:       "",
				Placeholder: tgPlaceholder,
				Help:        "仅当插件设置外部推送地址填写 api.telegram.org 基础域名时使用",
			},
			{
				Key:   "telegram_chat_id",
				Label: "外部 Telegram 会话编号",
				Type:  "text",
				Value: auditCfg.TelegramChatID,
				Help:  "目标群组或频道的 Chat ID",
			},
			{
				Key:   "clear_tg_token",
				Label: "清除已保存的外部机器人令牌",
				Type:  "bool",
				Value: "false",
			},
		},
	}

	addRecModal := &sdk.ModalSpec{
		Title:       "添加站内通知管理员",
		Description: "填写计费平台管理员账号 UUID 后，审计告警将同步推送至其站内信、邮箱与已绑定 Telegram。",
		SubmitLabel: "添加接收人",
		Fields: []sdk.FormField{
			{Key: "user_id", Label: "管理员用户 UUID", Type: "text", Required: true, Placeholder: "例如 00000000-0000-0000-0000-000000000000"},
			{Key: "email", Label: "管理员邮箱备注", Type: "text", Placeholder: "可选，用于台账展示"},
		},
	}

	var menuBtns []sdk.Button
	menuBtns = append(menuBtns, sdk.Button{
		Label:  "添加其他接收人",
		Action: "audit_recipient_add",
		Modal:  addRecModal,
	})
	if openCnt > 0 {
		menuBtns = append(menuBtns, sdk.Button{
			Label:   "全部标记已处理",
			Action:  "audit_ack_all",
			Confirm: fmt.Sprintf("确认将当前全部 %d 条待处理告警标记为已处理？", openCnt),
		})
	}
	if len(alerts) > openCnt {
		menuBtns = append(menuBtns, sdk.Button{
			Label:   "清理已处理记录",
			Action:  "audit_clear_acked",
			Style:   "danger",
			Confirm: "确认清理所有已处理的审计历史记录？",
		})
	}

	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Buttons: []sdk.Button{
			{Label: "立即扫描", Action: "audit_scan_now", Style: "primary"},
			{Label: "绑定当前账号接收通知", Action: "audit_bind_self", Style: "secondary"},
			{Label: "发送测试通知", Action: "audit_test_notify", Style: "secondary"},
			{Label: "规则与推送设置", Action: "audit_config_save", Style: "secondary", Modal: configModal},
			{Label: "更多操作", Action: "audit_ops_menu", Style: "ghost", Menu: menuBtns},
		},
	})

	if len(alerts) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "success",
			Title: "暂无敏感域名访问告警",
			Text:  "当前所有网关巡检均未命中敏感域名规则。新产生的明文 DNS 与 HTTPS SNI 告警将自动归属到具体服务器并显示在此处。",
		})
	} else {
		rows := make([]sdk.Row, 0, len(alerts))
		for _, a := range alerts {
			srvText := emptyFallback(a.Hostname, "未纳管主机")
			if a.VMID > 0 {
				srvText = fmt.Sprintf("%s · VM%d", srvText, a.VMID)
			}
			srvSub := emptyFallback(a.NodeName, "未匹配实例")
			if a.UserEmail != "" {
				if a.NodeName != "" {
					srvSub = a.NodeName + " · " + a.UserEmail
				} else {
					srvSub = a.UserEmail
				}
			}
			srvLink := ""
			if a.ServiceID != "" {
				srvLink = "/admin/services?open=" + a.ServiceID
			}

			srcKind := "明文 DNS"
			if a.Source == "sni" {
				srcKind = "HTTPS SNI"
			}
			actLabel := "放行"
			domTone := "danger"
			if a.Action == "block" || a.Action == "blocked" {
				actLabel = "已拦截"
				domTone = "warning"
			}

			statusText := "待处理"
			statusTone := "danger"
			statusSub := fmt.Sprintf("首次 %s", a.FirstSeen)
			if a.Acknowledged {
				statusText = "已处理"
				statusTone = "success"
				statusSub = fmt.Sprintf("%s · %s", emptyFallback(a.AckedBy, "管理员"), a.AckedAt)
				domTone = "neutral"
			}

			var rowBtns []sdk.Button
			if !a.Acknowledged {
				rowBtns = append(rowBtns, sdk.Button{
					Label:  "标记已处理",
					Action: "audit_ack_one",
					Style:  "primary",
					Values: map[string]string{"alert_id": a.ID},
				})
			}
			rowBtns = append(rowBtns, sdk.Button{
				Label:   "忽略域名",
				Action:  "audit_ignore_domain",
				Style:   "ghost",
				Confirm: fmt.Sprintf("确认将 %s 加入忽略白名单并消除同类告警？", a.Domain),
				Values:  map[string]string{"alert_id": a.ID},
			})

			rows = append(rows, sdk.Row{
				Cells: []sdk.Cell{
					{Text: a.LastSeen, Mono: true, Sub: emptyFallback(a.GatewayName, a.GatewayID)},
					{Text: srvText, Sub: srvSub, Link: srvLink},
					{Text: a.SrcIP, Mono: true, Sub: srcKind},
					{Text: a.Domain, Mono: true, Tone: domTone, Sub: fmt.Sprintf("规则 %s · %s · 命中 %d 次", a.MatchedRule, actLabel, a.Hits)},
					{Text: statusText, Tone: statusTone, Sub: statusSub},
				},
				Buttons: rowBtns,
			})
		}
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   fmt.Sprintf("域名审计告警清单 · 共 %d 条", len(alerts)),
			Columns: []string{"发现时间", "归属服务器", "源地址与来源", "命中域名与规则", "状态与动作"},
			Rows:    rows,
		})
	}

	if len(auditCfg.Recipients) > 0 {
		recRows := make([]sdk.Row, 0, len(auditCfg.Recipients))
		for _, rec := range auditCfg.Recipients {
			recRows = append(recRows, sdk.Row{
				Cells: []sdk.Cell{
					{Text: emptyFallback(rec.Email, "未填写邮箱备注")},
					{Text: rec.UserID, Mono: true},
					{Text: emptyFallback(rec.AddedAt, "-"), Mono: true},
				},
				Buttons: []sdk.Button{{
					Label:   "移除",
					Action:  "audit_recipient_remove",
					Style:   "danger",
					Confirm: "确认移除该告警接收管理员？",
					Values:  map[string]string{"user_id": rec.UserID},
				}},
			})
		}
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   "站内通知接收管理员",
			Columns: []string{"管理员邮箱", "用户标识", "绑定时间"},
			Rows:    recRows,
		})
	}

	return blocks
}

func buildAdminOverviewTab(cfg *Settings, gws []FortiGateway, healthMap map[string]*FortiHealthSnapshot, nodes []sdk.Node, unallowedURLs []string, auditAlerts []DNSAuditAlert, cc ComplianceConfig, audits []AuditLogItem) []sdk.Block {
	var blocks []sdk.Block
	if openCnt := countOpenAuditAlerts(auditAlerts); openCnt > 0 {
		latest := auditAlerts[0]
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "danger",
			Title: fmt.Sprintf("检测到 %d 条待处理敏感域名审计告警", openCnt),
			Text:  fmt.Sprintf("最新命中：%s · 源地址 %s 访问 %s · 请切换至域名审计页签核查并处置。", emptyFallback(latest.Hostname, "未纳管主机"), latest.SrcIP, latest.Domain),
		})
	}
	if len(unallowedURLs) > 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "扩展网关地址待加入系统白名单",
			Text:  "请切换至网关节点页签复制以下地址列表并填入插件设置中的扩展网关地址白名单：" + strings.Join(unallowedURLs, ", "),
		})
	} else if cfg.ReadyForAPI() != nil && len(gws) == 1 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "网关配置尚未完成",
			Text:  "请先在插件设置中填写主网关管理地址、接口访问令牌、默认公网入口地址及信任根证书。",
		})
	}

	nodeNames := map[string]string{}
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}

	clusterRows := make([]sdk.Row, 0, len(gws))
	for _, gw := range gws {
		snap := healthMap[gw.ID]
		statusText, statusTone := "待检测", "neutral"
		vipSub := fmt.Sprintf("端口范围 %d-%d", gw.PortMin, gw.PortMax)
		if !gw.Enabled {
			statusText, statusTone = "已停用", "neutral"
		} else if snap != nil {
			if snap.OK {
				statusText = "在线 · " + emptyFallback(snap.Hostname, "已连接")
				statusTone = "success"
				vipSub = fmt.Sprintf("托管规则 %d 条", snap.ManagedVIPs)
			} else {
				statusText = "异常"
				vipSub = emptyFallback(snap.Error, "连接失败")
				if len([]rune(vipSub)) > 48 {
					vipSub = string([]rune(vipSub)[:48]) + "…"
				}
				statusTone = "danger"
			}
		} else if err := gw.ReadyForAPI(); err != nil {
			statusText, statusTone = "待配置", "warning"
		}

		clusterRows = append(clusterRows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: gw.Name, Sub: formatGatewayBindingSummary(&gw, nodeNames)},
				{Text: emptyFallback(gw.URL, "未配置"), Mono: true, Sub: "令牌 " + MaskToken(gw.Token)},
				{Text: emptyFallback(gw.NATPublicIP, "未配置"), Mono: true, Sub: emptyFallback(gw.InternalCIDR, "自动匹配内网")},
				{Text: statusText, Tone: statusTone, Sub: vipSub},
			},
			Buttons: []sdk.Button{
				{
					Label:  "检测连通",
					Action: "health_check_gw",
					Style:  "secondary",
					Values: map[string]string{"gw_id": gw.ID, "tab": "overview"},
				},
			},
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   "网关运行状态",
		Columns: []string{"网关与绑定", "管理地址", "公网入口与网段", "状态"},
		Rows:    clusterRows,
	})

	compText := fmt.Sprintf("合规使用承诺：%s · %s", complianceModeLabel(cc), cc.Title)
	if cc.UpdatedAt != "" {
		compText += " · 更新于 " + cc.UpdatedAt
	}
	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Text: compText,
		Buttons: []sdk.Button{
			{
				Label:  "配置合规协议",
				Action: "compliance_save",
				Style:  "secondary",
				Modal: &sdk.ModalSpec{
					Title:       "配置端口映射合规使用承诺",
					Description: "客户在用户侧添加或修改端口映射时，系统将展示以下承诺书并要求勾选确认。",
					SubmitLabel: "保存合规协议",
					Fields: []sdk.FormField{
						{
							Key:      "require_mode",
							Label:    "签署触发策略",
							Type:     "select",
							Value:    cc.RequireMode,
							Required: true,
							Options: []sdk.SelectOption{
								{Value: complianceModeEveryBind, Label: "每次新增或修改均需签署"},
								{Value: complianceModeFirstPerService, Label: "每实例首次配置签署，协议变更后重签"},
								{Value: complianceModeOff, Label: "停用合规承诺弹窗"},
							},
						},
						{
							Key:         "title",
							Label:       "承诺书标题",
							Type:        "text",
							Value:       cc.Title,
							Required:    true,
							Placeholder: "例如：端口映射合规使用承诺书",
						},
						{
							Key:         "content",
							Label:       "合规承诺正文",
							Type:        "textarea",
							Value:       cc.Content,
							Required:    true,
							Placeholder: "请输入禁止违法用途与安全责任条款",
						},
						{
							Key:         "checkbox_label",
							Label:       "确认栏标题",
							Type:        "text",
							Value:       cc.CheckboxLabel,
							Required:    true,
							Placeholder: "例如：合规承诺确认",
						},
					},
				},
			},
		},
	})

	if len(audits) > 0 {
		limit := len(audits)
		if limit > 25 {
			limit = 25
		}
		rows := make([]sdk.Row, 0, limit)
		for _, a := range audits[:limit] {
			target := emptyFallback(a.Hostname, emptyFallback(a.ServiceID, "全局"))
			gwLabel := emptyFallback(a.GatewayName, "默认网关")
			rows = append(rows, sdk.Row{
				Cells: []sdk.Cell{
					{Text: a.Time, Mono: true},
					{Text: target, Mono: true, Sub: gwLabel + " · " + a.Actor},
					{Text: a.Action, Tone: emptyFallback(a.Tone, "info")},
					{Text: a.Detail},
				},
			})
		}
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   "近期操作审计",
			Columns: []string{"时间", "目标与网关", "动作", "详情"},
			Rows:    rows,
		})
	} else {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "暂无操作审计记录",
			Text:  "系统执行端口分配、规则更新或回收操作时，详细流水将自动记录于此。",
		})
	}
	return blocks
}

func buildAdminGatewaysTab(cfg *Settings, gws []FortiGateway, healthMap map[string]*FortiHealthSnapshot, states []*ServiceNATState, nodes []sdk.Node, nodesCached bool, nodesUpdatedAt string, unallowedURLs []string) []sdk.Block {
	var blocks []sdk.Block

	if !nodesCached {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "计算节点缓存尚未完成首次预热",
			Text:  "为消除页面加载阻塞，计算节点列表改由后台定时同步；如需立即绑定指定节点，请点击下方同步计算节点按钮。",
		})
	}

	if len(unallowedURLs) > 0 {
		copyVal := MissingExtraURLCSV(cfg, gws)
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: fmt.Sprintf("宿主安全白名单待同步，共 %d 项", len(unallowedURLs)),
			Text:  "宿主仅允许访问插件设置中明确登记的地址，请复制下方内容并粘贴保存至设置中的扩展网关地址白名单：\n" + copyVal,
		})
		blocks = append(blocks, sdk.Block{
			Type: "actions",
			Buttons: []sdk.Button{
				{
					Label:     "复制扩展网关白名单",
					Action:    "copy",
					CopyValue: copyVal,
					Style:     "primary",
				},
			},
		})
	}

	nodeOpts := make([]sdk.SelectOption, 0, len(nodes))
	nodeNames := map[string]string{}
	for _, n := range nodes {
		lbl := n.Name
		if n.Location != "" {
			lbl += " · " + n.Location
		}
		nodeOpts = append(nodeOpts, sdk.SelectOption{Value: n.ID, Label: lbl})
		nodeNames[n.ID] = n.Name
	}

	nodeActionText := "计算节点清单由后台定期缓存"
	if nodesUpdatedAt != "" {
		nodeActionText = "计算节点最近同步：" + nodesUpdatedAt
	}
	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Text: nodeActionText,
		Buttons: []sdk.Button{
			{
				Label:  "新增网关节点",
				Action: "gw_save",
				Style:  "primary",
				Modal:  buildGatewayEditModal(nil, nodeOpts),
			},
			{
				Label:  "检测全部网关",
				Action: "health_check_all",
				Style:  "secondary",
				Values: map[string]string{"tab": "gateways"},
			},
			{
				Label:  "同步计算节点",
				Action: "sync_nodes",
				Style:  "secondary",
			},
		},
	})

	svcCountByGw := map[string]int{}
	for _, st := range states {
		gid := emptyFallback(st.GatewayID, "default")
		svcCountByGw[gid]++
	}
	allowedHosts := ExtractAllowedURLHosts(cfg)

	rows := make([]sdk.Row, 0, len(gws))
	for i := range gws {
		gw := gws[i]
		subName := emptyFallback(gw.Region, "扩展节点")
		if gw.IsDefault {
			subName = emptyFallback(gw.Region, "默认主网关")
		}

		hostStatus := "已放行"
		hostTone := "success"
		if h := gw.Hostname(); h == "" {
			hostStatus = "地址未配置"
			hostTone = "warning"
		} else if !allowedHosts[h] {
			hostStatus = "待加入设置白名单"
			hostTone = "warning"
		}
		if !gw.Enabled {
			hostStatus = "已停用"
			hostTone = "neutral"
		} else if snap := healthMap[gw.ID]; snap != nil {
			if snap.OK {
				hostStatus += " · 在线"
			} else {
				hostStatus += " · 异常"
				hostTone = "danger"
			}
		}

		var btns []sdk.Button
		if gw.IsDefault {
			btns = append(btns,
				sdk.Button{
					Label:  "编辑参数",
					Action: "gw_default_meta",
					Style:  "primary",
					Modal:  buildDefaultMetaModal(&gw, nodeOpts),
				},
				sdk.Button{
					Label:  "检测连通",
					Action: "health_check_gw",
					Style:  "secondary",
					Values: map[string]string{"gw_id": gw.ID, "tab": "gateways"},
				},
			)
		} else {
			btns = append(btns,
				sdk.Button{
					Label:  "编辑",
					Action: "gw_save",
					Style:  "primary",
					Values: map[string]string{"gw_id": gw.ID},
					Modal:  buildGatewayEditModal(&gw, nodeOpts),
				},
				sdk.Button{
					Label:  "检测",
					Action: "health_check_gw",
					Style:  "secondary",
					Values: map[string]string{"gw_id": gw.ID, "tab": "gateways"},
				},
				sdk.Button{
					Label:        "删除",
					Action:       "gw_delete",
					Style:        "danger",
					ConfirmInput: "DELETE",
					Values:       map[string]string{"gw_id": gw.ID},
				},
			)
		}

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: gw.Name, Sub: fmt.Sprintf("%s · 纳管 %d 台", subName, svcCountByGw[gw.ID])},
				{Text: emptyFallback(gw.URL, "未配置"), Mono: true, Sub: "令牌 " + MaskToken(gw.Token)},
				{Text: fmt.Sprintf("%s · %d-%d", gw.NATPublicIP, gw.PortMin, gw.PortMax), Mono: true, Sub: formatGatewayBindingSummary(&gw, nodeNames)},
				{Text: hostStatus, Tone: hostTone},
			},
			Buttons: btns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   "多区域网关清单",
		Columns: []string{"网关名称", "管理地址与令牌", "入口端口与节点绑定", "状态"},
		Rows:    rows,
	})
	return blocks
}

func buildGatewayEditModal(gw *FortiGateway, nodeOpts []sdk.SelectOption) *sdk.ModalSpec {
	isEdit := gw != nil
	title := "新增网关节点"
	desc := "配置独立区域的网关地址、接口访问令牌、公网入口、端口范围及节点绑定。"
	if isEdit {
		title = "编辑网关节点 · " + gw.Name
		desc = "修改网关参数与节点绑定；访问令牌留空则保持原有密钥不变。"
	}
	val := func(s, def string) string {
		if gw == nil || strings.TrimSpace(s) == "" {
			return def
		}
		return s
	}
	portRangeVal := "10000-65535"
	policyVal := "20"
	enabledVal := "true"
	nodeVal := ""
	locVal := ""
	reservedVal := "22,80,443,3389,8006,8443,8964"
	if gw != nil {
		portRangeVal = fmt.Sprintf("%d-%d", gw.PortMin, gw.PortMax)
		policyVal = strconv.Itoa(gw.InboundPolicyID)
		enabledVal = strconv.FormatBool(gw.Enabled)
		nodeVal = strings.Join(gw.NodeIDs, ",")
		locVal = strings.Join(gw.Locations, ",")
		reservedVal = gw.ReservedPortsRaw
	}

	nodeField := sdk.FormField{
		Key:     "node_ids",
		Label:   "绑定计算节点",
		Type:    "multiselect",
		Value:   nodeVal,
		Options: nodeOpts,
		Help:    "所选计算节点上的实例将自动调度至本网关",
	}
	if len(nodeOpts) == 0 {
		nodeField.Type = "tags"
		nodeField.Options = nil
		nodeField.Placeholder = "输入节点 ID 后按回车确认"
	}

	fields := []sdk.FormField{
		{Key: "name", Label: "网关名称", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.Name
			}
			return ""
		}(), ""), Placeholder: "例如 香港区域网关", Required: true},
		{Key: "region", Label: "区域标签", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.Region
			}
			return ""
		}(), ""), Placeholder: "例如 中国香港"},
		{Key: "url", Label: "网关管理地址", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.URL
			}
			return ""
		}(), ""), Placeholder: "https://103.10.20.30", Required: true, Help: "保存后请将该地址同步添加到插件设置中的扩展网关地址白名单"},
		{Key: "token", Label: "接口访问令牌", Type: "password", Value: "", Placeholder: func() string {
			if isEdit {
				return "留空则保留当前已保存令牌"
			}
			return "填写网关 REST API Token"
		}(), Required: !isEdit},
		{Key: "ca_pem", Label: "信任根证书 PEM", Type: "textarea", Value: "", Placeholder: "使用自签名证书时填写 CA 根证书 PEM，编辑留空则沿用原配置"},
		{Key: "nat_public_ip", Label: "公网入口地址", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.NATPublicIP
			}
			return ""
		}(), ""), Placeholder: "例如 103.10.20.31", Required: true},
		{Key: "internal_cidr", Label: "实例内网网段", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.InternalCIDR
			}
			return ""
		}(), ""), Placeholder: "例如 100.64.200.0/22，留空则沿用全局网段"},
		{Key: "ext_interface", Label: "外网接口名称", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.ExtInterface
			}
			return "port1"
		}(), "port1"), Required: true},
		{Key: "vipgrp_prefix", Label: "地址组名称前缀", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.VIPGrpPrefix
			}
			return ""
		}(), ""), Placeholder: "留空自动根据公网地址末段生成"},
		{Key: "inbound_policy_id", Label: "入站放行策略 ID", Type: "number", Value: policyVal, Required: true},
		{Key: "port_range", Label: "随机端口池范围", Type: "text", Value: portRangeVal, Required: true},
		{Key: "reserved_ports", Label: "系统保留端口", Type: "text", Value: reservedVal},
		nodeField,
		{Key: "locations", Label: "节点地域关键词", Type: "tags", Value: locVal, Placeholder: "例如 香港,HK，按回车确认", Help: "未显式指定节点时按节点地域或名称关键词自动匹配"},
		{Key: "enabled", Label: "启用该网关", Type: "bool", Value: enabledVal},
		{Key: "note", Label: "备注", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.Note
			}
			return ""
		}(), "")},
	}

	return &sdk.ModalSpec{
		Title:       title,
		Description: desc,
		SubmitLabel: "保存配置",
		Fields:      fields,
	}
}

func buildDefaultMetaModal(gw *FortiGateway, nodeOpts []sdk.SelectOption) *sdk.ModalSpec {
	nodeField := sdk.FormField{
		Key:     "node_ids",
		Label:   "绑定计算节点",
		Type:    "multiselect",
		Value:   strings.Join(gw.NodeIDs, ","),
		Options: nodeOpts,
		Help:    "留空时作为全局默认网关，承接未绑定至其余网关的所有节点",
	}
	if len(nodeOpts) == 0 {
		nodeField.Type = "tags"
		nodeField.Options = nil
	}
	return &sdk.ModalSpec{
		Title:       "编辑默认网关绑定与高级参数",
		Description: "默认网关的连接地址、访问令牌与默认公网入口由插件设置托管，此处可调整名称、节点绑定及底层网关参数。",
		SubmitLabel: "保存配置",
		Fields: []sdk.FormField{
			{Key: "name", Label: "显示名称", Type: "text", Value: gw.Name, Placeholder: "例如 主节点网关"},
			{Key: "region", Label: "区域标签", Type: "text", Value: gw.Region, Placeholder: "例如 华北节点"},
			nodeField,
			{Key: "locations", Label: "节点地域关键词", Type: "tags", Value: strings.Join(gw.Locations, ","), Placeholder: "输入地域关键词后按回车"},
			{Key: "vdom", Label: "VDOM 名称", Type: "text", Value: gw.EffectiveVDOM()},
			{Key: "ext_interface", Label: "外网接口名称", Type: "text", Value: gw.EffectiveExtInterface()},
			{Key: "vipgrp_prefix", Label: "地址组名称前缀", Type: "text", Value: gw.EffectiveVIPGrpPrefix()},
			{Key: "inbound_policy_id", Label: "入站策略 ID", Type: "number", Value: strconv.Itoa(gw.EffectivePolicyID())},
			{Key: "port_range", Label: "随机端口池范围", Type: "text", Value: fmt.Sprintf("%d-%d", gw.PortMin, gw.PortMax)},
			{Key: "reserved_ports", Label: "系统保留端口", Type: "text", Value: gw.ReservedPortsRaw},
			{Key: "enabled", Label: "启用该网关", Type: "bool", Value: strconv.FormatBool(gw.Enabled)},
			{Key: "note", Label: "备注", Type: "text", Value: gw.Note},
		},
	}
}

func formatGatewayBindingSummary(gw *FortiGateway, nodeNames map[string]string) string {
	var parts []string
	if len(gw.NodeIDs) > 0 {
		names := make([]string, 0, len(gw.NodeIDs))
		for _, id := range gw.NodeIDs {
			if n, ok := nodeNames[id]; ok && n != "" {
				names = append(names, n)
			} else {
				names = append(names, id)
			}
		}
		parts = append(parts, "节点 "+strings.Join(names, ", "))
	}
	if len(gw.Locations) > 0 {
		parts = append(parts, "地域 "+strings.Join(gw.Locations, ", "))
	}
	if len(parts) == 0 {
		if gw.IsDefault {
			return "全局默认匹配"
		}
		return "仅按套餐或实例指定"
	}
	return strings.Join(parts, " · ")
}

func buildAdminPlansTab(cfg *Settings, gws []FortiGateway, tiers map[string]PlanTierRule, pools []PublicIPPool, plans []sdk.Plan, plansErr error, plansUpdatedAt string) []sdk.Block {
	var blocks []sdk.Block

	planActionText := fmt.Sprintf("未单独配置的套餐当前按默认档位 %d 端口、%d 白名单分配。", cfg.DefaultPortQuota, cfg.DefaultWhitelistQuota)
	if plansUpdatedAt != "" {
		planActionText = fmt.Sprintf("未单独配置的套餐按默认 %d 端口、%d 白名单分配 · 套餐同步于 %s", cfg.DefaultPortQuota, cfg.DefaultWhitelistQuota, plansUpdatedAt)
	}
	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Text: planActionText,
		Buttons: []sdk.Button{
			{
				Label:  "设置默认配额",
				Action: "default_quota_set",
				Style:  "secondary",
				Modal: &sdk.ModalSpec{
					Title:       "设置未匹配套餐默认配额",
					Description: "端口数设为 0 表示未显式配置的套餐默认不开启 NAT 映射服务。",
					SubmitLabel: "保存默认配额",
					Fields: []sdk.FormField{
						{Key: "port_quota", Label: "默认固定端口数", Type: "number", Value: strconv.Itoa(cfg.DefaultPortQuota), Required: true},
						{Key: "whitelist_quota", Label: "默认白名单数量上限", Type: "number", Value: strconv.Itoa(cfg.DefaultWhitelistQuota), Required: true},
					},
				},
			},
			{
				Label:  "同步套餐目录",
				Action: "sync_plans",
				Style:  "secondary",
			},
		},
	})

	if plansErr != nil {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "读取套餐目录失败",
			Text:  plansErr.Error(),
		})
		return blocks
	}
	if len(plans) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "当前系统中暂无可用套餐",
			Text:  "请先在计费系统内创建产品套餐后，再来此配置各套餐端口与白名单配额。",
		})
		return blocks
	}

	gwMap := map[string]FortiGateway{}
	gwOpts := []sdk.SelectOption{{Value: "", Label: "自动按计算节点与地域匹配"}}
	for _, g := range gws {
		gwMap[g.ID] = g
		gwOpts = append(gwOpts, sdk.SelectOption{Value: g.ID, Label: g.Name + " · " + g.NATPublicIP})
	}

	poolOpts := make([]sdk.SelectOption, 0, len(pools)+len(gws)+1)
	poolOpts = append(poolOpts, sdk.SelectOption{Value: "", Label: "跟随网关默认入口"})
	seenIP := map[string]bool{}
	for _, g := range gws {
		if g.NATPublicIP != "" && !seenIP[g.NATPublicIP] {
			seenIP[g.NATPublicIP] = true
			poolOpts = append(poolOpts, sdk.SelectOption{Value: g.NATPublicIP, Label: g.NATPublicIP + " · " + g.Name})
		}
	}
	for _, p := range pools {
		if !seenIP[p.IP] {
			seenIP[p.IP] = true
			gwName := p.GatewayID
			if g, ok := gwMap[emptyFallback(p.GatewayID, "default")]; ok {
				gwName = g.Name
			}
			poolOpts = append(poolOpts, sdk.SelectOption{Value: p.IP, Label: p.IP + " · " + gwName})
		}
	}

	rows := make([]sdk.Row, 0, len(plans))
	for _, p := range plans {
		effLabel := fmt.Sprintf("默认 · %d 端口 / %d 白名单", cfg.DefaultPortQuota, cfg.DefaultWhitelistQuota)
		effSource := "全局默认"
		effTone := "neutral"
		if cfg.DefaultPortQuota == 0 {
			effLabel = "未开启"
		}
		effPubIP := "按节点自动"
		curGw := ""
		curPorts := cfg.DefaultPortQuota
		curWL := cfg.DefaultWhitelistQuota
		hasRule := false

		if r, ok := tiers[p.ID]; ok {
			hasRule = true
			curPorts, curWL = r.PortQuota, r.WhitelistQuota
			curGw = r.GatewayID
			effSource = "工作台覆盖"
			if r.PortQuota <= 0 {
				effLabel = "已禁用"
				effTone = "danger"
			} else {
				effLabel = emptyFallback(r.Label, fmt.Sprintf("%d 端口 / %d 白名单", r.PortQuota, r.WhitelistQuota))
				effTone = "success"
			}
			if r.GatewayID != "" {
				if g, ok := gwMap[r.GatewayID]; ok {
					effPubIP = g.Name + " · " + emptyFallback(r.PublicIP, g.NATPublicIP)
				}
			} else if r.PublicIP != "" {
				effPubIP = r.PublicIP
			}
		} else if cfg.ProPlans[p.ID] {
			curPorts, curWL = 10, 5
			effLabel = "高阶 · 10 端口 / 5 白名单"
			effSource = "插件设置高阶档"
			effTone = "success"
		} else if cfg.StandardPlans[p.ID] {
			curPorts, curWL = 5, 3
			effLabel = "基础 · 5 端口 / 3 白名单"
			effSource = "插件设置基础档"
			effTone = "info"
		}

		subSpec := fmt.Sprintf("%d 核 %gG · %s", p.CPUCores, float64(p.MemoryMB)/1024.0, emptyFallback(p.Location, p.GroupName))
		customTierDep := &sdk.FieldDependency{Field: "tier_preset", Equals: "custom"}
		planBtns := []sdk.Button{
			{
				Label:  "配置配额",
				Action: "plan_set",
				Style:  "secondary",
				Values: map[string]string{"plan_id": p.ID, "plan_name": p.Name},
				Modal: &sdk.ModalSpec{
					Title:       "配置套餐配额 · " + p.Name,
					Description: "支持一键切换标准档位或自定义固定端口数，设为 0 则关闭 NAT 映射能力。",
					SubmitLabel: "保存配置",
					Fields: []sdk.FormField{
						{
							Key:      "tier_preset",
							Label:    "配额档位",
							Type:     "select",
							Value:    "custom",
							Required: true,
							Options: []sdk.SelectOption{
								{Value: "custom", Label: "自定义端口与白名单"},
								{Value: "standard", Label: "基础档 · 5 端口 3 白名单"},
								{Value: "pro", Label: "高阶档 · 10 端口 5 白名单"},
								{Value: "disable", Label: "禁用该套餐端口映射"},
							},
						},
						{Key: "ports", Label: "固定分配公网端口数", Type: "number", Value: strconv.Itoa(curPorts), Required: true, DependsOn: customTierDep},
						{Key: "wl", Label: "源 IP 白名单上限", Type: "number", Value: strconv.Itoa(curWL), Required: true, DependsOn: customTierDep},
						{Key: "gateway_id", Label: "指定网关节点", Type: "select", Value: curGw, Options: gwOpts},
						{Key: "public_ip", Label: "指定公网入口地址", Type: "select", Value: "", Options: poolOpts},
						{Key: "label", Label: "档位展示名称", Type: "text", Placeholder: "例如 旗舰独享档"},
					},
				},
			},
		}
		if hasRule {
			planBtns = append(planBtns, sdk.Button{
				Label:   "重置",
				Action:  "plan_clear",
				Style:   "ghost",
				Confirm: fmt.Sprintf("确认清除套餐 %s 的自定义配额并恢复继承默认规则？", p.Name),
				Values:  map[string]string{"plan_id": p.ID},
			})
		}

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: p.Name, Sub: subSpec},
				{Text: effLabel, Tone: effTone},
				{Text: effSource},
				{Text: effPubIP, Mono: true},
			},
			Buttons: planBtns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   "产品套餐配额矩阵",
		Columns: []string{"套餐名称", "生效配额", "配置来源", "入口路由"},
		Rows:    rows,
	})
	return blocks
}

func buildAdminLedgerTab(cfg *Settings, gws []FortiGateway, states []*ServiceNATState, searchQuery string, rep *ReconcileReport) []sdk.Block {
	var blocks []sdk.Block

	gwNames := map[string]string{}
	for _, g := range gws {
		gwNames[g.ID] = g.Name
	}

	blocks = append(blocks, sdk.Block{
		Type: "form",
		Fields: []sdk.FormField{
			{
				Key:         "query",
				Label:       "筛选条件",
				Type:        "text",
				Value:       searchQuery,
				Placeholder: "搜索主机名、客户邮箱、网关名称、地址或端口号",
			},
		},
		Submit: &sdk.Button{
			Label:  "筛选",
			Action: "ledger_search",
			Style:  "secondary",
		},
	})

	q := strings.ToLower(strings.TrimSpace(searchQuery))
	var rows []sdk.Row
	for _, st := range states {
		if q != "" && !matchesServiceQuery(st, q) {
			continue
		}
		var slotSummary []string
		for _, s := range st.Slots {
			if s.Mapped {
				slotSummary = append(slotSummary, fmt.Sprintf("%s %d→%d", ProtocolLabel(s.Protocol), s.ExtPort, s.IntPort))
			} else {
				slotSummary = append(slotSummary, fmt.Sprintf("%d 未配置", s.ExtPort))
			}
		}
		if len(slotSummary) == 0 {
			slotSummary = []string{"无分配槽位"}
		}
		statusLabel, statusTone := "正常", "success"
		if st.Suspended {
			statusLabel, statusTone = "已暂停", "warning"
		} else if st.SyncError != "" {
			statusLabel, statusTone = "同步异常", "danger"
		}

		gwLabel := emptyFallback(st.GatewayName, gwNames[emptyFallback(st.GatewayID, "default")])
		if gwLabel == "" {
			gwLabel = "默认网关"
		}

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{
					Text: emptyFallback(st.Hostname, st.ServiceID),
					Sub:  st.UserEmail,
					Link: "/admin/services?open=" + st.ServiceID,
				},
				{Text: gwLabel, Sub: emptyFallback(st.PublicIP, "-") + " → " + emptyFallback(st.InternalIP, "-")},
				{Text: fmt.Sprintf("%d / %d 已映射 · 白名单 %d", st.MappedCount(), len(st.Slots), len(st.Whitelist)), Sub: strings.Join(slotSummary, "，")},
				{Text: statusLabel, Tone: statusTone},
			},
			Buttons: []sdk.Button{
				{
					Label:  "同步",
					Action: "svc_sync_admin",
					Style:  "secondary",
					Values: map[string]string{"service_id": st.ServiceID},
				},
				{
					Label:        "清空",
					Action:       "svc_purge_admin",
					Style:        "danger",
					ConfirmInput: "PURGE",
					Values:       map[string]string{"service_id": st.ServiceID},
				},
			},
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   fmt.Sprintf("已分配实例台账 · 共 %d 台", len(rows)),
		Columns: []string{"实例与客户", "网关与地址", "端口与白名单", "状态"},
		Rows:    rows,
	})

	if rep != nil {
		repTone := "success"
		if len(rep.OrphanVIPs) > 0 || len(rep.MissingVIPs) > 0 || len(rep.Warnings) > 0 {
			repTone = "warning"
		}
		summary := fmt.Sprintf("扫描 %d 台网关 · 一致规则 %d 条 · 游离规则 %d 条 · 缺失规则 %d 条", rep.GatewayCount, rep.MatchedCount, len(rep.OrphanVIPs), len(rep.MissingVIPs))
		if len(rep.Warnings) > 0 {
			summary += "\n告警：" + strings.Join(rep.Warnings, "；")
		}
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  repTone,
			Title: "对账扫描报告 · " + rep.ScannedAt,
			Text:  summary,
		})
		if len(rep.OrphanVIPs) > 0 {
			orows := make([]sdk.Row, 0, len(rep.OrphanVIPs))
			for _, o := range rep.OrphanVIPs {
				gwID := emptyFallback(o.GatewayID, "default")
				gwTitle := emptyFallback(o.GatewayName, gwID)
				orows = append(orows, sdk.Row{
					Cells: []sdk.Cell{
						{Text: gwTitle},
						{Text: o.Name, Mono: true, Sub: o.Proto},
						{Text: o.ExtIP + ":" + o.ExtPort + " → " + o.IntIP + ":" + o.IntPort, Mono: true},
					},
					Buttons: []sdk.Button{
						{
							Label:   "清理",
							Action:  "orphan_cleanup",
							Style:   "danger",
							Confirm: fmt.Sprintf("确认清理游离规则 %s？", o.Name),
							Values:  map[string]string{"gateway_id": gwID, "vip_name": o.Name, "ext_ip": o.ExtIP},
						},
					},
				})
			}
			blocks = append(blocks, sdk.Block{
				Type:    "table",
				Title:   "游离防火墙规则",
				Columns: []string{"所属网关", "规则对象", "端口映射"},
				Rows:    orows,
			})
		}
		if len(rep.MissingVIPs) > 0 {
			mrows := make([]sdk.Row, 0, len(rep.MissingVIPs))
			for _, ms := range rep.MissingVIPs {
				mrows = append(mrows, sdk.Row{
					Cells: []sdk.Cell{
						{Text: emptyFallback(ms.GatewayName, emptyFallback(ms.GatewayID, "default"))},
						{Text: emptyFallback(ms.Hostname, ms.ServiceID), Link: "/admin/services?open=" + ms.ServiceID},
						{Text: fmt.Sprintf("%s · %s %d → %d", ms.VIPName, ProtocolLabel(ms.Protocol), ms.ExtPort, ms.IntPort), Mono: true},
					},
					Buttons: []sdk.Button{
						{
							Label:  "补齐",
							Action: "svc_sync_admin",
							Style:  "primary",
							Values: map[string]string{"service_id": ms.ServiceID},
						},
					},
				})
			}
			blocks = append(blocks, sdk.Block{
				Type:    "table",
				Title:   "待补齐缺失规则",
				Columns: []string{"所属网关", "实例", "缺失明细"},
				Rows:    mrows,
			})
		}
	}
	return blocks
}

func buildAdminPoolsTab(cfg *Settings, gws []FortiGateway, pools []PublicIPPool, usedByIP map[string]map[int]bool) []sdk.Block {
	var blocks []sdk.Block

	gwOpts := make([]sdk.SelectOption, 0, len(gws))
	gwNames := map[string]string{}
	gwPrimaryIPs := map[string]string{}
	for _, g := range gws {
		gwNames[g.ID] = g.Name
		gwPrimaryIPs[g.ID] = g.NATPublicIP
		gwOpts = append(gwOpts, sdk.SelectOption{Value: g.ID, Label: g.Name + " · " + g.NATPublicIP})
	}

	var combined []PublicIPPool
	seen := map[string]bool{}
	for _, g := range gws {
		if g.NATPublicIP == "" {
			continue
		}
		k := g.ID + ":" + g.NATPublicIP
		seen[k] = true
		combined = append(combined, PublicIPPool{
			IP:           g.NATPublicIP,
			GatewayID:    g.ID,
			ExtInterface: g.EffectiveExtInterface(),
			VIPGrpPrefix: g.EffectiveVIPGrpPrefix(),
			PolicyID:     g.EffectivePolicyID(),
			Enabled:      g.Enabled,
			Note:         g.Name + " 主入口",
		})
	}
	for _, p := range pools {
		gwID := emptyFallback(p.GatewayID, "default")
		k := gwID + ":" + p.IP
		if !seen[k] {
			seen[k] = true
			p.GatewayID = gwID
			combined = append(combined, p)
		}
	}

	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Text: "为指定网关节点扩展更多备用公网 IPv4 地址入口。",
		Buttons: []sdk.Button{
			{
				Label:  "新增备用入口",
				Action: "pool_add",
				Style:  "primary",
				Modal: &sdk.ModalSpec{
					Title:       "新增公网入口地址",
					Description: "需确保目标网关上已完成该公网地址及入站策略配置。",
					SubmitLabel: "保存配置",
					Fields: []sdk.FormField{
						{Key: "gateway_id", Label: "所属网关节点", Type: "select", Value: "default", Options: gwOpts, Required: true},
						{Key: "ip", Label: "公网 IPv4 地址", Type: "text", Placeholder: "例如 123.129.211.234", Required: true},
						{Key: "ext_interface", Label: "外网接口名称", Type: "text", Placeholder: "留空则跟随网关默认接口"},
						{Key: "vipgrp_prefix", Label: "地址组名称前缀", Type: "text", Placeholder: "留空则自动生成"},
						{Key: "policy_id", Label: "入站放行策略 ID", Type: "number", Placeholder: strconv.Itoa(cfg.InboundPolicyID)},
						{Key: "note", Label: "备注", Type: "text", Placeholder: "例如 备用入口地址"},
					},
				},
			},
		},
	})

	sort.SliceStable(combined, func(i, j int) bool {
		if combined[i].GatewayID == combined[j].GatewayID {
			if combined[i].IP == gwPrimaryIPs[combined[i].GatewayID] {
				return true
			}
			if combined[j].IP == gwPrimaryIPs[combined[j].GatewayID] {
				return false
			}
			return combined[i].IP < combined[j].IP
		}
		if combined[i].GatewayID == "default" {
			return true
		}
		if combined[j].GatewayID == "default" {
			return false
		}
		return combined[i].GatewayID < combined[j].GatewayID
	})

	rows := make([]sdk.Row, 0, len(combined))
	for _, p := range combined {
		used := usedByIP[p.IP]
		isPrimary := p.IP == gwPrimaryIPs[p.GatewayID]
		role := "备用入口"
		tone := "info"
		if isPrimary {
			role = "主入口"
			tone = "success"
		}
		var btns []sdk.Button
		if !isPrimary {
			btns = append(btns, sdk.Button{
				Label:   "移除",
				Action:  "pool_delete",
				Style:   "danger",
				Confirm: "确认移除备用入口 " + p.IP + "？",
				Values:  map[string]string{"gateway_id": p.GatewayID, "ip": p.IP},
			})
		}
		gwTitle := emptyFallback(gwNames[p.GatewayID], p.GatewayID)
		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: gwTitle},
				{Text: p.IP, Mono: true, Sub: p.Note},
				{Text: fmt.Sprintf("%s · 策略 %d · %s", p.ExtInterface, p.PolicyID, p.VIPGrpPrefix)},
				{Text: fmt.Sprintf("%s · 已用 %d 端口", role, len(used)), Tone: tone},
			},
			Buttons: btns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   "公网入口地址池清单",
		Columns: []string{"所属网关", "公网地址", "接口与地址组", "角色与占用"},
		Rows:    rows,
	})
	return blocks
}

func matchesServiceQuery(st *ServiceNATState, q string) bool {
	if strings.Contains(strings.ToLower(st.Hostname), q) ||
		strings.Contains(strings.ToLower(st.UserEmail), q) ||
		strings.Contains(strings.ToLower(st.InternalIP), q) ||
		strings.Contains(strings.ToLower(st.PublicIP), q) ||
		strings.Contains(strings.ToLower(st.GatewayName), q) ||
		strings.Contains(strings.ToLower(st.GatewayID), q) ||
		strings.Contains(strings.ToLower(st.ServiceID), q) {
		return true
	}
	for _, s := range st.Slots {
		if strings.Contains(strconv.Itoa(s.ExtPort), q) ||
			strings.Contains(strings.ToLower(s.ExtIP), q) ||
			(s.Mapped && strings.Contains(strconv.Itoa(s.IntPort), q)) ||
			strings.Contains(strings.ToLower(s.Remark), q) {
			return true
		}
	}
	for _, w := range st.Whitelist {
		if strings.Contains(w, q) {
			return true
		}
	}
	return false
}

func splitCSVList(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		t := strings.TrimSpace(tok)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func boolText(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

func boolTone(v bool) string {
	if v {
		return "success"
	}
	return "warning"
}
