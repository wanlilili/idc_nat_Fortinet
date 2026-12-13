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
			return renderAdminPage(cfg, "overview", searchQuery, &sdk.Notice{Tone: "warning", Text: "当前没有启用状态的飞塔网关"}, "")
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
					lastErr = fmt.Sprintf("%s: %s", s.GatewayName, s.Error)
				}
			}
		}
		tone := "success"
		msg := fmt.Sprintf("全集群 %d 台启用飞塔全部在线，共托管 %d 条 NAT VIP", okCnt, vipCnt)
		if failCnt > 0 {
			tone = "warning"
			if okCnt == 0 {
				tone = "danger"
			}
			msg = fmt.Sprintf("探测 %d 台飞塔：%d 在线，%d 异常（%s）", len(snaps), okCnt, failCnt, lastErr)
		}
		if len([]rune(msg)) > 260 {
			msg = string([]rune(msg)[:260])
		}
		return renderAdminPage(cfg, emptyFallback(activeTab, "overview"), searchQuery, &sdk.Notice{Tone: tone, Text: msg}, "health check all")

	case "health_check_gw":
		gwID := TrimInput(req.Input, "gw_id")
		gw, ok := findGatewayByID(cfg, gwID)
		if !ok {
			return &sdk.Response{UserError: "未找到指定的飞塔网关"}
		}
		snap := RunGatewayHealthCheck(cfg, gw)
		tone := "success"
		msg := fmt.Sprintf("网关「%s」(%s %s) 连接正常，托管 VIP %d 条", gw.Name, snap.Hostname, snap.Version, snap.ManagedVIPs)
		if !snap.OK {
			tone = "danger"
			msg = fmt.Sprintf("网关「%s」探测失败：%s", gw.Name, snap.Error)
		}
		if len([]rune(msg)) > 260 {
			msg = string([]rune(msg)[:260])
		}
		targetTab := emptyFallback(activeTab, "gateways")
		return renderAdminPage(cfg, targetTab, searchQuery, &sdk.Notice{Tone: tone, Text: msg}, "health check gw "+gw.ID)

	case "gw_default_meta":
		meta := DefaultGatewayMeta{
			Name:      SanitizeRemark(TrimInput(req.Input, "name")),
			Region:    SanitizeRemark(TrimInput(req.Input, "region")),
			NodeIDs:   splitCSVList(TrimInput(req.Input, "node_ids")),
			Locations: splitCSVList(TrimInput(req.Input, "locations")),
			Disabled:  TrimInput(req.Input, "enabled") == "false",
			Note:      SanitizeRemark(TrimInput(req.Input, "note")),
			UpdatedAt: nowUTC().Format("2006-01-02 15:04:05 UTC"),
		}
		if err := saveDefaultGatewayMeta(meta); err != nil {
			return &sdk.Response{UserError: "保存默认网关绑定失败：" + err.Error()}
		}
		label := emptyFallback(meta.Name, "默认飞塔网关")
		appendAuditLogWithGw(staffLabel, "", "", "default", label, "更新默认网关绑定", fmt.Sprintf("地域=%s 节点=%d个 关键词=%d个", meta.Region, len(meta.NodeIDs), len(meta.Locations)), "info")
		return renderAdminPage(cfg, "gateways", searchQuery, &sdk.Notice{Tone: "success", Text: "已更新默认飞塔网关「" + label + "」节点与地域绑定"}, "gw default meta")

	case "gw_save":
		gwID := TrimInput(req.Input, "gw_id")
		isEdit := gwID != ""
		extras := loadExtraGateways()
		var existing *FortiGateway
		extIdx := -1
		if isEdit {
			if gwID == "default" {
				return &sdk.Response{UserError: "默认飞塔的 URL 与 Token 请在「插件设置」修改，或点击「编辑节点/别名」"}
			}
			for i := range extras {
				if extras[i].ID == gwID {
					existing = &extras[i]
					extIdx = i
					break
				}
			}
			if existing == nil {
				return &sdk.Response{UserError: "待编辑的飞塔网关不存在"}
			}
		}

		name := SanitizeRemark(TrimInput(req.Input, "name"))
		if name == "" {
			return &sdk.Response{UserError: "请填写飞塔网关名称（例如 香港一区飞塔）"}
		}
		rawURL := strings.TrimRight(TrimInput(req.Input, "url"), "/")
		u, uErr := url.Parse(rawURL)
		if uErr != nil || u.Scheme != "https" || u.Hostname() == "" {
			return &sdk.Response{UserError: "飞塔管理地址必须是以 https:// 开头的有效地址"}
		}
		tok := TrimInput(req.Input, "token")
		if tok == "" && existing != nil {
			tok = existing.Token
		}
		if tok == "" {
			return &sdk.Response{UserError: "请填写该飞塔的 REST API Token"}
		}
		caPEM := TrimInput(req.Input, "ca_pem")
		if caPEM == "" && existing != nil && TrimInput(req.Input, "clear_ca") != "true" {
			caPEM = existing.CAPEM
		}
		natIP, ipErr := ValidatePublicIPv4(TrimInput(req.Input, "nat_public_ip"))
		if ipErr != nil {
			return &sdk.Response{UserError: "NAT 公网入口 IP 无效：" + ipErr.Error()}
		}
		vdom := emptyFallback(TrimInput(req.Input, "vdom"), "root")
		extIntf := emptyFallback(TrimInput(req.Input, "ext_interface"), "port1")
		vipPrefix := emptyFallback(TrimInput(req.Input, "vipgrp_prefix"), "vipgrp-nat")
		policyID := defaultPolicyID
		if pidStr := TrimInput(req.Input, "inbound_policy_id"); pidStr != "" {
			pid, pErr := strconv.Atoi(pidStr)
			if pErr != nil || pid < 0 {
				return &sdk.Response{UserError: "入站放行策略 ID 必须为非负整数"}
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
				return &sdk.Response{UserError: "虚拟机内网网段 CIDR 格式无效（例如 100.64.200.0/22）"}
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
			return &sdk.Response{UserError: "保存飞塔网关失败：" + err.Error()}
		}

		host.Audit("nat.gateway.save", "gateway", gw.ID, gw.Name+" "+gw.URL, "ok")
		appendAuditLogWithGw(staffLabel, "", "", gw.ID, gw.Name, "保存飞塔网关", fmt.Sprintf("%s · 公网 %s · 节点 %d", gw.URL, gw.NATPublicIP, len(gw.NodeIDs)), "success")

		notice := &sdk.Notice{Tone: "success", Text: fmt.Sprintf("已保存飞塔网关「%s」(%s)", gw.Name, gw.URL)}
		if unallowed := UnallowedGatewayURLs(cfg, loadAllGateways(cfg)); len(unallowed) > 0 {
			notice = &sdk.Notice{
				Tone: "warning",
				Text: fmt.Sprintf("已保存「%s」，请复制页面上方 URL 并填入插件设置「扩展飞塔节点 HTTPS 白名单」后宿主才能放行连接。", gw.Name),
			}
		}
		return renderAdminPage(cfg, "gateways", searchQuery, notice, "gateway save "+gw.ID)

	case "gw_delete":
		gwID := TrimInput(req.Input, "gw_id")
		if gwID == "" || gwID == "default" {
			return &sdk.Response{UserError: "默认主网关不能删除"}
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
			return &sdk.Response{UserError: fmt.Sprintf("该网关仍纳管 %d 台虚拟机实例或槽位，请先清理实例后再删除", inUse)}
		}
		pools := loadIPPools(cfg)
		for _, p := range pools {
			if p.GatewayID == gwID {
				used, _ := loadUsedPorts(p.IP)
				if len(used) > 0 {
					return &sdk.Response{UserError: fmt.Sprintf("网关下入口 IP %s 仍有 %d 个端口租约，禁止直接删除", p.IP, len(used))}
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
			return &sdk.Response{UserError: "未找到待删除的飞塔网关"}
		}
		if err := saveExtraGateways(next); err != nil {
			return &sdk.Response{UserError: "删除飞塔网关失败：" + err.Error()}
		}
		// Clean up secondary pools registered under this deleted gateway.
		var keptPools []PublicIPPool
		for _, p := range pools {
			if p.GatewayID != gwID {
				keptPools = append(keptPools, p)
			}
		}
		_ = saveIPPools(keptPools)
		appendAuditLogWithGw(staffLabel, "", "", gwID, removedName, "删除飞塔网关", removedName, "warning")
		return renderAdminPage(cfg, "gateways", searchQuery, &sdk.Notice{Tone: "warning", Text: "已删除飞塔网关「" + removedName + "」"}, "gateway delete "+gwID)

	case "reconcile_scan", "reconcile_scan_all":
		rep, err := ScanReconcileAll(cfg)
		if err != nil {
			return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "danger", Text: "全局对账扫描失败：" + err.Error()}, "")
		}
		tone := "success"
		msg := fmt.Sprintf("全集群（%d 台飞塔）对账完成：一致 %d 条，孤儿 %d 条，缺失 %d 条", rep.GatewayCount, rep.MatchedCount, len(rep.OrphanVIPs), len(rep.MissingVIPs))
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
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "success", Text: "已清理孤儿 VIP：" + vipName}, "cleanup orphan "+vipName)

	case "ledger_search":
		return renderAdminPage(cfg, "ledger", searchQuery, nil, "")

	case "plan_set":
		planID := TrimInput(req.Input, "plan_id")
		if planID == "" {
			return &sdk.Response{UserError: "缺少套餐 ID"}
		}
		ports, err1 := strconv.Atoi(TrimInput(req.Input, "ports"))
		wl, err2 := strconv.Atoi(TrimInput(req.Input, "wl"))
		if err1 != nil || err2 != nil || ports < 0 || ports > 1000 || wl < 0 || wl > 200 {
			return &sdk.Response{UserError: "固定端口配额需在 0–1000，白名单配额需在 0–200"}
		}
		gwID := TrimInput(req.Input, "gateway_id")
		if gwID != "" {
			if _, ok := findGatewayByID(cfg, gwID); !ok {
				return &sdk.Response{UserError: "指定的飞塔网关不存在"}
			}
		}
		pubIP := TrimInput(req.Input, "public_ip")
		if pubIP != "" {
			norm, err := ValidatePublicIPv4(pubIP)
			if err != nil {
				return &sdk.Response{UserError: "入口 IP 无效：" + err.Error()}
			}
			pubIP = norm
		}
		label := SanitizeRemark(TrimInput(req.Input, "label"))
		if label == "" {
			if ports == 0 {
				label = "已禁用 NAT 映射"
			} else {
				label = fmt.Sprintf("%d 固定端口 / %d 白名单", ports, wl)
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
		return renderAdminPage(cfg, "plans", searchQuery, &sdk.Notice{Tone: "info", Text: "已清除该套餐的独立覆盖，回退插件配置/默认规则"}, "plan clear "+planID)

	case "svc_sync_admin":
		sid := TrimInput(req.Input, "service_id")
		svc, err := host.Service(sid)
		if err != nil {
			return &sdk.Response{UserError: "读取服务失败：" + err.Error()}
		}
		if _, err := EnsureServiceSlots(cfg, svc, staffLabel); err != nil {
			return &sdk.Response{UserError: "补充槽位失败：" + err.Error()}
		}
		if err := SyncServiceToFortiGate(cfg, svc, staffLabel); err != nil {
			return &sdk.Response{UserError: "同步失败：" + err.Error()}
		}
		_, _ = ScanReconcileAll(cfg)
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "success", Text: fmt.Sprintf("已完成实例 %s 飞塔规则全量同步", svc.Hostname)}, "admin sync "+sid)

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
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "warning", Text: "已强制销毁该实例全部 VIP 并释放全部固定端口租约"}, "admin purge "+sid)

	case "pool_add":
		gwID := emptyFallback(TrimInput(req.Input, "gateway_id"), "default")
		gw, ok := findGatewayByID(cfg, gwID)
		if !ok {
			return &sdk.Response{UserError: "目标飞塔网关不存在"}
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
				return &sdk.Response{UserError: "策略 ID 必须为非负整数"}
			}
			policyID = n
		}
		note := SanitizeRemark(TrimInput(req.Input, "note"))
		pools := loadIPPools(cfg)
		for _, p := range pools {
			pGw := emptyFallback(p.GatewayID, "default")
			if p.IP == ip && pGw == gw.ID {
				return &sdk.Response{UserError: fmt.Sprintf("网关「%s」下公网 IP %s 已存在", gw.Name, ip)}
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
			return &sdk.Response{UserError: "保存公网 IP 池失败：" + err.Error()}
		}
		appendAuditLogWithGw(staffLabel, "", ip, gw.ID, gw.Name, "新增入口池", fmt.Sprintf("%s (%s)", ip, prefix), "success")
		return renderAdminPage(cfg, "pools", searchQuery, &sdk.Notice{Tone: "success", Text: fmt.Sprintf("已为「%s」新增公网 NAT 入口 %s（组 %s）", gw.Name, ip, prefix)}, "pool add "+ip)

	case "pool_delete":
		gwID := emptyFallback(TrimInput(req.Input, "gateway_id"), "default")
		ip := TrimInput(req.Input, "ip")
		if gw, ok := findGatewayByID(cfg, gwID); ok && ip == gw.NATPublicIP {
			return &sdk.Response{UserError: "网关默认主公网入口不能直接删除"}
		}
		used, _ := loadUsedPorts(ip)
		if len(used) > 0 {
			return &sdk.Response{UserError: fmt.Sprintf("入口 %s 仍有 %d 个已分配固定端口，请先清理后再移除", ip, len(used))}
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
		appendAuditLogWithGw(staffLabel, "", ip, gwID, gwID, "删除入口池", ip, "warning")
		return renderAdminPage(cfg, "pools", searchQuery, &sdk.Notice{Tone: "warning", Text: "已移除备用公网入口 " + ip}, "pool delete "+ip)
	}

	return renderAdminPage(cfg, "overview", searchQuery, nil, "")
}

func renderAdminPage(cfg *Settings, activeTab, searchQuery string, notice *sdk.Notice, audit string) *sdk.Response {
	gws := loadAllGateways(cfg)
	states, _ := loadAllServiceStates()
	tiers := loadPlanTiers()
	pools := loadIPPools(cfg)
	healthMap := loadHealthMap()

	// Automatically probe default gateway once on first visit if configured and no cached snapshot exists.
	if len(healthMap) == 0 && len(gws) > 0 && gws[0].ReadyForAPI() == nil {
		RunGatewayHealthCheck(cfg, &gws[0])
		healthMap = loadHealthMap()
	}

	nodes, _ := host.Nodes()
	unallowedURLs := UnallowedGatewayURLs(cfg, gws)

	totalSlots := 0
	totalMapped := 0
	totalWhitelist := 0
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

	apiStatus := "待配置连接"
	apiTone := "warning"
	subText := "请先在「插件设置」填写默认飞塔 HTTPS 地址与 Token；新增其他地域飞塔可前往「多飞塔网关」"
	switch {
	case len(unallowedURLs) > 0:
		apiStatus = fmt.Sprintf("需放行 %d 个白名单 URL", len(unallowedURLs))
		apiTone = "warning"
		subText = fmt.Sprintf("检测到 %d 台扩展飞塔尚未加入系统设置 extra_fortigate_urls，请前往「多飞塔网关」一键复制保存", len(unallowedURLs))
	case readyGw == 0:
		apiStatus = "待完善飞塔配置"
		apiTone = "warning"
	case onlineGw == readyGw:
		apiStatus = fmt.Sprintf("%d 台飞塔全部在线", onlineGw)
		apiTone = "success"
		subText = fmt.Sprintf("纳管 %d 台 FortiGate 网关 · 客户仅改内网端口 · 外部端口仅管理员可控", len(gws))
	case onlineGw > 0:
		apiStatus = fmt.Sprintf("%d/%d 台飞塔在线", onlineGw, readyGw)
		apiTone = "warning"
		subText = "部分飞塔网关最近一次探活异常，请点击「探测全部飞塔」检查"
	default:
		if snap := healthMap["default"]; snap != nil && snap.Error != "" {
			apiStatus = "连接异常 · 需排查 TLS/Token"
			apiTone = "danger"
			subText = snap.Error
		} else {
			apiStatus = fmt.Sprintf("%d 台飞塔就绪（待探活）", readyGw)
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

	hero := &sdk.HeroSpec{
		Icon:        "Shield",
		Eyebrow:     "Multi-FortiGate VM REST API 管理后台",
		Title:       "多地域飞塔 NAT 固定端口与白名单总控台",
		Subtitle:    subText,
		StatusLabel: apiStatus,
		StatusTone:  apiTone,
		Badges:      []string{"多地域 / 多飞塔节点", "10000-65535 固定随机分配", "客户仅改内网口", "900 VIP/组自动分桶"},
		Metrics: []sdk.HeroMetric{
			{
				Label: "纳管飞塔集群",
				Value: fmt.Sprintf("%d 台网关 (%d 在线)", len(gws), onlineGw),
				Sub:   fmt.Sprintf("已就绪 %d 台 · PVE 节点 %d 个", readyGw, len(nodes)),
				Tone:  boolTone(len(unallowedURLs) == 0 && readyGw > 0),
			},
			{
				Label: "已分配固定外网槽位",
				Value: fmt.Sprintf("%d 个 (%d 激活)", totalSlots, totalMapped),
				Sub:   fmt.Sprintf("纳管 %d 台实例 · 白名单 %d 条", len(states), totalWhitelist),
				Tone:  "info",
			},
			{
				Label: "NAT 公网入口总计",
				Value: fmt.Sprintf("%d 个入口 IP", len(allPoolIPs)),
				Sub:   fmt.Sprintf("默认主入口 %s", cfg.NATPublicIP),
				Tone:  "info",
			},
			{
				Label: "内置双档配额模式",
				Value: "5/3 & 10/5",
				Sub:   fmt.Sprintf("默认未匹配：%d固定口/%dIP", cfg.DefaultPortQuota, cfg.DefaultWhitelistQuota),
				Tone:  "success",
			},
		},
		Actions: []sdk.Button{
			{
				Label:  "探测全部飞塔",
				Action: "health_check_all",
				Style:  "primary",
				Values: map[string]string{"tab": emptyFallback(activeTab, "overview")},
			},
			{
				Label:  "全网对账扫描",
				Action: "reconcile_scan_all",
				Style:  "secondary",
			},
			{
				Label:  "刷新工作台",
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
						Label:  "集群状态与审计",
						Icon:   "CheckCircle",
						Blocks: buildAdminOverviewTab(cfg, gws, healthMap, nodes, unallowedURLs),
					},
					{
						ID:     "gateways",
						Label:  "多飞塔网关",
						Icon:   "Server",
						Badge:  strconv.Itoa(len(gws)),
						Blocks: buildAdminGatewaysTab(cfg, gws, healthMap, states, nodes, unallowedURLs),
					},
					{
						ID:     "plans",
						Label:  "套餐档位分配",
						Icon:   "Grid",
						Badge:  strconv.Itoa(len(tiers) + len(cfg.StandardPlans) + len(cfg.ProPlans)),
						Blocks: buildAdminPlansTab(cfg, gws, tiers, pools),
					},
					{
						ID:     "ledger",
						Label:  "全网槽位与对账",
						Icon:   "List",
						Badge:  strconv.Itoa(totalSlots),
						Blocks: buildAdminLedgerTab(cfg, gws, states, searchQuery),
					},
					{
						ID:     "pools",
						Label:  "公网入口 IP 池",
						Icon:   "Globe",
						Badge:  strconv.Itoa(len(allPoolIPs)),
						Blocks: buildAdminPoolsTab(cfg, gws, pools),
					},
				},
			},
		},
		Notice: notice,
		Audit:  audit,
	}
}

func buildAdminOverviewTab(cfg *Settings, gws []FortiGateway, healthMap map[string]*FortiHealthSnapshot, nodes []sdk.Node, unallowedURLs []string) []sdk.Block {
	var blocks []sdk.Block
	if len(unallowedURLs) > 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: fmt.Sprintf("检测到 %d 个扩展飞塔地址尚未加入系统白名单", len(unallowedURLs)),
			Text:  "缺少白名单放行时，宿主沙箱会拦截插件请求：" + strings.Join(unallowedURLs, ", ") + "。请切换至「多飞塔网关」页签，一键复制白名单并保存至「插件设置 → extra_fortigate_urls」。",
		})
	} else if cfg.ReadyForAPI() != nil && len(gws) == 1 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "三步极速完成管理员上线配置",
			Text:  "1. 打开「插件管理 → 飞塔 NAT 端口映射 → 设置」填入默认飞塔 HTTPS 地址与 REST API Token。\n2. 若飞塔使用自签名证书，用仓库 scripts/setup-fortigate-tls 签发含 IP SAN 的证书并填入 CA 根证书。\n3. 需扩容第 2 台及以上异地飞塔节点时，直接切到「多飞塔网关」页签新增设备并绑定对应 PVE 节点或地域即可。",
		})
	}

	nodeNames := map[string]string{}
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}

	clusterRows := make([]sdk.Row, 0, len(gws))
	for _, gw := range gws {
		snap := healthMap[gw.ID]
		statusText, statusTone := "待探活", "neutral"
		vipText := fmt.Sprintf("%d–%d", gw.PortMin, gw.PortMax)
		if !gw.Enabled {
			statusText, statusTone = "已停用", "neutral"
		} else if snap != nil {
			if snap.OK {
				statusText = fmt.Sprintf("在线 · %s", emptyFallback(snap.Hostname, "FortiGate"))
				statusTone = "success"
				vipText = fmt.Sprintf("托管VIP %d · %s", snap.ManagedVIPs, emptyFallback(strings.Join(snap.BucketSummaries, ";"), gw.EffectiveVIPGrpPrefix()))
			} else {
				statusText = "异常 · " + emptyFallback(snap.Error, "连接失败")
				if len([]rune(statusText)) > 48 {
					statusText = string([]rune(statusText)[:48]) + "…"
				}
				statusTone = "danger"
			}
		} else if err := gw.ReadyForAPI(); err != nil {
			statusText, statusTone = "配置待完善", "warning"
		}

		bindText := formatGatewayBindingSummary(&gw, nodeNames)
		role := "扩展网关"
		if gw.IsDefault {
			role = "默认主网关"
		}
		clusterRows = append(clusterRows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: gw.Name, Sub: emptyFallback(gw.Region, role)},
				{Text: emptyFallback(gw.URL, "未配置"), Mono: true, Sub: "Token: " + MaskToken(gw.Token)},
				{Text: gw.NATPublicIP, Mono: true, Sub: fmt.Sprintf("%s / Policy #%d / %s", gw.EffectiveExtInterface(), gw.EffectivePolicyID(), emptyFallback(gw.InternalCIDR, "全局网段"))},
				{Text: bindText},
				{Text: statusText, Tone: statusTone, Sub: vipText},
			},
			Buttons: []sdk.Button{
				{
					Label:  "探测连通",
					Action: "health_check_gw",
					Style:  "secondary",
					Values: map[string]string{"gw_id": gw.ID, "tab": "overview"},
				},
			},
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   fmt.Sprintf("飞塔集群实时运行摘要（共 %d 台）", len(gws)),
		Columns: []string{"网关 / 地域", "管理地址 / Token", "公网入口 / 内网段", "绑定 PVE 节点/关键词", "运行状态"},
		Rows:    clusterRows,
	})

	audits := loadAuditLogs()
	if len(audits) > 0 {
		limit := len(audits)
		if limit > 25 {
			limit = 25
		}
		rows := make([]sdk.Row, 0, limit)
		for _, a := range audits[:limit] {
			rows = append(rows, sdk.Row{
				Cells: []sdk.Cell{
					{Text: a.Time, Mono: true},
					{Text: emptyFallback(a.GatewayName, "默认网关"), Sub: a.Actor},
					{Text: emptyFallback(a.Hostname, emptyFallback(a.ServiceID, "全局")), Mono: true},
					{Text: a.Action, Tone: emptyFallback(a.Tone, "info")},
					{Text: a.Detail},
				},
			})
		}
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   "近期 NAT 操作审计流水",
			Columns: []string{"时间", "网关 / 执行者", "目标", "动作", "详情"},
			Rows:    rows,
		})
	} else {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "暂无 NAT 变更记录",
			Text:  "系统自动分配固定端口、客户绑定内网端口、管理员改外网口或销户回收时，明细会实时记录于此。",
		})
	}
	return blocks
}

func buildAdminGatewaysTab(cfg *Settings, gws []FortiGateway, healthMap map[string]*FortiHealthSnapshot, states []*ServiceNATState, nodes []sdk.Node, unallowedURLs []string) []sdk.Block {
	var blocks []sdk.Block

	if len(unallowedURLs) > 0 {
		copyVal := MissingExtraURLCSV(cfg, gws)
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: fmt.Sprintf("宿主 HTTP 白名单同步提醒（%d 台扩展飞塔待放行）", len(unallowedURLs)),
			Text:  "由于宿主插件安全沙箱仅放行「插件设置」中的 URL 字段，新增扩展飞塔后请点击下方一键复制，将其粘贴进「插件设置 → 扩展飞塔节点 HTTPS 白名单 (extra_fortigate_urls)」并保存：\n" + copyVal,
		})
		blocks = append(blocks, sdk.Block{
			Type: "actions",
			Buttons: []sdk.Button{
				{
					Label:     "一键复制扩展飞塔 HTTPS 白名单",
					Action:    "copy",
					CopyValue: copyVal,
					Style:     "primary",
				},
			},
		})
	} else if len(gws) > 1 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "success",
			Title: fmt.Sprintf("全部 %d 台飞塔网关已完成宿主 HTTPS 白名单放行", len(gws)),
			Text:  "各地域/节点的虚拟机在开服分配固定端口或变更白名单时，会自动路由到其所属 PVE 节点或地域绑定的 FortiGate VM 执行独立 API 下发。",
		})
	} else {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "多地域 / 多飞塔集群调度说明",
			Text:  "系统支持按「计算节点 ID 精确绑定」→「节点地域/名称关键词匹配」→「套餐/单机覆盖」自动调度多台独立 FortiGate VM（各自独立管理 URL、REST API Token、NAT 公网入口 IP、端口池及内网 CIDR）。",
		})
	}

	nodeOpts := make([]sdk.SelectOption, 0, len(nodes))
	nodeNames := map[string]string{}
	for _, n := range nodes {
		lbl := n.Name
		if n.Location != "" {
			lbl += " (" + n.Location + ")"
		}
		nodeOpts = append(nodeOpts, sdk.SelectOption{Value: n.ID, Label: lbl})
		nodeNames[n.ID] = n.Name
	}

	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Buttons: []sdk.Button{
			{
				Label:  "新增地域飞塔网关",
				Action: "gw_save",
				Style:  "primary",
				Modal:  buildGatewayEditModal(nil, nodeOpts),
			},
			{
				Label:  "探测全部飞塔",
				Action: "health_check_all",
				Style:  "secondary",
				Values: map[string]string{"tab": "gateways"},
			},
		},
	})

	svcCountByGw := map[string]int{}
	slotCountByGw := map[string]int{}
	for _, st := range states {
		gid := emptyFallback(st.GatewayID, "default")
		svcCountByGw[gid]++
		slotCountByGw[gid] += len(st.Slots)
	}
	allowedHosts := ExtractAllowedURLHosts(cfg)

	rows := make([]sdk.Row, 0, len(gws))
	for i := range gws {
		gw := gws[i]
		roleText := "独立网关"
		if gw.IsDefault {
			roleText = "默认主网关"
		}
		if gw.Region != "" {
			roleText += " · " + gw.Region
		}

		hostStatus := "已放行"
		hostTone := "success"
		if h := gw.Hostname(); h == "" {
			hostStatus = "地址未填"
			hostTone = "warning"
		} else if !allowedHosts[h] {
			hostStatus = "需填入 extra_fortigate_urls"
			hostTone = "warning"
		}
		if !gw.Enabled {
			hostStatus = "已停用"
			hostTone = "neutral"
		} else if snap := healthMap[gw.ID]; snap != nil {
			if snap.OK {
				hostStatus += fmt.Sprintf(" / 在线 (%s)", emptyFallback(snap.Version, "v7.4+"))
				if hostTone != "warning" {
					hostTone = "success"
				}
			} else {
				hostStatus += " / 探测异常"
				hostTone = "danger"
			}
		}

		var btns []sdk.Button
		btns = append(btns, sdk.Button{
			Label:  "探测连接",
			Action: "health_check_gw",
			Style:  "secondary",
			Values: map[string]string{"gw_id": gw.ID, "tab": "gateways"},
		})
		if gw.IsDefault {
			btns = append(btns, sdk.Button{
				Label:  "绑定节点/别名",
				Action: "gw_default_meta",
				Style:  "primary",
				Modal:  buildDefaultMetaModal(&gw, nodeOpts),
			})
		} else {
			btns = append(btns,
				sdk.Button{
					Label:  "编辑配置",
					Action: "gw_save",
					Style:  "primary",
					Values: map[string]string{"gw_id": gw.ID},
					Modal:  buildGatewayEditModal(&gw, nodeOpts),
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
				{Text: gw.Name, Sub: roleText},
				{Text: emptyFallback(gw.URL, "未配置"), Mono: true, Sub: fmt.Sprintf("Token: %s · VDOM: %s", MaskToken(gw.Token), gw.EffectiveVDOM())},
				{Text: gw.NATPublicIP, Mono: true, Sub: fmt.Sprintf("%s · Policy #%d · 端口 %d–%d · 网段 %s", gw.EffectiveExtInterface(), gw.EffectivePolicyID(), gw.PortMin, gw.PortMax, emptyFallback(gw.InternalCIDR, "全局默认"))},
				{Text: formatGatewayBindingSummary(&gw, nodeNames), Sub: fmt.Sprintf("纳管 %d 台 / %d 槽位", svcCountByGw[gw.ID], slotCountByGw[gw.ID])},
				{Text: hostStatus, Tone: hostTone},
			},
			Buttons: btns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   fmt.Sprintf("已配置飞塔防火墙节点列表（共 %d 台）", len(gws)),
		Columns: []string{"网关名称 / 地域", "API 地址 / Token", "公网入口 / 端口池 / CIDR", "绑定节点与实例", "白名单与状态"},
		Rows:    rows,
	})
	return blocks
}

func buildGatewayEditModal(gw *FortiGateway, nodeOpts []sdk.SelectOption) *sdk.ModalSpec {
	isEdit := gw != nil
	title := "新增独立地域 FortiGate 网关"
	desc := "为新地域/独立节点绑定专属飞塔 IP、REST API Token、NAT 公网入口 IP 及内网网段。"
	if isEdit {
		title = "编辑飞塔网关 · " + gw.Name
		desc = "修改该飞塔网关的连接信息、端口池或节点绑定；Token 留空则继续保留当前已保存密钥。"
	}
	val := func(s, def string) string {
		if gw == nil {
			return def
		}
		if strings.TrimSpace(s) == "" {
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
		Key:         "node_ids",
		Label:       "绑定计算节点 (PVE Node)",
		Type:        "multiselect",
		Value:       nodeVal,
		Options:     nodeOpts,
		Help:        "属于勾选 PVE 节点的虚拟机将优先路由至本飞塔。",
	}
	if len(nodeOpts) == 0 {
		nodeField.Type = "tags"
		nodeField.Options = nil
		nodeField.Placeholder = "输入节点 ID 后回车"
	}

	fields := []sdk.FormField{
		{Key: "name", Label: "网关名称", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.Name
			}
			return ""
		}(), ""), Placeholder: "例如 香港一区-飞塔 (.30)", Required: true},
		{Key: "region", Label: "所属地域标签", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.Region
			}
			return ""
		}(), ""), Placeholder: "例如 中国香港 / 华东BGP"},
		{Key: "url", Label: "飞塔 HTTPS 管理地址", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.URL
			}
			return ""
		}(), ""), Placeholder: "https://103.10.20.30", Required: true, Help: "保存后请同步加入插件设置 extra_fortigate_urls。"},
		{Key: "token", Label: "飞塔 REST API Token", Type: "password", Value: "", Placeholder: func() string {
			if isEdit {
				return "留空保持原 Token 不变（已配置 " + MaskToken(gw.Token) + "）"
			}
			return "粘贴 FortiOS api-nat Token"
		}(), Required: !isEdit},
		{Key: "ca_pem", Label: "飞塔 CA 根证书 PEM（自签名可留空沿用原有）", Type: "textarea", Value: "", Placeholder: "若为自签名证书且尚未保存，请粘贴 -----BEGIN CERTIFICATE-----"},
		{Key: "nat_public_ip", Label: "默认 NAT 公网入口 IP", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.NATPublicIP
			}
			return ""
		}(), ""), Placeholder: "例如 103.10.20.31", Required: true},
		{Key: "internal_cidr", Label: "虚拟机内网 IPv4 网段 (CIDR)", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.InternalCIDR
			}
			return ""
		}(), ""), Placeholder: "例如 100.64.200.0/22（留空沿用全局设置）"},
		{Key: "ext_interface", Label: "外网接口名", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.ExtInterface
			}
			return "port1"
		}(), "port1"), Required: true},
		{Key: "vipgrp_prefix", Label: "VIP 组前缀", Type: "text", Value: val(func() string {
			if gw != nil {
				return gw.VIPGrpPrefix
			}
			return "vipgrp-nat"
		}(), "vipgrp-nat"), Required: true},
		{Key: "inbound_policy_id", Label: "入站放行策略 ID", Type: "number", Value: policyVal, Required: true},
		{Key: "port_range", Label: "随机外网端口池范围", Type: "text", Value: portRangeVal, Required: true},
		{Key: "reserved_ports", Label: "系统保留端口", Type: "text", Value: reservedVal},
		nodeField,
		{Key: "locations", Label: "地域/节点名称关键词自动匹配", Type: "tags", Value: locVal, Placeholder: "例如 香港,HK（按回车确认）", Help: "未显式指定节点 ID 时，自动按节点 Location 或 Name 匹配。"},
		{Key: "enabled", Label: "启用该飞塔网关调度", Type: "bool", Value: enabledVal},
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
		SubmitLabel: "保存网关配置",
		Fields:      fields,
	}
}

func buildDefaultMetaModal(gw *FortiGateway, nodeOpts []sdk.SelectOption) *sdk.ModalSpec {
	nodeField := sdk.FormField{
		Key:     "node_ids",
		Label:   "覆盖绑定计算节点 (留空沿用插件设置 nodes)",
		Type:    "multiselect",
		Value:   strings.Join(gw.NodeIDs, ","),
		Options: nodeOpts,
	}
	if len(nodeOpts) == 0 {
		nodeField.Type = "tags"
		nodeField.Options = nil
	}
	return &sdk.ModalSpec{
		Title:       "配置默认主网关别名与节点绑定",
		Description: "默认主网关的 HTTPS 地址、Token 与默认公网 IP 由「插件设置」托管；此处可设定显示名称、地域及精细化节点/关键词匹配。",
		SubmitLabel: "保存默认网关绑定",
		Fields: []sdk.FormField{
			{Key: "name", Label: "显示名称", Type: "text", Value: gw.Name, Placeholder: "例如 山东主节点-飞塔 (.232)"},
			{Key: "region", Label: "地域标签", Type: "text", Value: gw.Region, Placeholder: "例如 华北-山东"},
			nodeField,
			{Key: "locations", Label: "地域/节点名称关键词", Type: "tags", Value: strings.Join(gw.Locations, ","), Placeholder: "例如 山东,Jinan"},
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
		parts = append(parts, "节点: "+strings.Join(names, ", "))
	}
	if len(gw.Locations) > 0 {
		parts = append(parts, "地域词: "+strings.Join(gw.Locations, ", "))
	}
	if len(parts) == 0 {
		if gw.IsDefault {
			return "全局兜底（所有未专属绑定的节点）"
		}
		return "未绑定节点（仅支持套餐/单机指定）"
	}
	return strings.Join(parts, " | ")
}

func buildAdminPlansTab(cfg *Settings, gws []FortiGateway, tiers map[string]PlanTierRule, pools []PublicIPPool) []sdk.Block {
	var blocks []sdk.Block
	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: "关联套餐配额 · 自动随机锁定固定外部端口",
		Text:  fmt.Sprintf("为套餐勾选/设置配额后，该套餐下每台虚拟机在交付或打开面板时会自动从所属飞塔的端口池随机锁定固定数量的公网端口；支持按套餐指定特定飞塔网关或公网 IP 入口。默认未配置套餐按（%d 固定端口 / %d 白名单）处理。", cfg.DefaultPortQuota, cfg.DefaultWhitelistQuota),
	})

	plans, err := host.Plans()
	if err != nil {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "读取套餐目录失败",
			Text:  err.Error(),
		})
		return blocks
	}
	if len(plans) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "当前系统中暂无可用套餐",
			Text:  "请先在财务后台创建虚拟机套餐，再来此处一键绑定 5 固定端口/3 白名单 或 10 固定端口/5 白名单。",
		})
		return blocks
	}

	gwMap := map[string]FortiGateway{}
	gwOpts := []sdk.SelectOption{{Value: "", Label: "自动按虚拟机 PVE 节点/地域匹配"}}
	for _, g := range gws {
		gwMap[g.ID] = g
		gwOpts = append(gwOpts, sdk.SelectOption{Value: g.ID, Label: fmt.Sprintf("%s (%s)", g.Name, g.NATPublicIP)})
	}

	poolOpts := make([]sdk.SelectOption, 0, len(pools)+len(gws)+1)
	poolOpts = append(poolOpts, sdk.SelectOption{Value: "", Label: "跟随所属飞塔默认入口 IP"})
	seenIP := map[string]bool{}
	for _, g := range gws {
		if g.NATPublicIP != "" && !seenIP[g.NATPublicIP] {
			seenIP[g.NATPublicIP] = true
			poolOpts = append(poolOpts, sdk.SelectOption{Value: g.NATPublicIP, Label: fmt.Sprintf("%s (%s 主入口)", g.NATPublicIP, g.Name)})
		}
	}
	for _, p := range pools {
		if !seenIP[p.IP] {
			seenIP[p.IP] = true
			gwName := p.GatewayID
			if g, ok := gwMap[emptyFallback(p.GatewayID, "default")]; ok {
				gwName = g.Name
			}
			poolOpts = append(poolOpts, sdk.SelectOption{Value: p.IP, Label: fmt.Sprintf("%s (%s / %s)", p.IP, gwName, p.VIPGrpPrefix)})
		}
	}

	rows := make([]sdk.Row, 0, len(plans))
	for _, p := range plans {
		effLabel := fmt.Sprintf("默认 (%d固定端口 / %d白名单)", cfg.DefaultPortQuota, cfg.DefaultWhitelistQuota)
		effSource := "全局默认"
		effTone := "neutral"
		if cfg.DefaultPortQuota == 0 {
			effLabel = "未开启 NAT"
		}
		effPubIP := "按节点/地域自动"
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
				effLabel = "已明确禁用"
				effTone = "danger"
			} else {
				effLabel = emptyFallback(r.Label, fmt.Sprintf("%d 固定端口 / %d 白名单", r.PortQuota, r.WhitelistQuota))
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
			effLabel = "高阶 10固定端口 / 5白名单"
			effSource = "插件勾选 (Pro)"
			effTone = "success"
		} else if cfg.StandardPlans[p.ID] {
			curPorts, curWL = 5, 3
			effLabel = "基础 5固定端口 / 3白名单"
			effSource = "插件勾选 (Standard)"
			effTone = "info"
		}

		subSpec := fmt.Sprintf("%dC / %gG · %s", p.CPUCores, float64(p.MemoryMB)/1024.0, emptyFallback(p.Location, p.GroupName))
		btns := []sdk.Button{
			{
				Label:  "设为 5端口/3IP",
				Action: "plan_set",
				Style:  "secondary",
				Values: map[string]string{
					"plan_id":   p.ID,
					"plan_name": p.Name,
					"ports":     "5",
					"wl":        "3",
					"label":     "基础套餐 (5固定端口 / 3白名单)",
				},
			},
			{
				Label:  "设为 10端口/5IP",
				Action: "plan_set",
				Style:  "primary",
				Values: map[string]string{
					"plan_id":   p.ID,
					"plan_name": p.Name,
					"ports":     "10",
					"wl":        "5",
					"label":     "高阶套餐 (10固定端口 / 5白名单)",
				},
			},
			{
				Label:  "自定义",
				Action: "plan_set",
				Style:  "ghost",
				Values: map[string]string{"plan_id": p.ID, "plan_name": p.Name},
				Modal: &sdk.ModalSpec{
					Title:       "自定义套餐配额 · " + p.Name,
					Description: "端口数填 0 可禁止该套餐客户使用 NAT 端口映射功能。",
					SubmitLabel: "保存规则",
					Fields: []sdk.FormField{
						{Key: "ports", Label: "固定分配外网端口数", Type: "number", Value: strconv.Itoa(curPorts), Required: true},
						{Key: "wl", Label: "源 IP 白名单上限", Type: "number", Value: strconv.Itoa(curWL), Required: true},
						{Key: "gateway_id", Label: "绑定飞塔网关（可选）", Type: "select", Value: curGw, Options: gwOpts},
						{Key: "public_ip", Label: "绑定公网入口 IP（可选）", Type: "select", Value: "", Options: poolOpts},
						{Key: "label", Label: "客户面板展示档位名称", Type: "text", Placeholder: "例如 旗舰独享档 (20固定端口 / 8白名单)"},
					},
				},
			},
		}
		if hasRule {
			btns = append(btns, sdk.Button{
				Label:  "恢复默认",
				Action: "plan_clear",
				Style:  "ghost",
				Values: map[string]string{"plan_id": p.ID},
			})
		}

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: p.Name, Sub: subSpec},
				{Text: effLabel, Tone: effTone},
				{Text: effSource},
				{Text: effPubIP, Mono: true},
			},
			Buttons: btns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   fmt.Sprintf("产品套餐 NAT 配额矩阵（共 %d 个套餐）", len(plans)),
		Columns: []string{"套餐名 / 规格", "生效配额档位", "来源", "目标飞塔 / 入口 IP"},
		Rows:    rows,
	})
	return blocks
}

func buildAdminLedgerTab(cfg *Settings, gws []FortiGateway, states []*ServiceNATState, searchQuery string) []sdk.Block {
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
				Label:       "筛选",
				Type:        "text",
				Value:       searchQuery,
				Placeholder: "搜索主机名、客户邮箱、飞塔网关名、内外网 IP 或固定端口号…",
			},
		},
		Submit: &sdk.Button{
			Label:  "筛选台账",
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
				slotSummary = append(slotSummary, fmt.Sprintf("%s:%d→%d", ProtocolLabel(s.Protocol), s.ExtPort, s.IntPort))
			} else {
				slotSummary = append(slotSummary, fmt.Sprintf("%d(空闲)", s.ExtPort))
			}
		}
		if len(slotSummary) == 0 {
			slotSummary = []string{"暂无槽位"}
		}
		statusLabel, statusTone := "正常同步", "success"
		if st.Suspended {
			statusLabel, statusTone = "已暂停冻结", "warning"
		} else if st.SyncError != "" {
			statusLabel, statusTone = "同步异常", "danger"
		}

		wlSub := "白名单为空(锁定)"
		if len(st.Whitelist) > 0 {
			wlSub = strings.Join(st.Whitelist, ", ")
		}

		gwLabel := emptyFallback(st.GatewayName, gwNames[emptyFallback(st.GatewayID, "default")])
		if gwLabel == "" {
			gwLabel = "默认飞塔网关"
		}

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{
					Text: emptyFallback(st.Hostname, st.ServiceID),
					Sub:  st.UserEmail + " · 点此改外网口",
					Link: "/admin/services?open=" + st.ServiceID,
				},
				{Text: gwLabel, Sub: emptyFallback(st.PublicIP, "未记录")},
				{Text: emptyFallback(st.InternalIP, "未记录"), Mono: true},
				{Text: fmt.Sprintf("%d/%d 已映射 · %d IP", st.MappedCount(), len(st.Slots), len(st.Whitelist)), Sub: wlSub},
				{Text: strings.Join(slotSummary, "  "), Mono: true},
				{Text: statusLabel, Tone: statusTone},
			},
			Buttons: []sdk.Button{
				{
					Label:  "同步飞塔",
					Action: "svc_sync_admin",
					Style:  "secondary",
					Values: map[string]string{"service_id": st.ServiceID},
				},
				{
					Label:        "清空回收",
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
		Title:   fmt.Sprintf("已纳管实例固定端口台账（匹配 %d 台 · 点击实例名可修改外部端口）", len(rows)),
		Columns: []string{"服务器 / 客户", "所属飞塔 / 公网 IP", "内网 IP", "槽位 / 白名单", "固定外网端口详情", "状态"},
		Rows:    rows,
	})

	if rep := loadReconcileReport(); rep != nil {
		repTone := "success"
		if len(rep.OrphanVIPs) > 0 || len(rep.MissingVIPs) > 0 || len(rep.Warnings) > 0 {
			repTone = "warning"
		}
		summary := fmt.Sprintf("扫描 %d 台飞塔 | 一致 VIP：%d 条 | 孤儿 VIP：%d 条 | 缺失 VIP：%d 条", rep.GatewayCount, rep.MatchedCount, len(rep.OrphanVIPs), len(rep.MissingVIPs))
		if len(rep.Warnings) > 0 {
			summary += "\n警告：" + strings.Join(rep.Warnings, "；")
		}
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  repTone,
			Title: fmt.Sprintf("最近全集群对账结果（%s）", rep.ScannedAt),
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
						{Text: o.Name, Mono: true},
						{Text: o.Proto, Tone: "warning"},
						{Text: o.ExtIP + ":" + o.ExtPort, Mono: true},
						{Text: o.IntIP + ":" + o.IntPort, Mono: true},
					},
					Buttons: []sdk.Button{
						{
							Label:   "安全回收",
							Action:  "orphan_cleanup",
							Style:   "danger",
							Confirm: fmt.Sprintf("确认将孤儿 VIP %s 从飞塔「%s」VIP 组移出并删除？", o.Name, gwTitle),
							Values:  map[string]string{"gateway_id": gwID, "vip_name": o.Name, "ext_ip": o.ExtIP},
						},
					},
				})
			}
			blocks = append(blocks, sdk.Block{
				Type:    "table",
				Title:   "飞塔孤儿 VIP（飞塔存在但 KV 台账已无此激活映射）",
				Columns: []string{"所属飞塔", "VIP 对象名", "协议", "公网入口", "内网目标"},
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
						{Text: ms.VIPName, Mono: true},
						{Text: fmt.Sprintf("%s %d → %d", ProtocolLabel(ms.Protocol), ms.ExtPort, ms.IntPort), Mono: true},
					},
					Buttons: []sdk.Button{
						{
							Label:  "一键补齐",
							Action: "svc_sync_admin",
							Style:  "primary",
							Values: map[string]string{"service_id": ms.ServiceID},
						},
					},
				})
			}
			blocks = append(blocks, sdk.Block{
				Type:    "table",
				Title:   "台账缺失 VIP（KV 有已启用映射但飞塔缺少对象）",
				Columns: []string{"所属飞塔", "服务器", "期望 VIP 名", "映射"},
				Rows:    mrows,
			})
		}
	}
	return blocks
}

func buildAdminPoolsTab(cfg *Settings, gws []FortiGateway, pools []PublicIPPool) []sdk.Block {
	var blocks []sdk.Block
	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: "多公网 NAT 入口扩展（支持为每台地域飞塔独立追加备用公网 IP）",
		Text:  "可在下方一键新增某台飞塔的备用公网入口 IP，并在「套餐档位分配」或单台服务器详情页将特定套餐/实例绑定至指定网关或公网 IP。",
	})

	gwOpts := make([]sdk.SelectOption, 0, len(gws))
	gwNames := map[string]string{}
	gwPrimaryIPs := map[string]string{}
	for _, g := range gws {
		gwNames[g.ID] = g.Name
		gwPrimaryIPs[g.ID] = g.NATPublicIP
		gwOpts = append(gwOpts, sdk.SelectOption{Value: g.ID, Label: fmt.Sprintf("%s (%s)", g.Name, g.NATPublicIP)})
	}

	// Merge each gateway's primary NATPublicIP so admins see every FortiGate's primary + extra pools together.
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
			Note:         g.Name + " 主默认入口",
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
		Buttons: []sdk.Button{
			{
				Label:  "新增备用公网入口 IP",
				Action: "pool_add",
				Style:  "primary",
				Modal: &sdk.ModalSpec{
					Title:       "新增 FortiGate NAT 公网入口 IP",
					Description: "需已在目标飞塔外网接口与入站放行策略中规划该公网 IP。",
					SubmitLabel: "保存入口",
					Fields: []sdk.FormField{
						{Key: "gateway_id", Label: "所属飞塔网关", Type: "select", Value: "default", Options: gwOpts, Required: true},
						{Key: "ip", Label: "公网 IPv4", Type: "text", Placeholder: "例如 123.129.211.234", Required: true},
						{Key: "ext_interface", Label: "外网接口名（留空跟随网关）", Type: "text", Placeholder: "例如 port1"},
						{Key: "vipgrp_prefix", Label: "VIP 组前缀（留空自动生成 vipgrp-nat-末段）", Type: "text", Placeholder: "例如 vipgrp-nat-234"},
						{Key: "policy_id", Label: "入站放行策略 ID（留空跟随网关）", Type: "number", Placeholder: strconv.Itoa(cfg.InboundPolicyID)},
						{Key: "note", Label: "备注", Type: "text", Placeholder: "例如 备用出口 / VIP 用户专用"},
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
		used, _ := loadUsedPorts(p.IP)
		isPrimary := p.IP == gwPrimaryIPs[p.GatewayID]
		role := "备用扩展入口"
		tone := "info"
		if isPrimary {
			role = "网关主入口"
			tone = "success"
		}
		var btns []sdk.Button
		if !isPrimary {
			btns = append(btns, sdk.Button{
				Label:   "移除",
				Action:  "pool_delete",
				Style:   "danger",
				Confirm: "确认移除备用入口 " + p.IP + "？仅无已分配固定端口槽位时允许移除。",
				Values:  map[string]string{"gateway_id": p.GatewayID, "ip": p.IP},
			})
		}
		gwTitle := emptyFallback(gwNames[p.GatewayID], p.GatewayID)
		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: gwTitle},
				{Text: p.IP, Mono: true, Sub: p.Note},
				{Text: role, Tone: tone},
				{Text: p.ExtInterface + " / Policy #" + strconv.Itoa(p.PolicyID)},
				{Text: p.VIPGrpPrefix, Mono: true},
				{Text: fmt.Sprintf("%d 个已分配", len(used))},
			},
			Buttons: btns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   "各飞塔 NAT 公网入口 IP 池清单",
		Columns: []string{"所属飞塔", "公网 IP", "角色", "接口 / 策略", "VIPGrp 前缀", "端口占用"},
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
