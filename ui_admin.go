package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

func handleAdminPage(cfg *Settings, req *sdk.Request) *sdk.Response {
	activeTab := TrimInput(req.Input, "tab")
	searchQuery := TrimInput(req.Input, "query")
	staffLabel := actorName(req)

	if req.Action != "" && req.Action != "refresh" && req.Action != "ledger_search" && req.Actor.Type != "staff" {
		return &sdk.Response{UserError: "仅管理员账号可执行后台配置变更"}
	}

	switch req.Action {
	case "", "refresh":
		if activeTab == "" {
			activeTab = "overview"
		}
		return renderAdminPage(cfg, activeTab, searchQuery, nil, "")

	case "health_check":
		snap := RunHealthCheck(cfg)
		tone := "success"
		msg := fmt.Sprintf("飞塔 %s (%s) 连接正常，托管 VIP %d 条", snap.Hostname, snap.Version, snap.ManagedVIPs)
		if !snap.OK {
			tone = "danger"
			msg = "飞塔连通性检查失败：" + snap.Error
		}
		return renderAdminPage(cfg, "overview", searchQuery, &sdk.Notice{Tone: tone, Text: msg}, "health check ok="+strconv.FormatBool(snap.OK))

	case "reconcile_scan":
		rep, err := ScanReconcile(cfg)
		if err != nil {
			return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "danger", Text: "全局对账扫描失败：" + err.Error()}, "")
		}
		tone := "success"
		msg := fmt.Sprintf("对账完成：已核对 %d 条一致，发现孤儿 VIP %d 条、缺失 %d 条", rep.MatchedCount, len(rep.OrphanVIPs), len(rep.MissingVIPs))
		if len(rep.OrphanVIPs) > 0 || len(rep.MissingVIPs) > 0 {
			tone = "warning"
		}
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: tone, Text: msg}, "reconcile scan")

	case "orphan_cleanup":
		vipName := TrimInput(req.Input, "vip_name")
		extIP := TrimInput(req.Input, "ext_ip")
		if extIP == "" {
			extIP = cfg.NATPublicIP
		}
		if err := CleanupOrphanVIP(cfg, vipName, extIP, staffLabel); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		_, _ = ScanReconcile(cfg)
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
		_, _ = ScanReconcile(cfg)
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
		_, _ = ScanReconcile(cfg)
		return renderAdminPage(cfg, "ledger", searchQuery, &sdk.Notice{Tone: "warning", Text: "已强制销毁该实例全部 VIP 并释放全部固定端口租约"}, "admin purge "+sid)

	case "pool_add":
		ip, err := ValidatePublicIPv4(TrimInput(req.Input, "ip"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		extIntf := TrimInput(req.Input, "ext_interface")
		if extIntf == "" {
			extIntf = cfg.ExtInterface
		}
		prefix := TrimInput(req.Input, "vipgrp_prefix")
		if prefix == "" {
			parts := strings.Split(ip, ".")
			prefix = "vipgrp-nat-" + parts[3]
		}
		policyID := cfg.InboundPolicyID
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
			if p.IP == ip {
				return &sdk.Response{UserError: fmt.Sprintf("公网 IP %s 已存在", ip)}
			}
		}
		pools = append(pools, PublicIPPool{
			IP:           ip,
			ExtInterface: extIntf,
			VIPGrpPrefix: prefix,
			PolicyID:     policyID,
			Enabled:      true,
			Note:         note,
		})
		if err := saveIPPools(pools); err != nil {
			return &sdk.Response{UserError: "保存公网 IP 池失败：" + err.Error()}
		}
		appendAuditLog(staffLabel, "", ip, "新增入口池", fmt.Sprintf("%s (%s)", ip, prefix), "success")
		return renderAdminPage(cfg, "pools", searchQuery, &sdk.Notice{Tone: "success", Text: fmt.Sprintf("已新增公网 NAT 入口 %s（组 %s）", ip, prefix)}, "pool add "+ip)

	case "pool_delete":
		ip := TrimInput(req.Input, "ip")
		if ip == cfg.NATPublicIP {
			return &sdk.Response{UserError: "默认主公网入口不能直接删除，请先在插件设置中更换默认值"}
		}
		used, _ := loadUsedPorts(ip)
		if len(used) > 0 {
			return &sdk.Response{UserError: fmt.Sprintf("入口 %s 仍有 %d 个已分配固定端口，请先清理后再移除", ip, len(used))}
		}
		pools := loadIPPools(cfg)
		var next []PublicIPPool
		for _, p := range pools {
			if p.IP != ip {
				next = append(next, p)
			}
		}
		if err := saveIPPools(next); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		appendAuditLog(staffLabel, "", ip, "删除入口池", ip, "warning")
		return renderAdminPage(cfg, "pools", searchQuery, &sdk.Notice{Tone: "warning", Text: "已移除备用公网入口 " + ip}, "pool delete "+ip)
	}

	return renderAdminPage(cfg, "overview", searchQuery, nil, "")
}

func renderAdminPage(cfg *Settings, activeTab, searchQuery string, notice *sdk.Notice, audit string) *sdk.Response {
	states, _ := loadAllServiceStates()
	tiers := loadPlanTiers()
	pools := loadIPPools(cfg)
	health := loadHealthSnapshot()
	if health == nil && cfg.ReadyForAPI() == nil {
		health = RunHealthCheck(cfg)
	}

	totalSlots := 0
	totalMapped := 0
	totalWhitelist := 0
	for _, st := range states {
		totalSlots += len(st.Slots)
		totalMapped += st.MappedCount()
		totalWhitelist += len(st.Whitelist)
	}

	apiStatus := "待配置连接"
	apiTone := "warning"
	subText := "请先在「插件配置」填写飞塔 HTTPS 地址与 REST API Token"
	if cfg.ReadyForAPI() == nil {
		if health != nil && health.OK {
			apiStatus = fmt.Sprintf("在线 · %s (%s)", emptyFallback(health.Hostname, "FortiGate"), emptyFallback(health.Version, "v7.4+"))
			apiTone = "success"
			subText = fmt.Sprintf("入站策略 Policy #%d · 主入口 %s · 随机端口池 %d–%d（外网端口仅管理员可改）", cfg.InboundPolicyID, cfg.NATPublicIP, cfg.PortMin, cfg.PortMax)
		} else if health != nil && health.Error != "" {
			apiStatus = "连接异常 · 需排查 TLS/Token"
			apiTone = "danger"
			subText = health.Error
		} else {
			apiStatus = "就绪（点击测试连接）"
			apiTone = "info"
		}
	}

	hero := &sdk.HeroSpec{
		Icon:        "Shield",
		Eyebrow:     "FortiGate VM REST API 管理后台",
		Title:       "飞塔 NAT 固定端口与白名单总控台",
		Subtitle:    subText,
		StatusLabel: apiStatus,
		StatusTone:  apiTone,
		Badges:      []string{"10000-65535 固定随机分配", "客户仅改内网口", "管理员独控外网口", "900 VIP/组自动分桶"},
		Metrics: []sdk.HeroMetric{
			{
				Label: "已分配固定外网槽位",
				Value: fmt.Sprintf("%d 个 (%d 激活)", totalSlots, totalMapped),
				Sub:   fmt.Sprintf("纳管 %d 台实例 · 白名单 %d 条", len(states), totalWhitelist),
				Tone:  "info",
			},
			{
				Label: "端口池可用空间",
				Value: fmt.Sprintf("%d 个总端口", cfg.PortMax-cfg.PortMin+1),
				Sub:   fmt.Sprintf("区间 %d–%d", cfg.PortMin, cfg.PortMax),
				Tone:  "success",
			},
			{
				Label: "默认公网入口 IP",
				Value: cfg.NATPublicIP,
				Sub:   fmt.Sprintf("接口 %s · 共 %d 个入口", cfg.ExtInterface, len(pools)),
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
				Label:  "测试飞塔连接",
				Action: "health_check",
				Style:  "primary",
			},
			{
				Label:  "全量对账扫描",
				Action: "reconcile_scan",
				Style:  "secondary",
			},
			{
				Label:  "刷新工作台",
				Action: "refresh",
				Values: map[string]string{"tab": activeTab},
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
						Label:  "网关状态与审计",
						Icon:   "CheckCircle",
						Blocks: buildAdminOverviewTab(cfg, health),
					},
					{
						ID:     "plans",
						Label:  "套餐档位分配",
						Icon:   "Grid",
						Badge:  strconv.Itoa(len(tiers) + len(cfg.StandardPlans) + len(cfg.ProPlans)),
						Blocks: buildAdminPlansTab(cfg, tiers, pools),
					},
					{
						ID:     "ledger",
						Label:  "全网槽位与对账",
						Icon:   "List",
						Badge:  strconv.Itoa(totalSlots),
						Blocks: buildAdminLedgerTab(cfg, states, searchQuery),
					},
					{
						ID:     "pools",
						Label:  "公网入口 IP 池",
						Icon:   "Globe",
						Badge:  strconv.Itoa(len(pools)),
						Blocks: buildAdminPoolsTab(cfg, pools),
					},
				},
			},
		},
		Notice: notice,
		Audit:  audit,
	}
}

func buildAdminOverviewTab(cfg *Settings, health *FortiHealthSnapshot) []sdk.Block {
	var blocks []sdk.Block
	if cfg.ReadyForAPI() != nil {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "三步极速完成管理员上线配置",
			Text:  "1. 打开「插件管理 → 飞塔 NAT 端口映射 → 设置」填入飞塔 HTTPS 地址与 REST API Token。\n2. 若飞塔使用自签名证书，运行仓库 scripts/setup-fortigate-tls 生成带 IP SAN 的证书并把 CA PEM 贴入「飞塔 CA 根证书」。\n3. 在设置或本页「套餐档位分配」勾选「基础(5固定端口/3白名单)」与「高阶(10固定端口/5白名单)」。开通服务或打开面板时将自动分配不可由客户改动的固定外网端口。",
		})
	} else if health != nil && !health.OK {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "danger",
			Title: "飞塔网关 API 探活未通过",
			Text:  health.Error,
		})
	}

	hItems := []sdk.KV{
		{Label: "飞塔 API 地址", Value: emptyFallback(cfg.FortigateURL, "未填写"), Mono: true},
		{Label: "VDOM / 外网接口", Value: cfg.FortigateVDOM + " / " + cfg.ExtInterface},
		{Label: "随机外部端口池", Value: fmt.Sprintf("%d–%d（外部端口仅管理员可改）", cfg.PortMin, cfg.PortMax), Mono: true},
		{Label: "入站放行策略 ID", Value: strconv.Itoa(cfg.InboundPolicyID)},
		{Label: "无白名单安全锁闭", Value: boolText(cfg.RequireWhitelistBeforeOpen, "已启用 (192.0.2.1)", "未启用（请谨慎）"), Tone: boolTone(cfg.RequireWhitelistBeforeOpen)},
	}
	if health != nil {
		hItems = append(hItems,
			sdk.KV{Label: "飞塔设备名 / 版本", Value: emptyFallback(health.Hostname+" "+health.Version, "未知")},
			sdk.KV{Label: "托管 NAT VIP / 全部 VIP", Value: fmt.Sprintf("%d / %d 条", health.ManagedVIPs, health.TotalVIPs)},
			sdk.KV{Label: "VIPGrp 分桶容量", Value: emptyFallback(strings.Join(health.BucketSummaries, "；"), "将在首条映射开启时自动初始化")},
			sdk.KV{Label: "最近探活时间", Value: health.CheckedAt},
		)
	}
	blocks = append(blocks, sdk.Block{
		Type:  "kv",
		Title: "网关运行态健康摘要",
		Items: hItems,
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
					{Text: a.Actor},
					{Text: emptyFallback(a.Hostname, emptyFallback(a.ServiceID, "全局")), Mono: true},
					{Text: a.Action, Tone: emptyFallback(a.Tone, "info")},
					{Text: a.Detail},
				},
			})
		}
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   "近期 NAT 操作审计流水",
			Columns: []string{"时间", "执行者", "目标", "动作", "详情"},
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

func buildAdminPlansTab(cfg *Settings, tiers map[string]PlanTierRule, pools []PublicIPPool) []sdk.Block {
	var blocks []sdk.Block
	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: "关联套餐配额 · 自动随机锁定固定外部端口",
		Text:  fmt.Sprintf("为套餐勾选/设置配额后，该套餐下每台虚拟机在交付或打开面板时会自动从 %d–%d 随机锁定固定数量的公网端口（例如 5 个或 10 个）；客户只能改内网映射端口，外网端口仅限管理员在服务器详情页修改。未单独配置的套餐按默认配额（%d 固定端口 / %d 白名单）处理。", cfg.PortMin, cfg.PortMax, cfg.DefaultPortQuota, cfg.DefaultWhitelistQuota),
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

	poolOpts := make([]sdk.SelectOption, 0, len(pools)+1)
	poolOpts = append(poolOpts, sdk.SelectOption{Value: "", Label: fmt.Sprintf("跟随默认入口 (%s)", cfg.NATPublicIP)})
	for _, p := range pools {
		poolOpts = append(poolOpts, sdk.SelectOption{Value: p.IP, Label: p.IP + " (" + p.VIPGrpPrefix + ")"})
	}

	rows := make([]sdk.Row, 0, len(plans))
	for _, p := range plans {
		effLabel := fmt.Sprintf("默认 (%d固定端口 / %d白名单)", cfg.DefaultPortQuota, cfg.DefaultWhitelistQuota)
		effSource := "全局默认"
		effTone := "neutral"
		if cfg.DefaultPortQuota == 0 {
			effLabel = "未开启 NAT"
		}
		effPubIP := cfg.NATPublicIP
		curPorts := cfg.DefaultPortQuota
		curWL := cfg.DefaultWhitelistQuota
		hasRule := false

		if r, ok := tiers[p.ID]; ok {
			hasRule = true
			curPorts, curWL = r.PortQuota, r.WhitelistQuota
			effSource = "工作台覆盖"
			if r.PortQuota <= 0 {
				effLabel = "已明确禁用"
				effTone = "danger"
			} else {
				effLabel = emptyFallback(r.Label, fmt.Sprintf("%d 固定端口 / %d 白名单", r.PortQuota, r.WhitelistQuota))
				effTone = "success"
			}
			if r.PublicIP != "" {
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
						{Key: "public_ip", Label: "绑定公网入口 IP", Type: "select", Value: "", Options: poolOpts},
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
		Columns: []string{"套餐名 / 规格", "生效配额档位", "来源", "入口 IP"},
		Rows:    rows,
	})
	return blocks
}

func buildAdminLedgerTab(cfg *Settings, states []*ServiceNATState, searchQuery string) []sdk.Block {
	var blocks []sdk.Block

	blocks = append(blocks, sdk.Block{
		Type: "form",
		Fields: []sdk.FormField{
			{
				Key:         "query",
				Label:       "筛选",
				Type:        "text",
				Value:       searchQuery,
				Placeholder: "搜索主机名、客户邮箱、内网 IP 或任意固定公网端口号…",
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

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{
					Text: emptyFallback(st.Hostname, st.ServiceID),
					Sub:  st.UserEmail + " · 点此进入单机改外口",
					Link: "/admin/services?open=" + st.ServiceID,
				},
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
		Title:   fmt.Sprintf("已纳管实例固定端口台账（匹配 %d 台 · 点击实例名可修改其外部端口）", len(rows)),
		Columns: []string{"服务器 / 客户", "内网 IP", "槽位 / 白名单", "固定外网端口详情", "状态"},
		Rows:    rows,
	})

	if rep := loadReconcileReport(); rep != nil {
		repTone := "success"
		if len(rep.OrphanVIPs) > 0 || len(rep.MissingVIPs) > 0 {
			repTone = "warning"
		}
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  repTone,
			Title: fmt.Sprintf("最近全局对账结果（%s）", rep.ScannedAt),
			Text:  fmt.Sprintf("一致 VIP：%d 条   |   飞塔孤儿 VIP：%d 条   |   飞塔缺失 VIP：%d 条", rep.MatchedCount, len(rep.OrphanVIPs), len(rep.MissingVIPs)),
		})
		if len(rep.OrphanVIPs) > 0 {
			orows := make([]sdk.Row, 0, len(rep.OrphanVIPs))
			for _, o := range rep.OrphanVIPs {
				orows = append(orows, sdk.Row{
					Cells: []sdk.Cell{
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
							Confirm: fmt.Sprintf("确认将孤儿 VIP %s 从飞塔 VIP 组移出并删除？", o.Name),
							Values:  map[string]string{"vip_name": o.Name, "ext_ip": o.ExtIP},
						},
					},
				})
			}
			blocks = append(blocks, sdk.Block{
				Type:    "table",
				Title:   "飞塔孤儿 VIP（飞塔存在但 KV 台账已无此激活映射）",
				Columns: []string{"VIP 对象名", "协议", "公网入口", "内网目标"},
				Rows:    orows,
			})
		}
		if len(rep.MissingVIPs) > 0 {
			mrows := make([]sdk.Row, 0, len(rep.MissingVIPs))
			for _, ms := range rep.MissingVIPs {
				mrows = append(mrows, sdk.Row{
					Cells: []sdk.Cell{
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
				Columns: []string{"服务器", "期望 VIP 名", "映射"},
				Rows:    mrows,
			})
		}
	}
	return blocks
}

func buildAdminPoolsTab(cfg *Settings, pools []PublicIPPool) []sdk.Block {
	var blocks []sdk.Block
	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: "多公网 NAT 入口扩展（例如 .233 主入口 + .234–.238 备用公网 IP）",
		Text:  "可在下方一键新增备用公网入口，并在「套餐档位分配」或单台服务器详情页将特定套餐或实例路由至指定公网 IP，确保单 IP 端口与 VIP 组容量从容扩展。",
	})

	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Buttons: []sdk.Button{
			{
				Label:  "新增备用公网入口 IP",
				Action: "pool_add",
				Style:  "primary",
				Modal: &sdk.ModalSpec{
					Title:       "新增 FortiGate NAT 公网入口 IP",
					Description: "需已在飞塔对应外网接口与入站策略中规划该公网 IP。",
					SubmitLabel: "保存入口",
					Fields: []sdk.FormField{
						{Key: "ip", Label: "公网 IPv4", Type: "text", Placeholder: "例如 123.129.211.234", Required: true},
						{Key: "ext_interface", Label: "外网接口名", Type: "text", Value: cfg.ExtInterface, Required: true},
						{Key: "vipgrp_prefix", Label: "VIP 组前缀（留空自动生成 vipgrp-nat-末段）", Type: "text", Placeholder: "例如 vipgrp-nat-234"},
						{Key: "policy_id", Label: "入站放行策略 ID", Type: "number", Value: strconv.Itoa(cfg.InboundPolicyID)},
						{Key: "note", Label: "备注", Type: "text", Placeholder: "例如 备用出口/VIP 用户专用"},
					},
				},
			},
		},
	})

	sort.SliceStable(pools, func(i, j int) bool {
		if pools[i].IP == cfg.NATPublicIP {
			return true
		}
		if pools[j].IP == cfg.NATPublicIP {
			return false
		}
		return pools[i].IP < pools[j].IP
	})

	rows := make([]sdk.Row, 0, len(pools))
	for _, p := range pools {
		used, _ := loadUsedPorts(p.IP)
		role := "备用入口"
		tone := "info"
		if p.IP == cfg.NATPublicIP {
			role = "主默认入口"
			tone = "success"
		}
		var btns []sdk.Button
		if p.IP != cfg.NATPublicIP {
			btns = append(btns, sdk.Button{
				Label:   "移除",
				Action:  "pool_delete",
				Style:   "danger",
				Confirm: "确认移除备用入口 " + p.IP + "？仅无已分配固定端口槽位时允许移除。",
				Values:  map[string]string{"ip": p.IP},
			})
		}
		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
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
		Title:   "已登记 NAT 公网入口清单",
		Columns: []string{"公网 IP", "角色", "接口 / 策略", "VIPGrp 前缀", "端口占用"},
		Rows:    rows,
	})
	return blocks
}

func matchesServiceQuery(st *ServiceNATState, q string) bool {
	if strings.Contains(strings.ToLower(st.Hostname), q) ||
		strings.Contains(strings.ToLower(st.UserEmail), q) ||
		strings.Contains(strings.ToLower(st.InternalIP), q) ||
		strings.Contains(strings.ToLower(st.ServiceID), q) {
		return true
	}
	for _, s := range st.Slots {
		if strings.Contains(strconv.Itoa(s.ExtPort), q) ||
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
