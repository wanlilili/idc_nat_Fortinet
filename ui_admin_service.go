package main

import (
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

func handleAdminServicePanel(cfg *Settings, req *sdk.Request) *sdk.Response {
	if req.Service == nil {
		return &sdk.Response{Hidden: true}
	}
	svc := req.Service
	staffLabel := actorName(req)
	activeTab := TrimInput(req.Input, "tab")

	// Defense in depth: non-staff actor can never mutate external ports or admin overrides.
	if req.Action != "" && req.Action != "refresh" && req.Action != "copy" && req.Actor.Type != "staff" {
		return &sdk.Response{UserError: "仅管理员账号可执行此操作"}
	}

	switch req.Action {
	case "", "refresh", "copy":
		if _, err := EnsureServiceSlots(cfg, svc, "admin:panel"); err != nil {
			host.Log("warn", "admin ensure slots: "+err.Error())
		}
		if activeTab == "" {
			activeTab = "ports"
		}
		return renderAdminServicePanel(cfg, svc, activeTab, nil, "")

	case "admin_ensure_slots":
		added, err := EnsureServiceSlots(cfg, svc, staffLabel)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		msg := "端口槽位已满足当前套餐配额，无需补充"
		if added > 0 {
			msg = fmt.Sprintf("已补充分配 %d 个公网端口槽位", added)
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{Tone: "success", Text: msg}, "admin ensure slots")

	case "admin_slot_add":
		extPortStr := ""
		if TrimInput(req.Input, "port_mode") == "custom" || TrimInput(req.Input, "ext_port") != "" {
			extPortStr = TrimInput(req.Input, "ext_port")
		}
		s, err := AdminAddSlot(cfg, svc, staffLabel, extPortStr)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已新增固定公网端口槽位：%s:%d", s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin add slot %s:%d", s.ExtIP, s.ExtPort))

	case "admin_slot_change_ext":
		slotID := TrimInput(req.Input, "slot_id")
		reroll := strings.EqualFold(TrimInput(req.Input, "ext_mode"), "reroll")
		newPort := 0
		if !reroll {
			var err error
			newPort, err = strconv.Atoi(TrimInput(req.Input, "ext_port"))
			if err != nil {
				return &sdk.Response{UserError: "公网端口号必须是整数"}
			}
		}
		s, oldPort, err := AdminChangeSlotExtPort(cfg, svc, staffLabel, slotID, newPort, reroll)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		msg := fmt.Sprintf("公网端口已由 %d 调整为 %s:%d", oldPort, s.ExtIP, s.ExtPort)
		auditVerb := "admin change extport"
		if reroll {
			msg = fmt.Sprintf("公网端口已由 %d 重新随机分配为 %s:%d", oldPort, s.ExtIP, s.ExtPort)
			auditVerb = "admin reroll"
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: msg,
		}, fmt.Sprintf("%s %d->%d", auditVerb, oldPort, s.ExtPort))

	case "admin_slot_reroll":
		slotID := TrimInput(req.Input, "slot_id")
		s, oldPort, err := AdminChangeSlotExtPort(cfg, svc, staffLabel, slotID, 0, true)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("公网端口已由 %d 重新随机分配为 %s:%d", oldPort, s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin reroll %d->%d", oldPort, s.ExtPort))

	case "admin_reroll_all":
		n, err := AdminRerollAllSlots(cfg, svc, staffLabel)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已为当前实例重新分配全部 %d 个公网端口", n),
		}, "admin reroll all "+svc.ID)

	case "admin_slot_delete":
		s, err := AdminDeleteSlot(cfg, svc.ID, svc.Hostname, staffLabel, TrimInput(req.Input, "slot_id"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已删除公网端口槽位：%s:%d", s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin delete slot %s:%d", s.ExtIP, s.ExtPort))

	case "slot_bind":
		if strings.EqualFold(TrimInput(req.Input, "preset"), "unbind") || strings.EqualFold(TrimInput(req.Input, "bind_op"), "unbind") {
			s, err := UnbindSlot(cfg, svc, staffLabel, true, TrimInput(req.Input, "slot_id"))
			if err != nil {
				return &sdk.Response{UserError: err.Error()}
			}
			return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
				Tone: "warning",
				Text: fmt.Sprintf("已停用 %s:%d 的转发规则", s.ExtIP, s.ExtPort),
			}, fmt.Sprintf("admin unbind %s:%d", s.ExtIP, s.ExtPort))
		}
		s, err := BindSlot(cfg, svc, staffLabel, true, req.Input)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("转发规则已更新：%s:%d 转至 %s:%d", s.ExtIP, s.ExtPort, s.IntIP, s.IntPort),
		}, fmt.Sprintf("admin bind %s:%d->%d", s.ExtIP, s.ExtPort, s.IntPort))

	case "slot_unbind":
		s, err := UnbindSlot(cfg, svc, staffLabel, true, TrimInput(req.Input, "slot_id"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已停用 %s:%d 的转发规则", s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin unbind %s:%d", s.ExtIP, s.ExtPort))

	case "wl_add":
		ip := TrimInput(req.Input, "ip")
		if err := AddWhitelistIP(cfg, svc, staffLabel, true, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "whitelist", &sdk.Notice{
			Tone: "success",
			Text: "已添加白名单地址：" + ip,
		}, "admin whitelist add "+ip)

	case "wl_remove":
		ip := TrimInput(req.Input, "ip")
		if err := RemoveWhitelistIP(cfg, svc, staffLabel, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "whitelist", &sdk.Notice{
			Tone: "warning",
			Text: "已移除白名单地址：" + ip,
		}, "admin whitelist remove "+ip)

	case "wl_replace":
		if err := ReplaceWhitelistIPs(cfg, svc, staffLabel, true, TrimInput(req.Input, "ips")); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "whitelist", &sdk.Notice{
			Tone: "success",
			Text: "访问白名单已批量更新",
		}, "admin whitelist replace")

	case "svc_sync":
		if err := SyncServiceToFortiGate(cfg, svc, staffLabel); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: "已完成当前实例网关规则同步",
		}, "admin sync "+svc.ID)

	case "admin_override":
		disabled := TrimInput(req.Input, "disabled") == "true"
		ports, err1 := strconv.Atoi(TrimInput(req.Input, "port_quota"))
		wl, err2 := strconv.Atoi(TrimInput(req.Input, "whitelist_quota"))
		if err1 != nil || err2 != nil || ports < 0 || ports > 1000 || wl < 0 || wl > 200 {
			return &sdk.Response{UserError: "端口配额需在 0–1000，白名单配额需在 0–200"}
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
				return &sdk.Response{UserError: err.Error()}
			}
			pubIP = norm
		}
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		if gwID != "" && len(st.Slots) > 0 {
			curGwID := emptyFallback(st.GatewayID, "default")
			if gwID != curGwID {
				return &sdk.Response{UserError: "当前实例已有固定端口槽位，请先清空全部槽位后再切换网关节点"}
			}
		}
		st.Override = &QuotaOverride{
			Disabled:       disabled,
			PortQuota:      ports,
			WhitelistQuota: wl,
			GatewayID:      gwID,
			PublicIP:       pubIP,
			UpdatedBy:      staffLabel,
			UpdatedAt:      nowUTC().Format("2006-01-02 15:04:05 UTC"),
		}
		if err := saveServiceState(st); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		added, _ := EnsureServiceSlots(cfg, svc, staffLabel)
		desc := fmt.Sprintf("专属配额 %d 端口 · %d 白名单 · gw=%s", ports, wl, emptyFallback(gwID, "auto"))
		host.Audit("nat.service.override", "service", svc.ID, desc, "ok")
		appendAuditLogWithGw(staffLabel, svc.ID, svc.Hostname, gwID, gwID, "单机专属配额", desc, "info")
		msg := "已保存实例专属配额配置"
		if added > 0 {
			msg = fmt.Sprintf("已保存专属配额并自动补充 %d 个公网端口", added)
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{Tone: "success", Text: msg}, "admin override "+svc.ID)

	case "admin_override_clear":
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		st.Override = nil
		if err := saveServiceState(st); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		appendAuditLog(staffLabel, svc.ID, svc.Hostname, "清除专属配额", "恢复继承套餐默认配额", "info")
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "info",
			Text: "已清除实例专属配额，恢复继承套餐默认设置",
		}, "admin override clear "+svc.ID)

	case "svc_purge_admin":
		if err := terminateServiceNAT(cfg, svc); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "warning",
			Text: "已清理该实例全部转发规则并回收固定端口租约",
		}, "admin purge "+svc.ID)
	}

	return renderAdminServicePanel(cfg, svc, "ports", nil, "")
}

func renderAdminServicePanel(cfg *Settings, svc *sdk.Service, activeTab string, notice *sdk.Notice, audit string) *sdk.Response {
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return &sdk.Response{UserError: err.Error()}
	}
	gws := loadAllGateways(cfg)
	tiers := loadPlanTiers()
	gw, eq, pools, ctxErr := resolveServiceContext(cfg, svc, st)
	if gw == nil && st.GatewayID != "" {
		if fGw, ok := findGatewayByID(cfg, st.GatewayID); ok {
			gw = fGw
			pools = loadIPPoolsForGateway(cfg, gw)
			eq = ResolveQuotaForGateway(cfg, svc, gw, tiers, st.Override, pools)
		}
	}
	if pools == nil {
		pools = loadIPPools(cfg)
	}

	intIPDisplay := "未识别"
	if ip, err := SelectInternalIPv4ForGateway(svc, cfg, gw); err == nil {
		intIPDisplay = ip
	} else if st.InternalIP != "" {
		intIPDisplay = st.InternalIP
	}

	gwOpts := []sdk.SelectOption{{Value: "", Label: "自动按计算节点与地域匹配"}}
	gwMap := map[string]FortiGateway{}
	for _, g := range gws {
		gwMap[g.ID] = g
		gwOpts = append(gwOpts, sdk.SelectOption{Value: g.ID, Label: g.Name + " · " + g.NATPublicIP})
	}

	allPools := loadIPPools(cfg)
	poolOpts := []sdk.SelectOption{{Value: "", Label: "跟随所属网关默认入口"}}
	seenPoolIP := map[string]bool{}
	for _, g := range gws {
		if g.NATPublicIP != "" && !seenPoolIP[g.NATPublicIP] {
			seenPoolIP[g.NATPublicIP] = true
			poolOpts = append(poolOpts, sdk.SelectOption{Value: g.NATPublicIP, Label: g.NATPublicIP + " · " + g.Name})
		}
	}
	for _, p := range allPools {
		if !seenPoolIP[p.IP] {
			seenPoolIP[p.IP] = true
			gTitle := emptyFallback(gwMap[emptyFallback(p.GatewayID, "default")].Name, p.GatewayID)
			poolOpts = append(poolOpts, sdk.SelectOption{Value: p.IP, Label: p.IP + " · " + gTitle})
		}
	}

	curGwOverride := ""
	curPubOverride := ""
	curDis := "false"
	curPorts := eq.PortQuota
	curWL := eq.WhitelistQuota
	if st.Override != nil {
		curGwOverride = st.Override.GatewayID
		curPubOverride = st.Override.PublicIP
		if st.Override.Disabled {
			curDis = "true"
		}
		curPorts = st.Override.PortQuota
		curWL = st.Override.WhitelistQuota
	}

	overrideModal := &sdk.ModalSpec{
		Title:       "调整实例配额 · " + svc.Hostname,
		Description: "调高端口配额后将自动补充随机端口；已有端口槽位时切换网关需先清空槽位。",
		SubmitLabel: "保存配置",
		Fields: []sdk.FormField{
			{Key: "disabled", Label: "禁用端口映射功能", Type: "bool", Value: curDis},
			{Key: "port_quota", Label: "公网端口数上限", Type: "number", Value: strconv.Itoa(curPorts), Required: true},
			{Key: "whitelist_quota", Label: "源 IP 白名单上限", Type: "number", Value: strconv.Itoa(curWL), Required: true},
			{Key: "gateway_id", Label: "指定所属网关", Type: "select", Value: curGwOverride, Options: gwOpts},
			{Key: "public_ip", Label: "指定公网入口地址", Type: "select", Value: curPubOverride, Options: poolOpts},
		},
	}

	minP, maxP := cfg.PortMin, cfg.PortMax
	if gw != nil {
		minP, maxP = gw.EffectivePortRange()
	}
	addSlotModal := &sdk.ModalSpec{
		Title:       "新增公网端口槽位 · " + svc.Hostname,
		Description: "支持从端口池随机分配空闲端口，或指定确切的公网端口号。",
		SubmitLabel: "确认添加",
		Fields: []sdk.FormField{
			{
				Key:      "port_mode",
				Label:    "分配方式",
				Type:     "select",
				Value:    "auto",
				Required: true,
				Options: []sdk.SelectOption{
					{Value: "auto", Label: fmt.Sprintf("从 %d–%d 随机分配", minP, maxP)},
					{Value: "custom", Label: "手动指定公网端口"},
				},
			},
			{
				Key:         "ext_port",
				Label:       "公网端口号",
				Type:        "number",
				Placeholder: "填写 1–65535 之间未被占用的端口",
				DependsOn:   &sdk.FieldDependency{Field: "port_mode", Equals: "custom"},
			},
		},
	}

	addWLModal := buildAddWhitelistModal(eq, len(st.Whitelist))

	apiReady := gw != nil && gw.ReadyForAPI() == nil
	var topBtns []sdk.Button
	topBtns = append(topBtns,
		sdk.Button{Label: "新增公网端口", Action: "admin_slot_add", Style: "primary", Modal: addSlotModal, Disabled: gw == nil, DisabledReason: eq.DisabledReason},
		sdk.Button{Label: "补齐配额", Action: "admin_ensure_slots", Style: "secondary", Disabled: gw == nil, DisabledReason: eq.DisabledReason},
		sdk.Button{Label: "调整配额", Action: "admin_override", Style: "secondary", Modal: overrideModal},
	)
	var moreMenu []sdk.Button
	if apiReady && st.MappedCount() > 0 {
		moreMenu = append(moreMenu, sdk.Button{Label: "同步规则", Action: "svc_sync"})
	}
	if len(st.Slots) > 0 {
		moreMenu = append(moreMenu, sdk.Button{
			Label:        "重随全部外网端口",
			Action:       "admin_reroll_all",
			Style:        "danger",
			ConfirmInput: "REROLL",
		})
	}
	if st.Override != nil {
		moreMenu = append(moreMenu, sdk.Button{Label: "清除专属配额", Action: "admin_override_clear"})
	}
	if len(st.Slots) > 0 {
		moreMenu = append(moreMenu, sdk.Button{
			Label:        "清空全部槽位",
			Action:       "svc_purge_admin",
			Style:        "danger",
			ConfirmInput: "PURGE",
		})
	}
	if len(moreMenu) > 0 {
		topBtns = append(topBtns, sdk.Button{
			Label:  "更多操作",
			Action: "admin_svc_menu",
			Style:  "ghost",
			Menu:   moreMenu,
		})
	}

	gwDisplay := "未绑定网关"
	gwTone := "warning"
	if gw != nil {
		gwDisplay = gw.Name
		gwTone = boolTone(apiReady)
	}
	kvSummary := []sdk.KV{
		{Label: "所属网关", Value: gwDisplay, Tone: gwTone},
		{Label: "生效档位", Value: emptyFallback(eq.TierLabel, eq.DisabledReason), Tone: boolTone(eq.Enabled)},
		{Label: "公网入口地址", Value: emptyFallback(eq.PublicIP, "未配置"), Mono: true},
		{Label: "实例内网地址", Value: intIPDisplay, Mono: true},
		{Label: "端口与白名单", Value: fmt.Sprintf("槽位 %d/%d · 已启用 %d · 白名单 %d/%d", len(st.Slots), eq.PortQuota, st.MappedCount(), len(st.Whitelist), eq.WhitelistQuota)},
	}
	if len(svc.IPv6) > 0 {
		kvSummary = append(kvSummary, sdk.KV{Label: "公网 IPv6 地址", Value: strings.Join(svc.IPv6, ", "), Mono: true})
	}

	adminSlotsBlocks := buildAdminServiceSlotsBlocks(cfg, svc, st, apiReady)

	blocks := []sdk.Block{}
	if openAudits := loadServiceOpenAuditAlerts(svc, intIPDisplay); len(openAudits) > 0 {
		limit := len(openAudits)
		if limit > 5 {
			limit = 5
		}
		var parts []string
		for _, a := range openAudits[:limit] {
			src := "明文 DNS"
			if a.Source == "sni" {
				src = "HTTPS SNI"
			}
			parts = append(parts, fmt.Sprintf("%s · %s · 命中 %d 次 · 最近 %s", a.Domain, src, a.Hits, a.LastSeen))
		}
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "danger",
			Title: fmt.Sprintf("检测到 %d 项未处理域名审计告警", len(openAudits)),
			Text:  strings.Join(parts, "；") + "。请前往后台插件管理页域名审计页签核查并消警。",
		})
	}
	if ctxErr != nil && gw == nil {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "当前计算节点尚未绑定可用网关",
			Text:  ctxErr.Error(),
		})
	}
	blocks = append(blocks,
		sdk.Block{Type: "kv", Title: "运维状态摘要", Items: kvSummary},
		sdk.Block{Type: "actions", Buttons: topBtns},
		sdk.Block{
			Type:      "tabs",
			ActiveTab: emptyFallback(activeTab, "ports"),
			Tabs: []sdk.TabSpec{
				{
					ID:     "ports",
					Label:  "端口槽位管理",
					Icon:   "Server",
					Badge:  fmt.Sprintf("%d/%d", st.MappedCount(), len(st.Slots)),
					Blocks: adminSlotsBlocks,
				},
				{
					ID:     "whitelist",
					Label:  "访问白名单",
					Icon:   "Lock",
					Badge:  fmt.Sprintf("%d/%d", len(st.Whitelist), eq.WhitelistQuota),
					Blocks: buildClientWhitelistTab(cfg, svc, st, eq, true, "", addWLModal),
				},
			},
		},
	)

	return &sdk.Response{
		Blocks: blocks,
		Notice: notice,
		Audit:  audit,
	}
}

func buildAdminServiceSlotsBlocks(cfg *Settings, svc *sdk.Service, st *ServiceNATState, apiReady bool) []sdk.Block {
	if len(st.Slots) == 0 {
		return []sdk.Block{{
			Type:  "callout",
			Tone:  "info",
			Title: "暂未生成公网端口槽位",
			Text:  "请点击上方补齐配额或新增公网端口进行分配。",
		}}
	}

	rows := make([]sdk.Row, 0, len(st.Slots))
	for _, s := range st.Slots {
		extAddr := fmt.Sprintf("%s:%d", s.ExtIP, s.ExtPort)
		targetCell := sdk.Cell{Text: "—", Tone: "neutral"}
		statusText, statusTone := "待配置", "neutral"
		curProto := "tcp"
		curIntPort := ""

		if s.Mapped {
			targetCell = sdk.Cell{
				Text: fmt.Sprintf("%s → %s:%d", ProtocolLabel(s.Protocol), s.IntIP, s.IntPort),
				Mono: true,
			}
			curProto = s.Protocol
			curIntPort = strconv.Itoa(s.IntPort)
			statusText, statusTone = "运行中", "success"
			if st.Suspended {
				statusText, statusTone = "已暂停", "warning"
			}
		}

		extManualDep := &sdk.FieldDependency{Field: "ext_mode", Equals: "manual"}
		btns := []sdk.Button{
			{
				Label:  "外网端口",
				Action: "admin_slot_change_ext",
				Style:  "primary",
				Values: map[string]string{"slot_id": s.ID},
				Modal: &sdk.ModalSpec{
					Title:       fmt.Sprintf("调整公网端口 · 原端口 %d", s.ExtPort),
					Description: "仅限管理员操作。已启用规则将自动迁移至新公网端口并清理旧规则。",
					SubmitLabel: "确认变更",
					Fields: []sdk.FormField{
						{
							Key:      "ext_mode",
							Label:    "变更方式",
							Type:     "select",
							Value:    "manual",
							Required: true,
							Options: []sdk.SelectOption{
								{Value: "manual", Label: "指定新的公网端口"},
								{Value: "reroll", Label: "系统随机更换空闲公网端口"},
							},
						},
						{
							Key:       "ext_port",
							Label:     "新的公网端口号",
							Type:      "number",
							Value:     strconv.Itoa(s.ExtPort),
							Required:  true,
							Help:      "请输入 1–65535 之间未被占用的非保留端口",
							DependsOn: extManualDep,
						},
					},
				},
			},
		}
		if apiReady {
			btns = append(btns, sdk.Button{
				Label:  "内网转发",
				Action: "slot_bind",
				Style:  "secondary",
				Values: map[string]string{"slot_id": s.ID},
				Modal: &sdk.ModalSpec{
					Title:       "管理内网转发 · " + extAddr,
					Description: "支持快捷预设、自定义内网端口映射，或在已启用时停用转发。",
					SubmitLabel: "保存配置",
					Fields:      buildSlotForwardModalFields(curProto, curIntPort, s.Remark, s.Mapped, ComplianceConfig{}, false),
				},
			})
		}
		btns = append(btns, sdk.Button{
			Label:   "删除",
			Action:  "admin_slot_delete",
			Style:   "danger",
			Confirm: fmt.Sprintf("确认永久删除槽位 %s 并回收公网端口？", extAddr),
			Values:  map[string]string{"slot_id": s.ID},
		})

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: extAddr, Mono: true},
				targetCell,
				{Text: emptyFallback(s.Remark, "-")},
				{Text: statusText, Tone: statusTone},
			},
			Buttons: btns,
		})
	}

	return []sdk.Block{{
		Type:    "table",
		Title:   fmt.Sprintf("实例公网端口槽位清单 · 共 %d 个", len(st.Slots)),
		Columns: []string{"公网地址", "内网转发", "备注", "状态"},
		Rows:    rows,
	}}
}
