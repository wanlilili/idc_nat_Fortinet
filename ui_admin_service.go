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
		return &sdk.Response{UserError: "仅管理员账号可执行此后台 NAT 操作"}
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
			msg = fmt.Sprintf("已为该实例补充生成 %d 个固定随机外部端口", added)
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
			Text: fmt.Sprintf("已为实例新增固定外网端口槽位 %s:%d", s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin add slot %s:%d", s.ExtIP, s.ExtPort))

	case "admin_slot_change_ext":
		slotID := TrimInput(req.Input, "slot_id")
		newPort, err := strconv.Atoi(TrimInput(req.Input, "ext_port"))
		if err != nil {
			return &sdk.Response{UserError: "外部公网端口必须是整数"}
		}
		s, oldPort, err := AdminChangeSlotExtPort(cfg, svc, staffLabel, slotID, newPort, false)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("外部端口已从 %d 更改为 %s:%d（激活映射已自动迁移）", oldPort, s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin change extport %d->%d", oldPort, s.ExtPort))

	case "admin_slot_reroll":
		slotID := TrimInput(req.Input, "slot_id")
		s, oldPort, err := AdminChangeSlotExtPort(cfg, svc, staffLabel, slotID, 0, true)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("外部端口已从 %d 随机重随为 %s:%d", oldPort, s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin reroll %d->%d", oldPort, s.ExtPort))

	case "admin_reroll_all":
		n, err := AdminRerollAllSlots(cfg, svc, staffLabel)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已为该实例重随全部 %d 个固定外部端口", n),
		}, "admin reroll all "+svc.ID)

	case "admin_slot_delete":
		s, err := AdminDeleteSlot(cfg, svc.ID, svc.Hostname, staffLabel, TrimInput(req.Input, "slot_id"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已删除外网端口槽位 %s:%d 并释放租约", s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin delete slot %s:%d", s.ExtIP, s.ExtPort))

	case "slot_bind":
		s, err := BindSlot(cfg, svc, staffLabel, true, req.Input)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已更新转发：%s:%d → %s:%d", s.ExtIP, s.ExtPort, s.IntIP, s.IntPort),
		}, fmt.Sprintf("admin bind %s:%d->%d", s.ExtIP, s.ExtPort, s.IntPort))

	case "slot_unbind":
		s, err := UnbindSlot(cfg, svc, staffLabel, true, TrimInput(req.Input, "slot_id"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已停用 %s:%d 的转发（槽位保留）", s.ExtIP, s.ExtPort),
		}, fmt.Sprintf("admin unbind %s:%d", s.ExtIP, s.ExtPort))

	case "wl_add":
		ip := TrimInput(req.Input, "ip")
		if err := AddWhitelistIP(cfg, svc, staffLabel, true, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "whitelist", &sdk.Notice{
			Tone: "success",
			Text: "管理员已添加白名单 IP：" + ip,
		}, "admin whitelist add "+ip)

	case "wl_remove":
		ip := TrimInput(req.Input, "ip")
		if err := RemoveWhitelistIP(cfg, svc, staffLabel, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "whitelist", &sdk.Notice{
			Tone: "warning",
			Text: "管理员已移除白名单 IP：" + ip,
		}, "admin whitelist remove "+ip)

	case "wl_replace":
		if err := ReplaceWhitelistIPs(cfg, svc, staffLabel, true, TrimInput(req.Input, "ips")); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "whitelist", &sdk.Notice{
			Tone: "success",
			Text: "白名单已批量更新并同步飞塔",
		}, "admin whitelist replace")

	case "svc_sync":
		if err := SyncServiceToFortiGate(cfg, svc, staffLabel); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: "单机全量飞塔同步完成",
		}, "admin sync "+svc.ID)

	case "admin_override":
		disabled := TrimInput(req.Input, "disabled") == "true"
		ports, err1 := strconv.Atoi(TrimInput(req.Input, "port_quota"))
		wl, err2 := strconv.Atoi(TrimInput(req.Input, "whitelist_quota"))
		if err1 != nil || err2 != nil || ports < 0 || ports > 1000 || wl < 0 || wl > 200 {
			return &sdk.Response{UserError: "端口上限需在 0–1000，白名单上限需在 0–200"}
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
				return &sdk.Response{UserError: "该实例已有固定外网端口槽位，请先点击「清空全部槽位」释放旧防火墙上的规则，再更换所属飞塔网关"}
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
		desc := fmt.Sprintf("特批 %d端口 / %d白名单 gw=%s disabled=%v", ports, wl, emptyFallback(gwID, "auto"), disabled)
		host.Audit("nat.service.override", "service", svc.ID, desc, "ok")
		appendAuditLogWithGw(staffLabel, svc.ID, svc.Hostname, gwID, gwID, "单机特批配额", desc, "info")
		msg := "已保存该实例专属配额覆盖"
		if added > 0 {
			msg = fmt.Sprintf("已保存特批配额并自动补齐 %d 个固定外部端口", added)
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
		appendAuditLog(staffLabel, svc.ID, svc.Hostname, "清除特批", "恢复套餐默认规则", "info")
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "info",
			Text: "已清除单机特批配额，恢复继承所属套餐档位",
		}, "admin override clear "+svc.ID)

	case "svc_purge_admin":
		if err := terminateServiceNAT(cfg, svc); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "warning",
			Text: "已清理该实例在飞塔和 KV 中的全部 NAT 规则并释放全部固定端口租约",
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

	gwOpts := []sdk.SelectOption{{Value: "", Label: "自动按计算节点 / 地域匹配"}}
	gwMap := map[string]FortiGateway{}
	for _, g := range gws {
		gwMap[g.ID] = g
		gwOpts = append(gwOpts, sdk.SelectOption{Value: g.ID, Label: fmt.Sprintf("%s (%s)", g.Name, g.NATPublicIP)})
	}

	allPools := loadIPPools(cfg)
	poolOpts := []sdk.SelectOption{{Value: "", Label: "跟随所属飞塔默认入口"}}
	seenPoolIP := map[string]bool{}
	for _, g := range gws {
		if g.NATPublicIP != "" && !seenPoolIP[g.NATPublicIP] {
			seenPoolIP[g.NATPublicIP] = true
			poolOpts = append(poolOpts, sdk.SelectOption{Value: g.NATPublicIP, Label: fmt.Sprintf("%s (%s 主入口)", g.NATPublicIP, g.Name)})
		}
	}
	for _, p := range allPools {
		if !seenPoolIP[p.IP] {
			seenPoolIP[p.IP] = true
			gTitle := emptyFallback(gwMap[emptyFallback(p.GatewayID, "default")].Name, p.GatewayID)
			poolOpts = append(poolOpts, sdk.SelectOption{Value: p.IP, Label: fmt.Sprintf("%s (%s)", p.IP, gTitle)})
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
		Title:       "调整单台实例 NAT 配额 · " + svc.Hostname,
		Description: "提高固定端口配额后系统会自动补随差额；已有固定槽位时更换飞塔网关需先清空全部槽位。",
		SubmitLabel: "保存单机覆盖",
		Fields: []sdk.FormField{
			{Key: "disabled", Label: "禁止该实例使用 NAT 面板", Type: "bool", Value: curDis},
			{Key: "port_quota", Label: "固定外部端口数上限", Type: "number", Value: strconv.Itoa(curPorts), Required: true},
			{Key: "whitelist_quota", Label: "源 IP 白名单上限", Type: "number", Value: strconv.Itoa(curWL), Required: true},
			{Key: "gateway_id", Label: "指定所属飞塔网关", Type: "select", Value: curGwOverride, Options: gwOpts},
			{Key: "public_ip", Label: "指定专属公网入口 IP", Type: "select", Value: curPubOverride, Options: poolOpts},
		},
	}

	minP, maxP := cfg.PortMin, cfg.PortMax
	if gw != nil {
		minP, maxP = gw.EffectivePortRange()
	}
	addSlotModal := &sdk.ModalSpec{
		Title:       "管理员新增固定外网端口槽位 · " + svc.Hostname,
		Description: "可从所属飞塔端口池随机分配一个空闲外网端口，或手动指定确切外网端口号。",
		SubmitLabel: "确认添加槽位",
		Fields: []sdk.FormField{
			{
				Key:      "port_mode",
				Label:    "端口来源",
				Type:     "select",
				Value:    "auto",
				Required: true,
				Options: []sdk.SelectOption{
					{Value: "auto", Label: fmt.Sprintf("从 %d–%d 随机分配空闲端口", minP, maxP)},
					{Value: "custom", Label: "管理员手动指定外网端口号"},
				},
			},
			{
				Key:         "ext_port",
				Label:       "指定外部公网端口 (1–65535)",
				Type:        "number",
				Placeholder: "填写未被占用的非保留端口",
				DependsOn:   &sdk.FieldDependency{Field: "port_mode", Equals: "custom"},
			},
		},
	}

	addWLModal := buildAddWhitelistModal(eq, len(st.Whitelist))

	apiReady := gw != nil && gw.ReadyForAPI() == nil
	var topBtns []sdk.Button
	topBtns = append(topBtns,
		sdk.Button{Label: "新增外网端口槽位", Action: "admin_slot_add", Style: "primary", Modal: addSlotModal, Disabled: gw == nil, DisabledReason: eq.DisabledReason},
		sdk.Button{Label: "按配额补齐槽位", Action: "admin_ensure_slots", Style: "secondary", Disabled: gw == nil, DisabledReason: eq.DisabledReason},
		sdk.Button{Label: "调整单机配额", Action: "admin_override", Style: "secondary", Modal: overrideModal},
	)
	if len(st.Slots) > 0 {
		topBtns = append(topBtns, sdk.Button{
			Label:        "重随全部外网端口",
			Action:       "admin_reroll_all",
			Style:        "danger",
			ConfirmInput: "REROLL",
		})
	}
	if apiReady && st.MappedCount() > 0 {
		topBtns = append(topBtns, sdk.Button{Label: "强刷飞塔同步", Action: "svc_sync", Style: "secondary"})
	}
	if st.Override != nil {
		topBtns = append(topBtns, sdk.Button{Label: "清除特批", Action: "admin_override_clear", Style: "ghost"})
	}
	if len(st.Slots) > 0 {
		topBtns = append(topBtns, sdk.Button{
			Label:        "清空全部槽位",
			Action:       "svc_purge_admin",
			Style:        "danger",
			ConfirmInput: "PURGE",
		})
	}

	gwDisplay := "未绑定飞塔网关"
	gwTone := "warning"
	if gw != nil {
		gwDisplay = fmt.Sprintf("%s (%s)", gw.Name, emptyFallback(gw.URL, "未配URL"))
		gwTone = boolTone(apiReady)
	}
	kvSummary := []sdk.KV{
		{Label: "所属飞塔网关", Value: gwDisplay, Tone: gwTone},
		{Label: "当前生效档位", Value: emptyFallback(eq.TierLabel, eq.DisabledReason), Tone: boolTone(eq.Enabled)},
		{Label: "公网 NAT 入口", Value: emptyFallback(eq.PublicIP, "未配置"), Mono: true},
		{Label: "内网 IPv4 / 组", Value: intIPDisplay + " / " + emptyFallback(eq.VIPGrpPrefix, "-"), Mono: true},
		{Label: "固定槽位 / 启用映射 / 白名单", Value: fmt.Sprintf("%d/%d 槽 · %d 已映射 · %d/%d IP", len(st.Slots), eq.PortQuota, st.MappedCount(), len(st.Whitelist), eq.WhitelistQuota)},
	}
	if len(svc.IPv6) > 0 {
		kvSummary = append(kvSummary, sdk.KV{Label: "分配公网 IPv6", Value: strings.Join(svc.IPv6, ", "), Mono: true})
	}

	adminSlotsBlocks := buildAdminServiceSlotsBlocks(cfg, svc, st, apiReady)

	blocks := []sdk.Block{}
	if ctxErr != nil && gw == nil {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "当前计算节点未绑定可用飞塔网关",
			Text:  ctxErr.Error() + "。可前往「多飞塔网关」将节点绑定到对应飞塔，或点击「调整单机配额」显式指定。",
		})
	}
	blocks = append(blocks,
		sdk.Block{Type: "kv", Title: "管理员运维视图 · 固定外网端口与内网映射控制", Items: kvSummary},
		sdk.Block{Type: "actions", Buttons: topBtns},
		sdk.Block{
			Type:      "tabs",
			ActiveTab: emptyFallback(activeTab, "ports"),
			Tabs: []sdk.TabSpec{
				{
					ID:     "ports",
					Label:  "固定外网端口（可改外口）",
					Icon:   "Server",
					Badge:  fmt.Sprintf("%d/%d", st.MappedCount(), len(st.Slots)),
					Blocks: adminSlotsBlocks,
				},
				{
					ID:     "whitelist",
					Label:  "白名单管理",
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
			Title: "当前尚未生成固定端口槽位",
			Text:  "点击上方「按配额补齐槽位」即可立即从所属飞塔端口池随机分配对应套餐数量的外网端口。",
		}}
	}

	rows := make([]sdk.Row, 0, len(st.Slots))
	for i, s := range st.Slots {
		extAddr := fmt.Sprintf("%s:%d", s.ExtIP, s.ExtPort)
		protoText, protoTone := "未配置", "neutral"
		intAddr := "未绑定"
		statusText, statusTone := "待绑定", "neutral"
		curProto := "tcp"
		curIntPort := ""

		if s.Mapped {
			protoText, protoTone = ProtocolLabel(s.Protocol), "info"
			intAddr = fmt.Sprintf("%s:%d", s.IntIP, s.IntPort)
			curProto = s.Protocol
			curIntPort = strconv.Itoa(s.IntPort)
			statusText, statusTone = "运行中", "success"
			if st.Suspended {
				statusText, statusTone = "已冻结", "warning"
			}
		}

		btns := []sdk.Button{
			{
				Label:  "改外网端口",
				Action: "admin_slot_change_ext",
				Style:  "primary",
				Values: map[string]string{"slot_id": s.ID},
				Modal: &sdk.ModalSpec{
					Title:       fmt.Sprintf("管理员变更外网端口 · 原端口 %d", s.ExtPort),
					Description: "仅管理员可用。如果该槽位已启用飞塔转发，系统会先创建新端口 VIP 并绑定策略，成功后再回收旧端口 VIP，实现零丢规则迁移。",
					SubmitLabel: "确认更换外网端口",
					Fields: []sdk.FormField{
						{
							Key:      "ext_port",
							Label:    "新的外部公网端口 (1–65535)",
							Type:     "number",
							Value:    strconv.Itoa(s.ExtPort),
							Required: true,
							Help:     "禁止填写系统保留端口或已被其他实例占用的端口。",
						},
					},
				},
			},
			{
				Label:   "随机换外口",
				Action:  "admin_slot_reroll",
				Style:   "secondary",
				Confirm: fmt.Sprintf("确认将 %s 随机重随为一个新的空闲外网端口？", extAddr),
				Values:  map[string]string{"slot_id": s.ID},
			},
		}
		if apiReady {
			btns = append(btns, sdk.Button{
				Label:  "改内网端口",
				Action: "slot_bind",
				Style:  "secondary",
				Values: map[string]string{"slot_id": s.ID},
				Modal: &sdk.ModalSpec{
					Title:       "代配置内网转发 · " + extAddr,
					SubmitLabel: "保存并同步飞塔",
					Fields: []sdk.FormField{
						{
							Key:      "protocol",
							Label:    "协议",
							Type:     "select",
							Value:    curProto,
							Required: true,
							Options: []sdk.SelectOption{
								{Value: "tcp", Label: "TCP"},
								{Value: "udp", Label: "UDP"},
								{Value: "tcp_udp", Label: "TCP+UDP"},
							},
						},
						{Key: "int_port", Label: "内网端口", Type: "number", Value: curIntPort, Required: true},
						{Key: "remark", Label: "备注", Type: "text", Value: s.Remark},
					},
				},
			})
		}
		if s.Mapped && apiReady {
			btns = append(btns, sdk.Button{
				Label:  "停用转发",
				Action: "slot_unbind",
				Style:  "ghost",
				Values: map[string]string{"slot_id": s.ID},
			})
		}
		btns = append(btns, sdk.Button{
			Label:   "删槽位",
			Action:  "admin_slot_delete",
			Style:   "danger",
			Confirm: fmt.Sprintf("确认永久移除槽位 %s 并释放该外部端口回池？", extAddr),
			Values:  map[string]string{"slot_id": s.ID},
		})

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: fmt.Sprintf("#%d", i+1), Mono: true},
				{Text: extAddr, Mono: true, Sub: emptyFallback(s.VIPGroup, "固定外网槽位")},
				{Text: protoText, Tone: protoTone},
				{Text: intAddr, Mono: s.Mapped},
				{Text: emptyFallback(s.Remark, "—")},
				{Text: statusText, Tone: statusTone},
			},
			Buttons: btns,
		})
	}

	return []sdk.Block{{
		Type:    "table",
		Title:   fmt.Sprintf("实例固定外网端口槽位表（共 %d 个）", len(st.Slots)),
		Columns: []string{"槽位", "公网入口", "协议", "内网目标", "备注", "状态"},
		Rows:    rows,
	}}
}
