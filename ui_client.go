package main

import (
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

func handleClientPanel(cfg *Settings, req *sdk.Request) *sdk.Response {
	if req.Service == nil {
		return &sdk.Response{Hidden: true}
	}
	svc := req.Service
	actorLabel := actorName(req)
	activeTab := TrimInput(req.Input, "tab")

	switch req.Action {
	case "", "refresh", "copy":
		if _, err := EnsureServiceSlots(cfg, svc, "system:panel"); err != nil {
			host.Log("warn", "auto ensure slots failed: "+err.Error())
		}
		if activeTab == "" {
			activeTab = "ports"
		}
		return renderClientPanel(cfg, svc, activeTab, nil, "")

	case "slot_bind":
		s, err := BindSlot(cfg, svc, actorLabel, false, req.Input)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("映射生效：%s:%d → %s:%d（%s）", s.ExtIP, s.ExtPort, s.IntIP, s.IntPort, ProtocolLabel(s.Protocol)),
		}
		return renderClientPanel(cfg, svc, "ports", notice, fmt.Sprintf("bind %s:%d->%s:%d", s.ExtIP, s.ExtPort, s.IntIP, s.IntPort))

	case "slot_unbind":
		s, err := UnbindSlot(cfg, svc, actorLabel, false, TrimInput(req.Input, "slot_id"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已停止 %s:%d 的转发，固定公网端口已为您保留", s.ExtIP, s.ExtPort),
		}
		return renderClientPanel(cfg, svc, "ports", notice, fmt.Sprintf("unbind %s:%d", s.ExtIP, s.ExtPort))

	case "wl_add":
		ip := TrimInput(req.Input, "ip")
		if err := AddWhitelistIP(cfg, svc, actorLabel, false, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已添加白名单 IP：%s（已开启转发的端口实时放行）", ip),
		}
		return renderClientPanel(cfg, svc, "whitelist", notice, "whitelist add "+ip)

	case "wl_remove":
		ip := TrimInput(req.Input, "ip")
		if err := RemoveWhitelistIP(cfg, svc, actorLabel, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已移除白名单 IP：%s", ip),
		}
		return renderClientPanel(cfg, svc, "whitelist", notice, "whitelist remove "+ip)

	case "wl_replace":
		raw := TrimInput(req.Input, "ips")
		if err := ReplaceWhitelistIPs(cfg, svc, actorLabel, false, raw); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: "白名单已批量更新并同步至飞塔防火墙",
		}
		return renderClientPanel(cfg, svc, "whitelist", notice, "whitelist replace")

	case "svc_sync":
		if err := SyncServiceToFortiGate(cfg, svc, actorLabel); err != nil {
			return &sdk.Response{UserError: "同步飞塔失败：" + err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: "已完成当前实例所有已开启 NAT 映射与白名单的飞塔校对",
		}
		return renderClientPanel(cfg, svc, "ports", notice, "sync service "+svc.ID)

	case "admin_slot_change_ext", "admin_slot_reroll", "admin_reroll_all", "admin_slot_add", "admin_slot_delete", "admin_override", "admin_override_clear":
		return &sdk.Response{UserError: "外部公网端口由系统固定分配，仅管理员可在后台调整外部端口"}
	}

	return renderClientPanel(cfg, svc, "ports", nil, "")
}

func renderClientPanel(cfg *Settings, svc *sdk.Service, activeTab string, notice *sdk.Notice, audit string) *sdk.Response {
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return &sdk.Response{UserError: "读取 NAT 状态失败：" + err.Error()}
	}
	gw, eq, _, _ := resolveServiceContext(cfg, svc, st)
	if gw == nil && st.GatewayID != "" {
		if fGw, ok := findGatewayByID(cfg, st.GatewayID); ok {
			gw = fGw
			eq = ResolveQuotaForGateway(cfg, svc, gw, loadPlanTiers(), st.Override, loadIPPoolsForGateway(cfg, gw))
		}
	}

	// Hide cleanly on non-NAT plans/nodes unless slots remain.
	if !eq.Enabled && len(st.Slots) == 0 && len(st.Whitelist) == 0 {
		return &sdk.Response{Hidden: true}
	}

	intIPDisplay := "待分配"
	if ip, err := SelectInternalIPv4ForGateway(svc, cfg, gw); err == nil {
		intIPDisplay = ip
	} else if st.InternalIP != "" {
		intIPDisplay = st.InternalIP
	}

	apiReady := gw != nil && gw.ReadyForAPI() == nil
	isActive := strings.EqualFold(svc.Status, "active") && !st.Suspended

	mappedCount := st.MappedCount()
	slotTotal := len(st.Slots)
	slotDenominator := maxInt(slotTotal, eq.PortQuota)
	portPct := usagePct(mappedCount, slotDenominator)
	wlPct := usagePct(len(st.Whitelist), eq.WhitelistQuota)

	statusLabel := "白名单放行中"
	statusTone := "success"
	switch {
	case !apiReady:
		statusLabel = "网关待管理员配置"
		statusTone = "warning"
	case !isActive:
		statusLabel = "实例已暂停 · 规则冻结"
		statusTone = "warning"
	case mappedCount == 0:
		statusLabel = "已分配固定端口 · 待配置内网转发"
		statusTone = "info"
	case cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0:
		statusLabel = "未设白名单 · 入口锁定"
		statusTone = "warning"
	}

	badges := []string{"固定随机公网端口", "仅可修改内网端口"}
	if gw != nil {
		if gw.Region != "" {
			badges = append(badges, "网关区域: "+gw.Region)
		} else if gw.Name != "" {
			badges = append(badges, "网关: "+gw.Name)
		}
	}
	if len(svc.IPv6) > 0 {
		badges = append(badges, "公网 IPv6 直连: "+svc.IPv6[0])
	}

	whitelistMetricSub := "仅允许白名单 IP 接入"
	wlTone := quotaTone(len(st.Whitelist), eq.WhitelistQuota)
	if cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0 {
		whitelistMetricSub = "为空时仅限 192.0.2.1 (已锁定)"
		wlTone = "warning"
	} else if len(st.Whitelist) > 0 {
		whitelistMetricSub = fmt.Sprintf("还可添加 %d 个公网 IP", maxInt(0, eq.WhitelistQuota-len(st.Whitelist)))
	}

	intIPSub := "对应飞塔 mappedip"
	if len(svc.IPv6) > 0 {
		intIPSub = "IPv6 无需 NAT 直连"
	}

	addWLModal := buildAddWhitelistModal(eq, len(st.Whitelist))

	canMutate := apiReady && isActive && eq.Enabled
	wlDisabledReason := ""
	switch {
	case !apiReady:
		wlDisabledReason = "管理员尚未完成飞塔连接配置"
	case !eq.Enabled:
		wlDisabledReason = eq.DisabledReason
	case !isActive:
		wlDisabledReason = "仅运行中(active)服务器支持操作"
	case len(st.Whitelist) >= eq.WhitelistQuota:
		wlDisabledReason = fmt.Sprintf("已达白名单上限 (%d 个 IP)", eq.WhitelistQuota)
	}

	heroActions := []sdk.Button{
		{
			Label:     "复制入口 IP",
			Action:    "copy",
			CopyValue: eq.PublicIP,
			Style:     "secondary",
		},
		{
			Label:          "添加白名单 IP",
			Action:         "wl_add",
			Style:          "primary",
			Disabled:       !canMutate || len(st.Whitelist) >= eq.WhitelistQuota,
			DisabledReason: wlDisabledReason,
			Modal:          addWLModal,
		},
		{
			Label:  "刷新端口状态",
			Action: "refresh",
			Values: map[string]string{"tab": emptyFallback(activeTab, "ports")},
			Style:  "ghost",
		},
	}

	hero := &sdk.HeroSpec{
		Icon:        "Shield",
		Eyebrow:     eq.TierLabel,
		Title:       "NAT 公网入口 · " + eq.PublicIP,
		Subtitle:    fmt.Sprintf("系统已为您固定随机分配 %d 个公网端口；外网端口不可更改，您可自由调整每个端口转发的内网目标端口", slotTotal),
		StatusLabel: statusLabel,
		StatusTone:  statusTone,
		Badges:      badges,
		Metrics: []sdk.HeroMetric{
			{
				Label:   "固定公网端口映射",
				Value:   fmt.Sprintf("%d / %d 已启用", mappedCount, slotTotal),
				Sub:     fmt.Sprintf("已固定锁定 %d 个随机端口（仅管理员可改外口）", slotTotal),
				Percent: portPct,
				ShowBar: true,
				Tone:    "info",
			},
			{
				Label:   "源 IP 白名单配额",
				Value:   fmt.Sprintf("%d / %d IP", len(st.Whitelist), eq.WhitelistQuota),
				Sub:     whitelistMetricSub,
				Percent: wlPct,
				ShowBar: true,
				Tone:    wlTone,
			},
			{
				Label: "内网映射靶机 IPv4",
				Value: intIPDisplay,
				Sub:   intIPSub,
				Tone:  "info",
			},
		},
		Actions: heroActions,
	}

	if cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0 && eq.Enabled {
		hero.GuideTitle = "快速上手 · 固定公网端口启用步骤"
		hero.GuideTone = "warning"
		hero.GuideText = "系统已固定分配您的专属公网端口号。为防爆破，当前未加白名单时飞塔入口自动锁定（仅 192.0.2.1）。"
		hero.GuideSteps = []string{
			"点击「添加白名单 IP」填入本人公网 IPv4",
			"在下方槽位点击「配置内网端口」或「快捷填入」指定 22/3389/80 等内网端口",
			"使用 固定公网IP:端口 进行连接",
		}
	}

	portsBlocks := buildClientSlotsTab(cfg, svc, st, canMutate)
	wlBlocks := buildClientWhitelistTab(cfg, svc, st, eq, canMutate, wlDisabledReason, addWLModal)
	guideBlocks := buildClientConnectTab(svc, st, eq, intIPDisplay)

	if activeTab == "" {
		activeTab = "ports"
	}

	tabsBlock := sdk.Block{
		Type:      "tabs",
		ActiveTab: activeTab,
		Tabs: []sdk.TabSpec{
			{
				ID:     "ports",
				Label:  "固定端口列表",
				Icon:   "Server",
				Badge:  fmt.Sprintf("%d/%d", mappedCount, slotTotal),
				Blocks: portsBlocks,
			},
			{
				ID:     "whitelist",
				Label:  "IP 白名单",
				Icon:   "Lock",
				Badge:  fmt.Sprintf("%d/%d", len(st.Whitelist), eq.WhitelistQuota),
				Blocks: wlBlocks,
			},
			{
				ID:     "connect",
				Label:  "快速连接与说明",
				Icon:   "Terminal",
				Blocks: guideBlocks,
			},
		},
	}

	return &sdk.Response{
		Blocks: []sdk.Block{
			{Type: "hero", Hero: hero},
			tabsBlock,
		},
		Notice: notice,
		Audit:  audit,
		Data: map[string]any{
			"gateway_id":      eq.GatewayID,
			"gateway_name":    eq.GatewayName,
			"public_ip":       eq.PublicIP,
			"internal_ip":     intIPDisplay,
			"port_quota":      eq.PortQuota,
			"slot_count":      slotTotal,
			"mapped_count":    mappedCount,
			"whitelist_quota": eq.WhitelistQuota,
			"whitelist":       st.Whitelist,
			"slots":           st.Slots,
		},
	}
}

func buildClientSlotsTab(cfg *Settings, svc *sdk.Service, st *ServiceNATState, canMutate bool) []sdk.Block {
	var blocks []sdk.Block
	if st.SyncError != "" {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "danger",
			Title: "最近一次与飞塔网关同步出现异常",
			Text:  st.SyncError,
		})
	}
	if len(st.Slots) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "正在等待分配固定端口槽位",
			Text:  "当前实例尚未生成固定外部端口，请联系管理员或在后台刷新触发配额初始化。",
		})
		return blocks
	}

	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: fmt.Sprintf("已为本机固定随机分配 %d 个公网入口端口（外网端口不可改）", len(st.Slots)),
		Text:  "您可以在下方任意一行自由绑定、修改或停用对应的虚拟机内网端口及协议（TCP / UDP / TCP+UDP）。如需变更固定外网端口号，请联系管理员处理。",
	})

	rows := make([]sdk.Row, 0, len(st.Slots))
	for i, s := range st.Slots {
		slotTag := fmt.Sprintf("#%d", i+1)
		extAddr := fmt.Sprintf("%s:%d", s.ExtIP, s.ExtPort)
		extSub := "固定外部端口 · 不可修改"
		if s.VIPGroup != "" {
			extSub = s.VIPGroup + " · 固定不可改"
		}

		protoText, protoTone := "未配置", "neutral"
		intAddr := "未绑定内网端口"
		intTone := "neutral"
		remarkText := "—"
		statusText, statusTone := "待绑定", "neutral"

		if s.Mapped {
			protoText, protoTone = ProtocolLabel(s.Protocol), "info"
			intAddr = fmt.Sprintf("%s:%d", s.IntIP, s.IntPort)
			intTone = ""
			remarkText = emptyFallback(s.Remark, "—")
			statusText, statusTone = "白名单放行", "success"
			if st.Suspended || st.StatusSuspendedHint(svc) {
				statusText, statusTone = "已暂停冻结", "warning"
			} else if cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0 {
				statusText, statusTone = "入口锁定中", "warning"
			}
		}

		var rowBtns []sdk.Button
		if canMutate {
			bindLabel := "配置内网端口"
			bindStyle := "primary"
			curProto := "tcp"
			curIntPort := ""
			if s.Mapped {
				bindLabel = "改内网端口"
				bindStyle = "secondary"
				curProto = s.Protocol
				curIntPort = strconv.Itoa(s.IntPort)
			}
			rowBtns = append(rowBtns, sdk.Button{
				Label:  bindLabel,
				Action: "slot_bind",
				Style:  bindStyle,
				Values: map[string]string{"slot_id": s.ID},
				Modal: &sdk.ModalSpec{
					Title:       fmt.Sprintf("设置内网映射 · 固定外网 %s", extAddr),
					Description: "外网公网端口已固定不可变更，仅修改转发至虚拟机内部的目标端口、协议和备注。",
					SubmitLabel: "保存并同步飞塔",
					Fields: []sdk.FormField{
						{
							Key:      "protocol",
							Label:    "传输协议",
							Type:     "select",
							Value:    curProto,
							Required: true,
							Options: []sdk.SelectOption{
								{Value: "tcp", Label: "TCP（SSH / RDP / Web / 面板）"},
								{Value: "udp", Label: "UDP（游戏 / 语音 / QUIC）"},
								{Value: "tcp_udp", Label: "TCP + UDP 双协议（同时转发该端口）"},
							},
						},
						{
							Key:         "int_port",
							Label:       "虚拟机内网目标端口",
							Type:        "number",
							Value:       curIntPort,
							Placeholder: "例如 22、80、443、3389 (1–65535)",
							Required:    true,
						},
						{
							Key:         "remark",
							Label:       "备注名称（可选）",
							Type:        "text",
							Value:       s.Remark,
							Placeholder: "例如 SSH 管理、面板、业务端口",
						},
					},
				},
			})

			rowBtns = append(rowBtns, buildSlotQuickFillMenu(s.ID))

			if s.Mapped {
				rowBtns = append(rowBtns, sdk.Button{
					Label:   "停用",
					Action:  "slot_unbind",
					Style:   "danger",
					Confirm: fmt.Sprintf("确认清空固定端口 %s 的内网转发？飞塔防火墙将移除该映射规则，但您的固定外网端口 %d 会继续保留。", extAddr, s.ExtPort),
					Values:  map[string]string{"slot_id": s.ID},
				})
			}
		}

		rowBtns = append(rowBtns, sdk.Button{
			Label:     "复制入口",
			Action:    "copy",
			CopyValue: extAddr,
			Style:     "ghost",
		})

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: slotTag, Mono: true},
				{Text: extAddr, Mono: true, Sub: extSub},
				{Text: protoText, Tone: protoTone},
				{Text: intAddr, Mono: s.Mapped, Tone: intTone},
				{Text: remarkText},
				{Text: statusText, Tone: statusTone},
			},
			Buttons: rowBtns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   "固定外网端口分配清单",
		Columns: []string{"槽位", "固定公网入口", "协议", "内网目标", "备注", "状态"},
		Rows:    rows,
	})
	if st.MappedCount() > 0 && canMutate {
		blocks = append(blocks, sdk.Block{
			Type: "actions",
			Text: "若怀疑防火墙规则状态不一致，可手动对已启用的固定端口执行全量飞塔校对。",
			Buttons: []sdk.Button{
				{
					Label:  "强制同步至飞塔",
					Action: "svc_sync",
					Style:  "secondary",
				},
			},
		})
	}
	return blocks
}

func buildSlotQuickFillMenu(slotID string) sdk.Button {
	mk := func(label, desc, badge, proto, intPort, remark string) sdk.Button {
		return sdk.Button{
			Label:       label,
			Description: desc,
			Badge:       badge,
			Action:      "slot_bind",
			Values: map[string]string{
				"slot_id":  slotID,
				"protocol": proto,
				"int_port": intPort,
				"remark":   remark,
			},
		}
	}
	return sdk.Button{
		Label:  "快捷填入",
		Action: "quick_menu",
		Style:  "ghost",
		Menu: []sdk.Button{
			mk("一键映射 SSH (22)", "将该固定端口立即绑定至内网 TCP 22", "TCP 22", "tcp", "22", "SSH 远程"),
			mk("一键映射 RDP (3389)", "将该固定端口立即绑定至内网 TCP 3389", "TCP 3389", "tcp", "3389", "RDP 远程桌面"),
			mk("一键映射 HTTP (80)", "将该固定端口立即绑定至内网 TCP 80", "TCP 80", "tcp", "80", "HTTP Web"),
			mk("一键映射 HTTPS (443)", "将该固定端口立即绑定至内网 TCP 443", "TCP 443", "tcp", "443", "HTTPS Web"),
		},
	}
}

func buildClientWhitelistTab(cfg *Settings, svc *sdk.Service, st *ServiceNATState, eq EffectiveQuota, canMutate bool, wlDisabledReason string, addWLModal *sdk.ModalSpec) []sdk.Block {
	var blocks []sdk.Block
	if len(st.Whitelist) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "当前尚未设置任何来源 IP 白名单",
			Text:  "为彻底杜绝空 src-filter 全公网放行风险，系统已在飞塔下发测试黑洞 192.0.2.1：所有外部 IP 目前均无法访问您的 NAT 映射端口。请添加您的真实公网 IPv4（单 IP，禁止 CIDR/范围）。",
		})
	} else {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "success",
			Title: fmt.Sprintf("白名单防护已激活（已配置 %d / %d 个公网 IP）", len(st.Whitelist), eq.WhitelistQuota),
			Text:  "仅下方列表中的源 IPv4 可访问您的已启用 NAT 端口；公网 IPv6 直连流量不经过 IPv4 NAT 白名单（受网络安全审计策略约束）。",
		})
	}

	if canMutate {
		blocks = append(blocks, sdk.Block{
			Type: "actions",
			Buttons: []sdk.Button{
				{
					Label:          "添加白名单 IP",
					Action:         "wl_add",
					Style:          "primary",
					Disabled:       len(st.Whitelist) >= eq.WhitelistQuota,
					DisabledReason: wlDisabledReason,
					Modal:          addWLModal,
				},
				{
					Label:  "批量编辑白名单",
					Action: "wl_replace",
					Style:  "secondary",
					Modal: &sdk.ModalSpec{
						Title:       fmt.Sprintf("批量维护源 IP 白名单（上限 %d 个）", eq.WhitelistQuota),
						Description: "输入单个公网 IPv4 后按回车或逗号确认标签；清空所有标签并保存将立即锁定全站入口。",
						SubmitLabel: "保存并同步飞塔",
						Fields: []sdk.FormField{
							{
								Key:         "ips",
								Label:       "公网 IPv4 列表",
								Type:        "tags",
								Value:       strings.Join(st.Whitelist, ","),
								Placeholder: "输入公网 IP 后回车，例如 1.2.3.4",
								Help:        fmt.Sprintf("最多保留 %d 个单个公网 IPv4；自动拒绝私网 IP、CGNAT 及 0.0.0.0/0 网段。", eq.WhitelistQuota),
							},
						},
					},
				},
			},
		})
	}

	if len(st.Whitelist) > 0 {
		rows := make([]sdk.Row, 0, len(st.Whitelist))
		for _, ip := range st.Whitelist {
			rows = append(rows, sdk.Row{
				Cells: []sdk.Cell{
					{Text: ip, Mono: true},
					{Text: "全部已启用 NAT 端口", Tone: "neutral"},
					{Text: "已生效 /32", Tone: "success"},
				},
				Buttons: []sdk.Button{
					{
						Label:     "复制 IP",
						Action:    "copy",
						CopyValue: ip,
						Style:     "ghost",
					},
					{
						Label:   "移除",
						Action:  "wl_remove",
						Style:   "danger",
						Confirm: fmt.Sprintf("确认将 %s 移出白名单？如果这是最后一个白名单 IP，所有 NAT 端口将立即锁定拒连。", ip),
						Values:  map[string]string{"ip": ip},
					},
				},
			})
		}
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   "放行源 IP 白名单",
			Columns: []string{"公网来源 IPv4", "生效范围", "状态"},
			Rows:    rows,
		})
	}
	return blocks
}

func buildClientConnectTab(svc *sdk.Service, st *ServiceNATState, eq EffectiveQuota, intIPDisplay string) []sdk.Block {
	var blocks []sdk.Block

	kvItems := []sdk.KV{
		{Label: "所属防御网关", Value: emptyFallback(eq.GatewayName, "默认飞塔网关")},
		{Label: "NAT 公网入口 IPv4", Value: eq.PublicIP, Mono: true, Tone: "info"},
		{Label: "虚拟机内网 IPv4", Value: intIPDisplay, Mono: true},
		{Label: "固定分配端口数", Value: fmt.Sprintf("%d 个（已启用 %d 个）", len(st.Slots), st.MappedCount()), Tone: "success"},
		{Label: "当前 NAT 档位", Value: eq.TierLabel, Tone: "success"},
		{Label: "最近同步时间", Value: emptyFallback(st.LastSyncAt, "尚未同步")},
	}
	if len(svc.IPv6) > 0 {
		kvItems = append(kvItems, sdk.KV{Label: "独立公网 IPv6 地址", Value: strings.Join(svc.IPv6, ", "), Mono: true, Tone: "success"})
	}
	blocks = append(blocks, sdk.Block{
		Type:  "kv",
		Title: "网络接入概览",
		Items: kvItems,
	})

	var mappedRows []sdk.Row
	for _, s := range st.Slots {
		if !s.Mapped {
			continue
		}
		cmd := fmt.Sprintf("%s:%d", s.ExtIP, s.ExtPort)
		kind := "自定义端口"
		switch s.IntPort {
		case 22:
			cmd = fmt.Sprintf("ssh root@%s -p %d", s.ExtIP, s.ExtPort)
			kind = "SSH 命令行"
		case 3389:
			cmd = fmt.Sprintf("%s:%d", s.ExtIP, s.ExtPort)
			kind = "Windows RDP 地址"
		case 80:
			cmd = fmt.Sprintf("http://%s:%d", s.ExtIP, s.ExtPort)
			kind = "HTTP 访问"
		case 443:
			cmd = fmt.Sprintf("https://%s:%d", s.ExtIP, s.ExtPort)
			kind = "HTTPS 访问"
		}
		mappedRows = append(mappedRows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: kind, Tone: "info"},
				{Text: cmd, Mono: true, Sub: s.Remark},
			},
			Buttons: []sdk.Button{
				{
					Label:     "一键复制",
					Action:    "copy",
					CopyValue: cmd,
					Style:     "secondary",
				},
			},
		})
	}
	if len(mappedRows) > 0 {
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   "已启用端口连接方式速查",
			Columns: []string{"用途", "连接命令 / 地址"},
			Rows:    mappedRows,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: "固定端口与安全说明",
		Text:  "1. 套餐配额内的外部公网端口由系统在开服时从端口池随机固定分配，仅管理员可修改外部端口。\n2. 您可随时对已分配的固定端口修改虚拟机内网目标端口或更换协议，无需联系客服。\n3. 白名单仅支持单个公网 IPv4（例如 114.80.12.34），禁止填写 0.0.0.0/0 或网段。",
	})
	return blocks
}

func buildAddWhitelistModal(eq EffectiveQuota, currentCount int) *sdk.ModalSpec {
	return &sdk.ModalSpec{
		Title:       "添加源 IPv4 白名单",
		Description: fmt.Sprintf("当前已配置 %d / %d 个公网 IP。加入白名单后您的 NAT 端口将立即向该来源 IP 放行。", currentCount, eq.WhitelistQuota),
		SubmitLabel: "确认添加并放行",
		Fields: []sdk.FormField{
			{
				Key:         "ip",
				Label:       "单个公网 IPv4 地址",
				Type:        "text",
				Placeholder: "例如 114.80.12.34",
				Help:        "严格校验单个公网 IPv4：禁止填写 0.0.0.0/0、CIDR (/24)、IP 范围、私网 IP (192.168.x/10.x) 或 CGNAT (100.64.x)。",
				Required:    true,
			},
		},
	}
}

func actorName(req *sdk.Request) string {
	if req.Actor.Email != "" {
		return req.Actor.Type + ":" + req.Actor.Email
	}
	if req.Actor.ID != "" {
		return req.Actor.Type + ":" + req.Actor.ID
	}
	return req.Actor.Type
}

func usagePct(used, quota int) int {
	if quota <= 0 {
		if used > 0 {
			return 100
		}
		return 0
	}
	p := used * 100 / quota
	if p > 100 {
		p = 100
	}
	return p
}

func quotaTone(used, quota int) string {
	if quota <= 0 || used >= quota {
		return "warning"
	}
	return "info"
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func emptyFallback(s, fb string) string {
	if strings.TrimSpace(s) == "" {
		return fb
	}
	return s
}
