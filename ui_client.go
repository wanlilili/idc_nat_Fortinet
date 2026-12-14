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
			Text: fmt.Sprintf("端口映射已生效：%s:%d 转至 %s:%d", s.ExtIP, s.ExtPort, s.IntIP, s.IntPort),
		}
		return renderClientPanel(cfg, svc, "ports", notice, fmt.Sprintf("bind %s:%d->%s:%d", s.ExtIP, s.ExtPort, s.IntIP, s.IntPort))

	case "slot_unbind":
		s, err := UnbindSlot(cfg, svc, actorLabel, false, TrimInput(req.Input, "slot_id"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已停用 %s:%d 的转发规则，公网端口已保留", s.ExtIP, s.ExtPort),
		}
		return renderClientPanel(cfg, svc, "ports", notice, fmt.Sprintf("unbind %s:%d", s.ExtIP, s.ExtPort))

	case "wl_add":
		ip := TrimInput(req.Input, "ip")
		if err := AddWhitelistIP(cfg, svc, actorLabel, false, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: "已添加白名单地址：" + ip,
		}
		return renderClientPanel(cfg, svc, "whitelist", notice, "whitelist add "+ip)

	case "wl_remove":
		ip := TrimInput(req.Input, "ip")
		if err := RemoveWhitelistIP(cfg, svc, actorLabel, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "warning",
			Text: "已移除白名单地址：" + ip,
		}
		return renderClientPanel(cfg, svc, "whitelist", notice, "whitelist remove "+ip)

	case "wl_replace":
		raw := TrimInput(req.Input, "ips")
		if err := ReplaceWhitelistIPs(cfg, svc, actorLabel, false, raw); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: "访问白名单已更新",
		}
		return renderClientPanel(cfg, svc, "whitelist", notice, "whitelist replace")

	case "svc_sync":
		if err := SyncServiceToFortiGate(cfg, svc, actorLabel); err != nil {
			return &sdk.Response{UserError: "同步失败：" + err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: "端口映射与访问白名单已完成同步",
		}
		return renderClientPanel(cfg, svc, "ports", notice, "sync service "+svc.ID)

	case "admin_slot_change_ext", "admin_slot_reroll", "admin_reroll_all", "admin_slot_add", "admin_slot_delete", "admin_override", "admin_override_clear":
		return &sdk.Response{UserError: "公网端口由系统统一分配，不支持自助变更"}
	}

	return renderClientPanel(cfg, svc, "ports", nil, "")
}

func renderClientPanel(cfg *Settings, svc *sdk.Service, activeTab string, notice *sdk.Notice, audit string) *sdk.Response {
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return &sdk.Response{UserError: "读取端口映射状态失败：" + err.Error()}
	}
	gw, eq, _, _ := resolveServiceContext(cfg, svc, st)
	if gw == nil && st.GatewayID != "" {
		if fGw, ok := findGatewayByID(cfg, st.GatewayID); ok {
			gw = fGw
			eq = ResolveQuotaForGateway(cfg, svc, gw, loadPlanTiers(), st.Override, loadIPPoolsForGateway(cfg, gw))
		}
	}

	// Hide cleanly on non-NAT plans unless slots remain.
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

	statusLabel := "已启用"
	statusTone := "success"
	switch {
	case !apiReady:
		statusLabel = "初始化中"
		statusTone = "warning"
	case !isActive:
		statusLabel = "已暂停"
		statusTone = "warning"
	case mappedCount == 0:
		statusLabel = "待配置转发"
		statusTone = "info"
	case cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0:
		statusLabel = "未设白名单"
		statusTone = "warning"
	}

	var badges []string
	if len(svc.IPv6) > 0 {
		badges = append(badges, "IPv6 "+svc.IPv6[0])
	}

	whitelistMetricSub := "仅允许白名单地址访问"
	wlTone := quotaTone(len(st.Whitelist), eq.WhitelistQuota)
	if cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0 {
		whitelistMetricSub = "尚未配置，外部访问已锁定"
		wlTone = "warning"
	} else if len(st.Whitelist) > 0 {
		whitelistMetricSub = fmt.Sprintf("剩余可添加 %d 个公网地址", maxInt(0, eq.WhitelistQuota-len(st.Whitelist)))
	}

	addWLModal := buildAddWhitelistModal(eq, len(st.Whitelist))

	canMutate := apiReady && isActive && eq.Enabled
	wlDisabledReason := ""
	switch {
	case !apiReady:
		wlDisabledReason = "网关服务尚未就绪"
	case !eq.Enabled:
		wlDisabledReason = eq.DisabledReason
	case !isActive:
		wlDisabledReason = "仅运行中实例支持此操作"
	case len(st.Whitelist) >= eq.WhitelistQuota:
		wlDisabledReason = "已达到访问白名单配额上限"
	}

	heroActions := []sdk.Button{
		{
			Label:     "复制公网地址",
			Action:    "copy",
			CopyValue: eq.PublicIP,
			Style:     "secondary",
		},
		{
			Label:          "添加白名单",
			Action:         "wl_add",
			Style:          "primary",
			Disabled:       !canMutate || len(st.Whitelist) >= eq.WhitelistQuota,
			DisabledReason: wlDisabledReason,
			Modal:          addWLModal,
		},
		{
			Label:  "刷新",
			Action: "refresh",
			Values: map[string]string{"tab": emptyFallback(activeTab, "ports")},
			Style:  "ghost",
		},
	}

	hero := &sdk.HeroSpec{
		Icon:        "Shield",
		Eyebrow:     emptyFallback(eq.TierLabel, "NAT 端口映射"),
		Title:       "NAT 公网入口 · " + eq.PublicIP,
		Subtitle:    fmt.Sprintf("已分配 %d 个固定公网端口，支持自助设置内网转发目标与访问白名单", slotTotal),
		StatusLabel: statusLabel,
		StatusTone:  statusTone,
		Badges:      badges,
		Metrics: []sdk.HeroMetric{
			{
				Label:   "映射端口",
				Value:   fmt.Sprintf("%d / %d", mappedCount, slotTotal),
				Sub:     "已启用端口数量与配额",
				Percent: portPct,
				ShowBar: true,
				Tone:    "info",
			},
			{
				Label:   "访问白名单",
				Value:   fmt.Sprintf("%d / %d", len(st.Whitelist), eq.WhitelistQuota),
				Sub:     whitelistMetricSub,
				Percent: wlPct,
				ShowBar: true,
				Tone:    wlTone,
			},
			{
				Label: "内网目标地址",
				Value: intIPDisplay,
				Sub:   "端口映射转发目标",
				Tone:  "info",
			},
		},
		Actions: heroActions,
	}

	if cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0 && eq.Enabled {
		hero.GuideTitle = "使用引导"
		hero.GuideTone = "warning"
		hero.GuideText = "当前尚未添加访问白名单，外部访问处于锁定状态，请按以下步骤启用。"
		hero.GuideSteps = []string{
			"点击添加白名单，填入您的公网 IPv4 地址",
			"在端口列表中配置转发协议与实例内网端口",
			"配置完成后即可通过公网地址与端口访问服务",
		}
	}

	cc := loadComplianceConfig()
	needCompliance := canMutate && needsCompliancePrompt(cc, st)

	portsBlocks := buildClientSlotsTab(cfg, svc, st, canMutate, cc, needCompliance)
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
				Label:  "端口列表",
				Icon:   "Server",
				Badge:  fmt.Sprintf("%d/%d", mappedCount, slotTotal),
				Blocks: portsBlocks,
			},
			{
				ID:     "whitelist",
				Label:  "访问白名单",
				Icon:   "Lock",
				Badge:  fmt.Sprintf("%d/%d", len(st.Whitelist), eq.WhitelistQuota),
				Blocks: wlBlocks,
			},
			{
				ID:     "connect",
				Label:  "连接信息",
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

func buildClientSlotsTab(cfg *Settings, svc *sdk.Service, st *ServiceNATState, canMutate bool, cc ComplianceConfig, needCompliance bool) []sdk.Block {
	var blocks []sdk.Block
	if st.SyncError != "" {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "danger",
			Title: "规则同步异常",
			Text:  st.SyncError,
		})
	}
	if len(st.Slots) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "等待分配端口资源",
			Text:  "当前实例尚未分配公网映射端口，请稍后刷新或联系管理员处理。",
		})
		return blocks
	}

	rows := make([]sdk.Row, 0, len(st.Slots))
	for _, s := range st.Slots {
		extAddr := fmt.Sprintf("%s:%d", s.ExtIP, s.ExtPort)

		targetCell := sdk.Cell{Text: "未配置", Tone: "neutral"}
		statusText, statusTone := "未配置", "neutral"
		if s.Mapped {
			targetCell = sdk.Cell{
				Text: fmt.Sprintf("%s → %d", ProtocolLabel(s.Protocol), s.IntPort),
				Mono: true,
				Sub:  s.Remark,
			}
			statusText, statusTone = "已启用", "success"
			if st.Suspended || st.StatusSuspendedHint(svc) {
				statusText, statusTone = "已暂停", "warning"
			} else if cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0 {
				statusText, statusTone = "待白名单", "warning"
			}
		}

		var rowBtns []sdk.Button
		if canMutate {
			bindLabel := "配置"
			bindStyle := "primary"
			curProto := "tcp"
			curIntPort := ""
			if s.Mapped {
				bindLabel = "编辑"
				bindStyle = "secondary"
				curProto = s.Protocol
				curIntPort = strconv.Itoa(s.IntPort)
			}
			bindDesc := "设置转发至实例内部的目标协议与端口号"
			bindSubmit := "保存配置"
			bindFields := []sdk.FormField{
				{
					Key:      "protocol",
					Label:    "传输协议",
					Type:     "select",
					Value:    curProto,
					Required: true,
					Options: []sdk.SelectOption{
						{Value: "tcp", Label: "TCP"},
						{Value: "udp", Label: "UDP"},
						{Value: "tcp_udp", Label: "TCP 与 UDP"},
					},
				},
				{
					Key:         "int_port",
					Label:       "内网目标端口",
					Type:        "number",
					Value:       curIntPort,
					Placeholder: "1–65535，例如 22 或 3389",
					Required:    true,
				},
				{
					Key:         "remark",
					Label:       "备注",
					Type:        "text",
					Value:       s.Remark,
					Placeholder: "选填，例如 SSH 远程",
				},
			}
			if needCompliance {
				bindDesc = buildComplianceDescription(cc, bindDesc)
				bindSubmit = "同意合规承诺并保存"
				bindFields = append(bindFields, buildComplianceField(cc))
			}
			rowBtns = append(rowBtns, sdk.Button{
				Label:  bindLabel,
				Action: "slot_bind",
				Style:  bindStyle,
				Values: map[string]string{"slot_id": s.ID},
				Modal: &sdk.ModalSpec{
					Title:       "配置内网转发 · " + extAddr,
					Description: bindDesc,
					SubmitLabel: bindSubmit,
					Fields:      bindFields,
				},
			})

			rowBtns = append(rowBtns, buildClientSlotActionMenu(s, extAddr, cc, needCompliance))
		} else {
			rowBtns = append(rowBtns, sdk.Button{
				Label:     "复制地址",
				Action:    "copy",
				CopyValue: extAddr,
				Style:     "ghost",
			})
		}

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: extAddr, Mono: true},
				targetCell,
				{Text: statusText, Tone: statusTone},
			},
			Buttons: rowBtns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   "固定端口映射清单",
		Columns: []string{"公网地址", "内网转发", "状态"},
		Rows:    rows,
	})
	if st.MappedCount() > 0 && canMutate {
		blocks = append(blocks, sdk.Block{
			Type: "actions",
			Text: "如规则状态异常，可手动触发一次全量同步。",
			Buttons: []sdk.Button{
				{
					Label:  "同步规则",
					Action: "svc_sync",
					Style:  "secondary",
				},
			},
		})
	}
	return blocks
}

func buildClientSlotActionMenu(s PortSlot, extAddr string, cc ComplianceConfig, needCompliance bool) sdk.Button {
	mkQuick := func(label, desc, badge, proto, intPort, remark string) sdk.Button {
		btn := sdk.Button{
			Label:       label,
			Description: desc,
			Badge:       badge,
			Action:      "slot_bind",
			Values: map[string]string{
				"slot_id":  s.ID,
				"protocol": proto,
				"int_port": intPort,
				"remark":   remark,
			},
		}
		if needCompliance {
			btn.Modal = &sdk.ModalSpec{
				Title:       "合规使用承诺 · " + label,
				Description: buildComplianceDescription(cc, fmt.Sprintf("即将把 %s 映射至内网 %s 端口 %s", extAddr, strings.ToUpper(proto), intPort)),
				SubmitLabel: "同意并立即生效",
				Fields:      []sdk.FormField{buildComplianceField(cc)},
			}
		}
		return btn
	}
	menu := []sdk.Button{
		{
			Label:       "复制公网地址",
			Description: extAddr,
			Action:      "copy",
			CopyValue:   extAddr,
		},
		mkQuick("映射至 SSH", "转发至实例内网 TCP 22 端口", "TCP 22", "tcp", "22", "SSH 远程"),
		mkQuick("映射至 RDP", "转发至实例内网 TCP 3389 端口", "TCP 3389", "tcp", "3389", "远程桌面"),
		mkQuick("映射至 HTTP", "转发至实例内网 TCP 80 端口", "TCP 80", "tcp", "80", "Web HTTP"),
		mkQuick("映射至 HTTPS", "转发至实例内网 TCP 443 端口", "TCP 443", "tcp", "443", "Web HTTPS"),
	}
	if s.Mapped {
		menu = append(menu, sdk.Button{
			Label:   "停用转发",
			Action:  "slot_unbind",
			Style:   "danger",
			Confirm: fmt.Sprintf("确认停用 %s 的端口转发？公网端口 %d 将继续为您保留。", extAddr, s.ExtPort),
			Values:  map[string]string{"slot_id": s.ID},
		})
	}
	return sdk.Button{
		Label:  "操作",
		Action: "slot_menu",
		Style:  "ghost",
		Menu:   menu,
	}
}

func buildClientWhitelistTab(cfg *Settings, svc *sdk.Service, st *ServiceNATState, eq EffectiveQuota, canMutate bool, wlDisabledReason string, addWLModal *sdk.ModalSpec) []sdk.Block {
	var blocks []sdk.Block
	if len(st.Whitelist) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "尚未配置访问白名单",
			Text:  "未配置白名单时外部无法访问映射端口，请添加您的公网 IPv4 地址以开启放行。",
		})
	} else {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "success",
			Title: fmt.Sprintf("访问白名单已生效，已配置 %d / %d 个公网地址", len(st.Whitelist), eq.WhitelistQuota),
			Text:  "仅以下列表中的源 IPv4 地址允许访问本机已启用的 NAT 映射端口。",
		})
	}

	if canMutate {
		blocks = append(blocks, sdk.Block{
			Type: "actions",
			Buttons: []sdk.Button{
				{
					Label:          "添加白名单",
					Action:         "wl_add",
					Style:          "primary",
					Disabled:       len(st.Whitelist) >= eq.WhitelistQuota,
					DisabledReason: wlDisabledReason,
					Modal:          addWLModal,
				},
				{
					Label:  "批量编辑",
					Action: "wl_replace",
					Style:  "secondary",
					Modal: &sdk.ModalSpec{
						Title:       "批量编辑访问白名单",
						Description: fmt.Sprintf("当前最多保留 %d 个公网 IPv4 地址，输入后按回车确认；清空保存将暂停全部公网访问。", eq.WhitelistQuota),
						SubmitLabel: "保存白名单",
						Fields: []sdk.FormField{
							{
								Key:         "ips",
								Label:       "公网 IPv4 列表",
								Type:        "tags",
								Value:       strings.Join(st.Whitelist, ","),
								Placeholder: "输入单个公网 IPv4 地址后按回车",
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
					{Text: "已放行", Tone: "success"},
				},
				Buttons: []sdk.Button{
					{
						Label:     "复制",
						Action:    "copy",
						CopyValue: ip,
						Style:     "ghost",
					},
					{
						Label:   "移除",
						Action:  "wl_remove",
						Style:   "danger",
						Confirm: fmt.Sprintf("确认移除白名单地址 %s？若列表清空，所有公网端口将停止放行。", ip),
						Values:  map[string]string{"ip": ip},
					},
				},
			})
		}
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   "已放行源地址清单",
			Columns: []string{"公网 IPv4 地址", "状态"},
			Rows:    rows,
		})
	}
	return blocks
}

func buildClientConnectTab(svc *sdk.Service, st *ServiceNATState, eq EffectiveQuota, intIPDisplay string) []sdk.Block {
	var blocks []sdk.Block

	kvItems := []sdk.KV{
		{Label: "公网入口地址", Value: eq.PublicIP, Mono: true, Tone: "info"},
		{Label: "实例内网地址", Value: intIPDisplay, Mono: true},
		{Label: "端口配额", Value: fmt.Sprintf("%d 个，已启用 %d 个", len(st.Slots), st.MappedCount()), Tone: "success"},
		{Label: "服务档位", Value: emptyFallback(eq.TierLabel, "标准配额"), Tone: "success"},
		{Label: "最近同步", Value: emptyFallback(st.LastSyncAt, "暂未同步")},
	}
	if st.ComplianceAcceptedAt != "" {
		kvItems = append(kvItems, sdk.KV{Label: "合规承诺", Value: "已签署 · " + st.ComplianceAcceptedAt, Tone: "success"})
	}
	if len(svc.IPv6) > 0 {
		kvItems = append(kvItems, sdk.KV{Label: "公网 IPv6 地址", Value: strings.Join(svc.IPv6, ", "), Mono: true, Tone: "success"})
	}
	blocks = append(blocks, sdk.Block{
		Type:  "kv",
		Title: "网络接入参数",
		Items: kvItems,
	})

	var mappedRows []sdk.Row
	for _, s := range st.Slots {
		if !s.Mapped {
			continue
		}
		cmd := fmt.Sprintf("%s:%d", s.ExtIP, s.ExtPort)
		kind := emptyFallback(s.Remark, "自定义端口")
		switch s.IntPort {
		case 22:
			cmd = fmt.Sprintf("ssh root@%s -p %d", s.ExtIP, s.ExtPort)
			kind = "SSH 连接"
		case 3389:
			cmd = fmt.Sprintf("%s:%d", s.ExtIP, s.ExtPort)
			kind = "远程桌面"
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
				{Text: cmd, Mono: true},
			},
			Buttons: []sdk.Button{
				{
					Label:     "复制",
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
			Title:   "已启用端口连接指引",
			Columns: []string{"服务类型", "访问地址"},
			Rows:    mappedRows,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: "端口使用说明",
		Text:  "1. 分配的公网端口号固定不变，如需调整请联系客服处理。\n2. 您可随时修改每个公网端口对应的实例内网端口与传输协议。\n3. 源地址白名单仅支持单个公网 IPv4 地址，不支持填写零地址或网段格式。",
	})
	return blocks
}

func buildAddWhitelistModal(eq EffectiveQuota, currentCount int) *sdk.ModalSpec {
	return &sdk.ModalSpec{
		Title:       "添加访问白名单",
		Description: fmt.Sprintf("当前已使用 %d / %d 个白名单配额，保存后立即对已启用端口生效。", currentCount, eq.WhitelistQuota),
		SubmitLabel: "确认添加",
		Fields: []sdk.FormField{
			{
				Key:         "ip",
				Label:       "公网 IPv4 地址",
				Type:        "text",
				Placeholder: "例如 114.80.12.34",
				Help:        "仅支持单个有效公网 IPv4 地址，不支持网段与私网地址",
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
