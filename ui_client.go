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
		if activeTab == "" {
			activeTab = "ports"
		}
		return renderClientPanel(cfg, svc, activeTab, nil, "")

	case "port_create":
		m, err := CreateMapping(cfg, svc, actorLabel, false, req.Input)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("映射成功：%s:%d → %s:%d（%s）", m.ExtIP, m.ExtPort, m.IntIP, m.IntPort, ProtocolLabel(m.Protocol)),
		}
		return renderClientPanel(cfg, svc, "ports", notice, fmt.Sprintf("create %s:%d->%s:%d", m.ExtIP, m.ExtPort, m.IntIP, m.IntPort))

	case "port_update":
		m, err := UpdateMapping(cfg, svc, actorLabel, false, req.Input)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已更新端口映射 %s:%d → %s:%d", m.ExtIP, m.ExtPort, m.IntIP, m.IntPort),
		}
		return renderClientPanel(cfg, svc, "ports", notice, fmt.Sprintf("update %s:%d->%d", m.ExtIP, m.ExtPort, m.IntPort))

	case "port_delete":
		m, err := DeleteMapping(cfg, svc.ID, svc.Hostname, actorLabel, TrimInput(req.Input, "mapping_id"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已删除映射 %s:%d 并回收公网端口", m.ExtIP, m.ExtPort),
		}
		return renderClientPanel(cfg, svc, "ports", notice, fmt.Sprintf("delete %s:%d", m.ExtIP, m.ExtPort))

	case "wl_add":
		ip := TrimInput(req.Input, "ip")
		if err := AddWhitelistIP(cfg, svc, actorLabel, false, ip); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		notice := &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已添加白名单 IP：%s（全量 NAT 规则已实时放行）", ip),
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
			Text: "已完成当前实例所有 NAT 规则与白名单的飞塔一致性校验",
		}
		return renderClientPanel(cfg, svc, "ports", notice, "sync service "+svc.ID)
	}

	return renderClientPanel(cfg, svc, "ports", nil, "")
}

func renderClientPanel(cfg *Settings, svc *sdk.Service, activeTab string, notice *sdk.Notice, audit string) *sdk.Response {
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return &sdk.Response{UserError: "读取 NAT 状态失败：" + err.Error()}
	}
	tiers := loadPlanTiers()
	pools := loadIPPools(cfg)
	eq := ResolveQuota(cfg, svc, tiers, st.Override, pools)

	// Hide cleanly on non-NAT plans unless legacy mappings remain to manage/delete.
	if !eq.Enabled && len(st.Mappings) == 0 && len(st.Whitelist) == 0 {
		return &sdk.Response{Hidden: true}
	}

	intIPDisplay := "待分配"
	if ip, err := SelectInternalIPv4(svc, cfg); err == nil {
		intIPDisplay = ip
	} else if st.InternalIP != "" {
		intIPDisplay = st.InternalIP
	}

	apiReady := cfg.ReadyForAPI() == nil
	isActive := strings.EqualFold(svc.Status, "active") && !st.Suspended

	// Quota usage percentages.
	portPct := usagePct(len(st.Mappings), eq.PortQuota)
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
	case len(st.Mappings) == 0 && cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0:
		statusLabel = "待初始化"
		statusTone = "info"
	case cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0:
		statusLabel = "未设白名单 · 入口锁定"
		statusTone = "warning"
	}

	badges := []string{"IPv4 NAT", fmt.Sprintf("端口范围 %d–%d", cfg.PortMin, cfg.PortMax)}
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

	createModal := buildCreateMappingModal(cfg, eq, false)
	addWLModal := buildAddWhitelistModal(eq, len(st.Whitelist))

	canMutate := apiReady && isActive && eq.Enabled
	portDisabledReason := ""
	switch {
	case !apiReady:
		portDisabledReason = "管理员尚未完成飞塔连接配置"
	case !eq.Enabled:
		portDisabledReason = eq.DisabledReason
	case !isActive:
		portDisabledReason = "仅运行中(active)服务器支持操作"
	case len(st.Mappings) >= eq.PortQuota:
		portDisabledReason = fmt.Sprintf("已达端口配额上限 (%d 个)", eq.PortQuota)
	}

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
			Label:          "新建端口映射",
			Action:         "port_create",
			Style:          "primary",
			Disabled:       !canMutate || len(st.Mappings) >= eq.PortQuota,
			DisabledReason: portDisabledReason,
			Modal:          createModal,
		},
		buildQuickPresetMenu(canMutate && len(st.Mappings) < eq.PortQuota, portDisabledReason),
		{
			Label:          "添加白名单 IP",
			Action:         "wl_add",
			Style:          "secondary",
			Disabled:       !canMutate || len(st.Whitelist) >= eq.WhitelistQuota,
			DisabledReason: wlDisabledReason,
			Modal:          addWLModal,
		},
	}

	hero := &sdk.HeroSpec{
		Icon:        "Shield",
		Eyebrow:     eq.TierLabel,
		Title:       "NAT 公网入口 · " + eq.PublicIP,
		Subtitle:    fmt.Sprintf("为实例 %s (%s) 提供高安全公网端口映射与源 IP 白名单防护", svc.Hostname, intIPDisplay),
		StatusLabel: statusLabel,
		StatusTone:  statusTone,
		Badges:      badges,
		Metrics: []sdk.HeroMetric{
			{
				Label:   "NAT 端口配额",
				Value:   fmt.Sprintf("%d / %d 个", len(st.Mappings), eq.PortQuota),
				Sub:     fmt.Sprintf("剩余可建 %d 个", maxInt(0, eq.PortQuota-len(st.Mappings))),
				Percent: portPct,
				ShowBar: true,
				Tone:    quotaTone(len(st.Mappings), eq.PortQuota),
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
		hero.GuideTitle = "快速上手 · 三步安全打通公网端口"
		hero.GuideTone = "warning"
		hero.GuideText = "为保证服务器不被公网扫描爆破，当前未添加白名单前，飞塔入站规则默认锁闭（仅允许测试保留 IP 192.0.2.1）。"
		hero.GuideSteps = []string{
			"点击「添加白名单 IP」填入您的公网 IPv4",
			"点击「新建端口映射」或「快捷预设」分配端口",
			"使用 公网IP:分配端口 进行安全连接",
		}
	}

	portsBlocks := buildClientPortsTab(cfg, svc, st, eq, canMutate, createModal, portDisabledReason)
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
				Label:  "端口映射",
				Icon:   "Server",
				Badge:  fmt.Sprintf("%d/%d", len(st.Mappings), eq.PortQuota),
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
			"public_ip":       eq.PublicIP,
			"internal_ip":     intIPDisplay,
			"port_quota":      eq.PortQuota,
			"port_used":       len(st.Mappings),
			"whitelist_quota": eq.WhitelistQuota,
			"whitelist":       st.Whitelist,
			"mappings":        st.Mappings,
		},
	}
}

func buildClientPortsTab(cfg *Settings, svc *sdk.Service, st *ServiceNATState, eq EffectiveQuota, canMutate bool, createModal *sdk.ModalSpec, portDisabledReason string) []sdk.Block {
	var blocks []sdk.Block
	if st.SyncError != "" {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "danger",
			Title: "最近一次与飞塔网关同步出现异常",
			Text:  st.SyncError,
		})
	}
	if len(st.Mappings) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "info",
			Title: "尚未创建 NAT 端口映射",
			Text:  fmt.Sprintf("当前套餐支持创建最多 %d 个公网映射（TCP / UDP / TCP+UDP 双协议均占 1 个端口配额）。点击右上角「新建端口映射」或下方按钮立即创建。", eq.PortQuota),
		})
		if canMutate {
			blocks = append(blocks, sdk.Block{
				Type: "actions",
				Buttons: []sdk.Button{
					{
						Label:  "立即创建第一个映射",
						Action: "port_create",
						Style:  "primary",
						Modal:  createModal,
					},
					buildQuickPresetMenu(true, ""),
				},
			})
		}
		return blocks
	}

	rows := make([]sdk.Row, 0, len(st.Mappings))
	for _, m := range st.Mappings {
		statusText, statusTone := "白名单放行", "success"
		if st.Suspended || st.StatusSuspendedHint(svc) {
			statusText, statusTone = "已暂停冻结", "warning"
		} else if cfg.RequireWhitelistBeforeOpen && len(st.Whitelist) == 0 {
			statusText, statusTone = "入口锁定中", "warning"
		}

		remarkText := m.Remark
		if remarkText == "" {
			remarkText = "—"
		}
		extAddr := fmt.Sprintf("%s:%d", m.ExtIP, m.ExtPort)
		intAddr := fmt.Sprintf("%s:%d", m.IntIP, m.IntPort)

		var rowBtns []sdk.Button
		rowBtns = append(rowBtns, sdk.Button{
			Label:     "复制入口",
			Action:    "copy",
			CopyValue: extAddr,
			Style:     "ghost",
		})
		if canMutate {
			rowBtns = append(rowBtns, sdk.Button{
				Label:  "编辑",
				Action: "port_update",
				Style:  "secondary",
				Values: map[string]string{"mapping_id": m.ID},
				Modal: &sdk.ModalSpec{
					Title:       "修改映射目标 · " + extAddr,
					Description: "公网入口地址和协议保持不变，可调整转发到的虚拟机内网端口及备注。",
					SubmitLabel: "保存修改",
					Fields: []sdk.FormField{
						{
							Key:      "int_port",
							Label:    "虚拟机内网端口",
							Type:     "number",
							Value:    strconv.Itoa(m.IntPort),
							Required: true,
						},
						{
							Key:         "remark",
							Label:       "备注名称",
							Type:        "text",
							Value:       m.Remark,
							Placeholder: "例如 SSH 远程、面板端口",
						},
					},
				},
			})
		}
		rowBtns = append(rowBtns, sdk.Button{
			Label:   "删除",
			Action:  "port_delete",
			Style:   "danger",
			Confirm: fmt.Sprintf("确认删除公网映射 %s？删除后飞塔将立即回收端口 %d 并断开该端口会话。", extAddr, m.ExtPort),
			Values:  map[string]string{"mapping_id": m.ID},
		})

		rows = append(rows, sdk.Row{
			Cells: []sdk.Cell{
				{Text: ProtocolLabel(m.Protocol), Tone: "info"},
				{Text: extAddr, Mono: true, Sub: m.VIPGroup},
				{Text: intAddr, Mono: true},
				{Text: remarkText},
				{Text: statusText, Tone: statusTone},
			},
			Buttons: rowBtns,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:    "table",
		Title:   "已开通端口映射列表",
		Columns: []string{"协议", "公网入口", "内网目标", "备注", "状态"},
		Rows:    rows,
	})
	blocks = append(blocks, sdk.Block{
		Type: "actions",
		Text: "如遇虚拟机网络变更或怀疑防火墙规则不同步，可手动触发单机全量校验。",
		Buttons: []sdk.Button{
			{
				Label:  "刷新",
				Action: "refresh",
				Values: map[string]string{"tab": "ports"},
				Style:  "ghost",
			},
			{
				Label:  "强制同步至飞塔",
				Action: "svc_sync",
				Style:  "secondary",
			},
		},
	})
	return blocks
}

func buildClientWhitelistTab(cfg *Settings, svc *sdk.Service, st *ServiceNATState, eq EffectiveQuota, canMutate bool, wlDisabledReason string, addWLModal *sdk.ModalSpec) []sdk.Block {
	var blocks []sdk.Block
	if len(st.Whitelist) == 0 {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "warning",
			Title: "当前尚未设置任何来源 IP 白名单",
			Text:  "为彻底杜绝空 src-filter 全公网放行风险，系统已在飞塔下发测试黑洞 192.0.2.1：所有外部 IP 目前均无法访问您的 NAT 映射端口。请点击下方添加您的真实公网 IPv4（单 IP，禁止 CIDR/范围）。",
		})
	} else {
		blocks = append(blocks, sdk.Block{
			Type:  "callout",
			Tone:  "success",
			Title: fmt.Sprintf("白名单防护已激活（已配置 %d / %d 个公网 IP）", len(st.Whitelist), eq.WhitelistQuota),
			Text:  "仅下方列表中的源 IPv4 可访问您的公网 NAT 映射端口；公网 IPv6 直连流量不经过 IPv4 NAT 白名单（受网络安全审计策略约束）。",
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
					{Text: "全部已开通 NAT 映射", Tone: "neutral"},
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
		{Label: "NAT 公网入口 IPv4", Value: eq.PublicIP, Mono: true, Tone: "info"},
		{Label: "虚拟机内网 IPv4", Value: intIPDisplay, Mono: true},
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

	if len(st.Mappings) > 0 {
		rows := make([]sdk.Row, 0, len(st.Mappings))
		for _, m := range st.Mappings {
			cmd := fmt.Sprintf("%s:%d", m.ExtIP, m.ExtPort)
			kind := "自定义端口"
			switch m.IntPort {
			case 22:
				cmd = fmt.Sprintf("ssh root@%s -p %d", m.ExtIP, m.ExtPort)
				kind = "SSH 命令行"
			case 3389:
				cmd = fmt.Sprintf("%s:%d", m.ExtIP, m.ExtPort)
				kind = "Windows RDP 地址"
			case 80:
				cmd = fmt.Sprintf("http://%s:%d", m.ExtIP, m.ExtPort)
				kind = "HTTP 访问"
			case 443:
				cmd = fmt.Sprintf("https://%s:%d", m.ExtIP, m.ExtPort)
				kind = "HTTPS 访问"
			}
			rows = append(rows, sdk.Row{
				Cells: []sdk.Cell{
					{Text: kind, Tone: "info"},
					{Text: cmd, Mono: true, Sub: m.Remark},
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
		blocks = append(blocks, sdk.Block{
			Type:    "table",
			Title:   "常用连接方式速查",
			Columns: []string{"用途", "连接命令 / 地址"},
			Rows:    rows,
		})
	}

	blocks = append(blocks, sdk.Block{
		Type:  "callout",
		Tone:  "info",
		Title: "安全与合规提示",
		Text:  "1. 每次修改白名单均会秒级同步至您名下的全部 FortiGate NAT VIP，支持实时增删。\n2. 仅允许填写单个公网 IPv4（例如家用宽带或办公出口公网 IP），不支持 0.0.0.0/0 或网段。\n3. 虚拟机出站访问受数据中心防火墙合规策略审计保护。",
	})
	return blocks
}

func buildCreateMappingModal(cfg *Settings, eq EffectiveQuota, staff bool) *sdk.ModalSpec {
	fields := []sdk.FormField{
		{
			Key:      "protocol",
			Label:    "传输协议",
			Type:     "select",
			Value:    "tcp",
			Required: true,
			Options: []sdk.SelectOption{
				{Value: "tcp", Label: "TCP（SSH / RDP / Web / 面板）"},
				{Value: "udp", Label: "UDP（游戏 / 语音 / QUIC）"},
				{Value: "tcp_udp", Label: "TCP + UDP 双协议（共占 1 个端口配额）"},
			},
		},
		{
			Key:         "int_port",
			Label:       "虚拟机内网目标端口",
			Type:        "number",
			Placeholder: "例如 22、80、443、3389 或自定义端口 (1–65535)",
			Required:    true,
		},
	}

	if staff || cfg.AllowCustomExtPort {
		fields = append(fields,
			sdk.FormField{
				Key:      "port_mode",
				Label:    "公网端口分配方式",
				Type:     "select",
				Value:    "auto",
				Required: true,
				Options: []sdk.SelectOption{
					{Value: "auto", Label: "系统自动随机分配空闲公网端口（推荐）"},
					{Value: "custom", Label: fmt.Sprintf("手动指定公网端口 (%d–%d)", cfg.PortMin, cfg.PortMax)},
				},
			},
			sdk.FormField{
				Key:         "ext_port",
				Label:       "指定公网端口号",
				Type:        "number",
				Placeholder: fmt.Sprintf("填写 %d–%d 之间未被占用的端口", cfg.PortMin, cfg.PortMax),
				Help:        "避开系统保留端口（22/80/443/3389/8006/8964 等）；若已被占用系统会提示更换。",
				DependsOn:   &sdk.FieldDependency{Field: "port_mode", Equals: "custom"},
			},
		)
	}

	fields = append(fields, sdk.FormField{
		Key:         "remark",
		Label:       "映射备注（可选）",
		Type:        "text",
		Placeholder: "例如 SSH 管理、Minecraft、面板后端",
	})

	return &sdk.ModalSpec{
		Title:       "新建 NAT 公网端口映射",
		Description: fmt.Sprintf("入口 IP：%s。添加后将自动绑定至您的源 IP 白名单策略。", eq.PublicIP),
		SubmitLabel: "确认开通映射",
		Fields:      fields,
	}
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

func buildQuickPresetMenu(enabled bool, disabledReason string) sdk.Button {
	mk := func(label, desc, badge, proto, intPort, remark string) sdk.Button {
		return sdk.Button{
			Label:          label,
			Description:    desc,
			Badge:          badge,
			Action:         "port_create",
			Disabled:       !enabled,
			DisabledReason: disabledReason,
			Modal: &sdk.ModalSpec{
				Title:       "快捷映射 · " + label,
				Description: "系统将自动挑选一个空闲公网端口并转发至本机 " + badge + "。",
				SubmitLabel: "立即开通",
				Fields: []sdk.FormField{
					{
						Key:   "protocol",
						Label: "协议",
						Type:  "select",
						Value: proto,
						Options: []sdk.SelectOption{
							{Value: "tcp", Label: "TCP"},
							{Value: "udp", Label: "UDP"},
							{Value: "tcp_udp", Label: "TCP+UDP"},
						},
					},
					{
						Key:      "int_port",
						Label:    "内网端口",
						Type:     "number",
						Value:    intPort,
						Required: true,
					},
					{
						Key:   "remark",
						Label: "备注",
						Type:  "text",
						Value: remark,
					},
				},
			},
			Values: map[string]string{"port_mode": "auto"},
		}
	}
	return sdk.Button{
		Label:          "快捷映射",
		Action:         "quick_menu",
		Style:          "secondary",
		Disabled:       !enabled,
		DisabledReason: disabledReason,
		Menu: []sdk.Button{
			mk("SSH 远程登录", "映射 Linux SSH 默认 22 端口", "TCP 22", "tcp", "22", "SSH 远程"),
			mk("Windows 远程桌面", "映射 RDP 3389 端口", "TCP 3389", "tcp", "3389", "RDP 桌面"),
			mk("HTTP Web 服务", "映射内网 80 端口（非标公网端口）", "TCP 80", "tcp", "80", "HTTP Web"),
			mk("HTTPS Web 服务", "映射内网 443 端口", "TCP 443", "tcp", "443", "HTTPS Web"),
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
