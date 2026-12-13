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

	switch req.Action {
	case "", "refresh", "copy":
		if activeTab == "" {
			activeTab = "ports"
		}
		return renderAdminServicePanel(cfg, svc, activeTab, nil, "")

	case "port_create":
		m, err := CreateMapping(cfg, svc, staffLabel, true, req.Input)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("管理员新建映射成功：%s:%d → %s:%d", m.ExtIP, m.ExtPort, m.IntIP, m.IntPort),
		}, fmt.Sprintf("admin create %s:%d", m.ExtIP, m.ExtPort))

	case "port_update":
		m, err := UpdateMapping(cfg, svc, staffLabel, true, req.Input)
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: fmt.Sprintf("已更新映射 %s:%d → %d", m.ExtIP, m.ExtPort, m.IntPort),
		}, fmt.Sprintf("admin update %s:%d", m.ExtIP, m.ExtPort))

	case "port_delete":
		m, err := DeleteMapping(cfg, svc.ID, svc.Hostname, staffLabel, TrimInput(req.Input, "mapping_id"))
		if err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "warning",
			Text: fmt.Sprintf("已删除映射 %s:%d", m.ExtIP, m.ExtPort),
		}, fmt.Sprintf("admin delete %s:%d", m.ExtIP, m.ExtPort))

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
		st.Override = &QuotaOverride{
			Disabled:       disabled,
			PortQuota:      ports,
			WhitelistQuota: wl,
			PublicIP:       pubIP,
			UpdatedBy:      staffLabel,
			UpdatedAt:      nowUTC().Format("2006-01-02 15:04:05 UTC"),
		}
		if err := saveServiceState(st); err != nil {
			return &sdk.Response{UserError: err.Error()}
		}
		desc := fmt.Sprintf("特批 %d端口 / %d白名单 disabled=%v", ports, wl, disabled)
		host.Audit("nat.service.override", "service", svc.ID, desc, "ok")
		appendAuditLog(staffLabel, svc.ID, svc.Hostname, "单机特批配额", desc, "info")
		return renderAdminServicePanel(cfg, svc, "ports", &sdk.Notice{
			Tone: "success",
			Text: "已保存该实例专属配额覆盖",
		}, "admin override "+svc.ID)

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
			Text: "已清理该实例在飞塔和 KV 中的全部 NAT 规则并释放公网端口",
		}, "admin purge "+svc.ID)
	}

	return renderAdminServicePanel(cfg, svc, "ports", nil, "")
}

func renderAdminServicePanel(cfg *Settings, svc *sdk.Service, activeTab string, notice *sdk.Notice, audit string) *sdk.Response {
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return &sdk.Response{UserError: err.Error()}
	}
	tiers := loadPlanTiers()
	pools := loadIPPools(cfg)
	eq := ResolveQuota(cfg, svc, tiers, st.Override, pools)

	intIPDisplay := "未识别"
	if ip, err := SelectInternalIPv4(svc, cfg); err == nil {
		intIPDisplay = ip
	}

	poolOpts := []sdk.SelectOption{{Value: "", Label: "默认入口 (" + cfg.NATPublicIP + ")"}}
	for _, p := range pools {
		poolOpts = append(poolOpts, sdk.SelectOption{Value: p.IP, Label: p.IP})
	}
	curPubOverride := ""
	curDis := "false"
	curPorts := eq.PortQuota
	curWL := eq.WhitelistQuota
	if st.Override != nil {
		curPubOverride = st.Override.PublicIP
		if st.Override.Disabled {
			curDis = "true"
		}
		curPorts = st.Override.PortQuota
		curWL = st.Override.WhitelistQuota
	}

	overrideModal := &sdk.ModalSpec{
		Title:       "调整单台实例 NAT 配额 · " + svc.Hostname,
		Description: "用于为特定大客户单独扩容（如临时放宽至 20 端口 / 10 白名单）或单机禁用 NAT。",
		SubmitLabel: "保存单机覆盖",
		Fields: []sdk.FormField{
			{Key: "disabled", Label: "禁止该实例使用 NAT 面板", Type: "bool", Value: curDis},
			{Key: "port_quota", Label: "NAT 端口上限", Type: "number", Value: strconv.Itoa(curPorts), Required: true},
			{Key: "whitelist_quota", Label: "源 IP 白名单上限", Type: "number", Value: strconv.Itoa(curWL), Required: true},
			{Key: "public_ip", Label: "指定专属公网入口 IP", Type: "select", Value: curPubOverride, Options: poolOpts},
		},
	}

	createModal := buildCreateMappingModal(cfg, eq, true)
	addWLModal := buildAddWhitelistModal(eq, len(st.Whitelist))

	var topBtns []sdk.Button
	if cfg.ReadyForAPI() == nil {
		topBtns = append(topBtns,
			sdk.Button{Label: "代建端口映射", Action: "port_create", Style: "primary", Modal: createModal},
			sdk.Button{Label: "代添白名单 IP", Action: "wl_add", Style: "secondary", Modal: addWLModal},
			sdk.Button{Label: "强刷飞塔同步", Action: "svc_sync", Style: "secondary"},
		)
	}
	topBtns = append(topBtns, sdk.Button{
		Label:  "调整单机配额",
		Action: "admin_override",
		Style:  "secondary",
		Modal:  overrideModal,
	})
	if st.Override != nil {
		topBtns = append(topBtns, sdk.Button{
			Label:  "清除特批",
			Action: "admin_override_clear",
			Style:  "ghost",
		})
	}
	if len(st.Mappings) > 0 {
		topBtns = append(topBtns, sdk.Button{
			Label:        "清空全部 NAT 规则",
			Action:       "svc_purge_admin",
			Style:        "danger",
			ConfirmInput: "PURGE",
		})
	}

	kvSummary := []sdk.KV{
		{Label: "当前生效档位", Value: emptyFallback(eq.TierLabel, eq.DisabledReason), Tone: boolTone(eq.Enabled)},
		{Label: "公网 NAT 入口", Value: eq.PublicIP, Mono: true},
		{Label: "内网 IPv4 / 组", Value: intIPDisplay + " / " + eq.VIPGrpPrefix, Mono: true},
		{Label: "已用端口 / 白名单", Value: fmt.Sprintf("%d/%d 端口 · %d/%d IP", len(st.Mappings), eq.PortQuota, len(st.Whitelist), eq.WhitelistQuota)},
	}
	if len(svc.IPv6) > 0 {
		kvSummary = append(kvSummary, sdk.KV{Label: "分配公网 IPv6", Value: strings.Join(svc.IPv6, ", "), Mono: true})
	}

	blocks := []sdk.Block{
		{Type: "kv", Title: "运维控制台视图 · 实例 NAT 摘要", Items: kvSummary},
		{Type: "actions", Buttons: topBtns},
	}

	blocks = append(blocks, sdk.Block{
		Type:      "tabs",
		ActiveTab: emptyFallback(activeTab, "ports"),
		Tabs: []sdk.TabSpec{
			{
				ID:     "ports",
				Label:  "端口列表",
				Icon:   "Server",
				Badge:  strconv.Itoa(len(st.Mappings)),
				Blocks: buildClientPortsTab(cfg, svc, st, eq, cfg.ReadyForAPI() == nil && eq.Enabled, createModal, ""),
			},
			{
				ID:     "whitelist",
				Label:  "白名单列表",
				Icon:   "Lock",
				Badge:  strconv.Itoa(len(st.Whitelist)),
				Blocks: buildClientWhitelistTab(cfg, svc, st, eq, cfg.ReadyForAPI() == nil && eq.Enabled, "", addWLModal),
			},
		},
	})

	return &sdk.Response{
		Blocks: blocks,
		Notice: notice,
		Audit:  audit,
	}
}
