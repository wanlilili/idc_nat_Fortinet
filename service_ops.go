package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

func protocolVIPList(proto string) []string {
	if proto == "tcp_udp" {
		return []string{"tcp", "udp"}
	}
	return []string{proto}
}

func randomID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func randomStartOffset(span int) int {
	if span <= 1 {
		return 0
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int(binary.LittleEndian.Uint32(b[:]) % uint32(span))
}

func pickFreeExtPort(cfg *Settings, used map[int]bool, skip map[int]bool) (int, error) {
	return pickFreeExtPortRange(cfg.PortMin, cfg.PortMax, cfg.ReservedPorts, used, skip)
}

func pickFreeExtPortForGateway(gw *FortiGateway, used map[int]bool, skip map[int]bool) (int, error) {
	minP, maxP := gw.EffectivePortRange()
	return pickFreeExtPortRange(minP, maxP, gw.ReservedPortsMap(), used, skip)
}

func pickFreeExtPortRange(portMin, portMax int, reserved map[int]bool, used map[int]bool, skip map[int]bool) (int, error) {
	span := portMax - portMin + 1
	if span <= 0 {
		return 0, errors.New("端口池区间配置无效")
	}
	start := randomStartOffset(span)
	for i := 0; i < span; i++ {
		cand := portMin + (start+i)%span
		if (reserved != nil && reserved[cand]) || used[cand] || (skip != nil && skip[cand]) {
			continue
		}
		return cand, nil
	}
	return 0, fmt.Errorf("公网入口端口池 (%d–%d) 已全部分配完毕，请联系管理员扩容", portMin, portMax)
}

func resolveServiceContext(cfg *Settings, svc *sdk.Service, st *ServiceNATState) (*FortiGateway, EffectiveQuota, []PublicIPPool, error) {
	effCfg := effectiveSettingsWithDefaultQuota(cfg)
	gws := loadAllGateways(effCfg)
	tiers := loadPlanTiers()
	var ov *QuotaOverride
	if st != nil {
		ov = st.Override
	}
	gw, reason := ResolveGateway(effCfg, svc, gws, st, tiers, ov)
	if gw == nil {
		return nil, EffectiveQuota{DisabledReason: reason}, nil, errors.New(reason)
	}
	pools := loadIPPoolsForGateway(effCfg, gw)
	eq := ResolveQuotaForGateway(effCfg, svc, gw, tiers, ov, pools)
	if !eq.Enabled {
		return gw, eq, pools, errors.New(eq.DisabledReason)
	}
	return gw, eq, pools, nil
}

func resolveSlotGateway(cfg *Settings, svc *sdk.Service, st *ServiceNATState, slot *PortSlot) (*FortiGateway, []PublicIPPool, error) {
	effID := ""
	if slot != nil && strings.TrimSpace(slot.GatewayID) != "" {
		effID = strings.TrimSpace(slot.GatewayID)
	} else if st != nil && strings.TrimSpace(st.GatewayID) != "" {
		effID = strings.TrimSpace(st.GatewayID)
	}
	if effID != "" {
		gw, ok := findGatewayByID(cfg, effID)
		if !ok {
			return nil, nil, fmt.Errorf("槽位关联的飞塔网关 (%s) 不存在", effID)
		}
		return gw, loadIPPoolsForGateway(cfg, gw), nil
	}
	gw, _, pools, err := resolveServiceContext(cfg, svc, st)
	if err != nil {
		if gw != nil {
			return gw, pools, nil
		}
		return nil, nil, err
	}
	return gw, pools, nil
}

func ensureStateFromService(st *ServiceNATState, svc *sdk.Service, cfg *Settings, gw *FortiGateway, eq EffectiveQuota) {
	if svc == nil {
		return
	}
	st.ServiceID = svc.ID
	st.Hostname = svc.Hostname
	st.VMID = svc.VMID
	st.UserID = svc.UserID
	st.UserEmail = svc.UserEmail
	st.PlanID = svc.PlanID
	st.PlanName = svc.PlanName
	if gw != nil {
		st.GatewayID = gw.ID
		st.GatewayName = gw.Name
	} else if eq.GatewayID != "" {
		st.GatewayID = eq.GatewayID
		st.GatewayName = eq.GatewayName
	}
	if ip, err := SelectInternalIPv4ForGateway(svc, cfg, gw); err == nil {
		st.InternalIP = ip
	}
	if eq.PublicIP != "" {
		st.PublicIP = eq.PublicIP
	}
	if st.StatusSuspendedHint(svc) {
		st.Suspended = true
	}
}

func (st *ServiceNATState) StatusSuspendedHint(svc *sdk.Service) bool {
	return svc != nil && strings.EqualFold(svc.Status, "suspended")
}

func poolMetaForIP(pools []PublicIPPool, cfg *Settings, extIP string) (extIntf, prefix string, policyID int) {
	extIntf = cfg.ExtInterface
	prefix = cfg.VIPGrpPrefix
	policyID = cfg.InboundPolicyID
	for _, p := range pools {
		if p.IP == extIP && p.Enabled {
			if p.ExtInterface != "" {
				extIntf = p.ExtInterface
			}
			if p.VIPGrpPrefix != "" {
				prefix = p.VIPGrpPrefix
			}
			if p.PolicyID > 0 {
				policyID = p.PolicyID
			}
			break
		}
	}
	return extIntf, prefix, policyID
}

func poolMetaForGatewayIP(pools []PublicIPPool, gw *FortiGateway, extIP string) (extIntf, prefix string, policyID int) {
	extIntf = gw.EffectiveExtInterface()
	prefix = gw.EffectiveVIPGrpPrefix()
	policyID = gw.EffectivePolicyID()
	for _, p := range pools {
		if p.IP == extIP && p.Enabled {
			if p.ExtInterface != "" {
				extIntf = p.ExtInterface
			}
			if p.VIPGrpPrefix != "" {
				prefix = p.VIPGrpPrefix
			}
			if p.PolicyID > 0 {
				policyID = p.PolicyID
			}
			break
		}
	}
	return extIntf, prefix, policyID
}

// collectFortiUsedPorts best-effort fetches live VIPs on FortiGate for extIP so random
// allocation avoids any manually pre-existing VIPs outside plugin KV.
func collectFortiUsedPorts(cfg *Settings, extIP string) map[int]bool {
	gw, _ := findGatewayByID(cfg, "default")
	return collectFortiUsedPortsForGateway(gw, extIP)
}

func collectFortiUsedPortsForGateway(gw *FortiGateway, extIP string) map[int]bool {
	out := map[int]bool{}
	fc, err := newFortiClientForGateway(gw)
	if err != nil {
		return out
	}
	vips, err := fc.ListVIPs()
	if err != nil {
		return out
	}
	for _, v := range vips {
		if v.ExtIP != extIP {
			continue
		}
		if p, err := strconv.Atoi(strings.TrimSpace(v.ExtPort)); err == nil && p > 0 {
			out[p] = true
		}
	}
	return out
}

// EnsureServiceSlots automatically allocates distinct random external ports from
// the matched gateway's port range up to eq.PortQuota and locks them to this VM in KV.
// Existing fixed external ports are NEVER altered or removed by quota reductions.
func EnsureServiceSlots(cfg *Settings, svc *sdk.Service, actorLabel string) (int, error) {
	if svc == nil {
		return 0, errors.New("缺少服务信息")
	}
	st0, found0, err := loadServiceState(svc.ID)
	if err != nil {
		return 0, err
	}
	gw, eq, _, ctxErr := resolveServiceContext(cfg, svc, st0)
	if ctxErr != nil || !eq.Enabled || eq.PortQuota <= 0 {
		return 0, nil
	}
	if len(st0.Slots) >= eq.PortQuota {
		if found0 && (st0.Hostname != svc.Hostname || st0.PlanID != svc.PlanID || st0.GatewayID != gw.ID) {
			ensureStateFromService(st0, svc, cfg, gw, eq)
			_ = saveServiceState(st0)
		}
		return 0, nil
	}

	var addedPorts []int
	err = withPoolLock(poolLockKey(gw.ID, eq.PublicIP), func() error {
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return err
		}
		gwNow, eqNow, _, nowErr := resolveServiceContext(cfg, svc, st)
		if nowErr != nil || !eqNow.Enabled || len(st.Slots) >= eqNow.PortQuota {
			return nil
		}
		used, err := loadUsedPorts(eqNow.PublicIP)
		if err != nil {
			return fmt.Errorf("读取已用端口池失败: %w", err)
		}
		for p := range collectFortiUsedPortsForGateway(gwNow, eqNow.PublicIP) {
			used[p] = true
		}
		for _, s := range st.Slots {
			if s.ExtIP == eqNow.PublicIP {
				used[s.ExtPort] = true
			}
		}

		need := eqNow.PortQuota - len(st.Slots)
		now := nowUTC().Format("2006-01-02 15:04:05 UTC")
		var writtenKeys []string
		for i := 0; i < need; i++ {
			extPort, err := pickFreeExtPortForGateway(gwNow, used, nil)
			if err != nil {
				for _, k := range writtenKeys {
					_ = host.KVDelete(k)
				}
				return err
			}
			used[extPort] = true
			slot := PortSlot{
				ID:          randomID("s"),
				GatewayID:   gwNow.ID,
				ExtIP:       eqNow.PublicIP,
				ExtPort:     extPort,
				Mapped:      false,
				AllocatedAt: now,
			}
			lease := PortLeaseRecord{
				ServiceID: svc.ID,
				Hostname:  svc.Hostname,
				GatewayID: gwNow.ID,
				SlotID:    slot.ID,
				Mapped:    false,
				ExtIP:     eqNow.PublicIP,
				ExtPort:   extPort,
				CreatedAt: now,
			}
			if err := savePortLease(&lease); err != nil {
				for _, k := range writtenKeys {
					_ = host.KVDelete(k)
				}
				return fmt.Errorf("保存固定端口租约失败: %w", err)
			}
			writtenKeys = append(writtenKeys, portKVKey(eqNow.PublicIP, extPort))
			st.Slots = append(st.Slots, slot)
			addedPorts = append(addedPorts, extPort)
		}
		ensureStateFromService(st, svc, cfg, gwNow, eqNow)
		if err := saveServiceState(st); err != nil {
			for _, k := range writtenKeys {
				_ = host.KVDelete(k)
			}
			return fmt.Errorf("保存实例端口槽位失败: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if len(addedPorts) > 0 {
		sort.Ints(addedPorts)
		portsText := joinInts(addedPorts)
		detail := fmt.Sprintf("%s 分配 %d 个固定公网端口 %s：%s", gw.Name, len(addedPorts), eq.PublicIP, portsText)
		host.Audit("nat.slots.allocate", "service", svc.ID, detail, "ok")
		appendAuditLogWithGw(actorLabel, svc.ID, svc.Hostname, gw.ID, gw.Name, "分配固定端口", detail, "info")
	}
	return len(addedPorts), nil
}

func resolveBindPreset(preset string) (proto string, intPort int, remark string, matched bool, err error) {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "", "custom":
		return "", 0, "", false, nil
	case "ssh":
		return "tcp", 22, "SSH 远程", true, nil
	case "rdp":
		return "tcp", 3389, "远程桌面", true, nil
	case "http":
		return "tcp", 80, "Web HTTP", true, nil
	case "https":
		return "tcp", 443, "Web HTTPS", true, nil
	default:
		return "", 0, "", false, errors.New("无效的快捷端口预设类型")
	}
}

// BindSlot configures or updates the internal mapping target (protocol, int_port, remark)
// on an existing fixed external port slot. External IP & external port are NEVER mutated here.
func BindSlot(cfg *Settings, svc *sdk.Service, actorLabel string, actorIsStaff bool, input map[string]string) (*PortSlot, error) {
	if svc == nil {
		return nil, errors.New("未找到服务器信息")
	}
	if !actorIsStaff && !strings.EqualFold(svc.Status, "active") {
		return nil, fmt.Errorf("当前服务器状态为 %s，仅运行中(active)服务支持修改内部端口映射", svc.Status)
	}
	// Defense in depth: reject explicit non-staff attempt to tamper with ext_port if submitted.
	if !actorIsStaff && TrimInput(input, "ext_port") != "" {
		return nil, errors.New("公网端口由系统固定分配，仅限管理员调整")
	}
	slotID := TrimInput(input, "slot_id")
	if slotID == "" {
		return nil, errors.New("缺少端口槽位 ID")
	}
	remark := SanitizeRemark(TrimInput(input, "remark"))
	var proto string
	var intPort int
	pProto, pPort, pRemark, isPreset, err := resolveBindPreset(TrimInput(input, "preset"))
	if err != nil {
		return nil, err
	}
	if isPreset {
		proto = pProto
		intPort = pPort
		if remark == "" {
			remark = pRemark
		}
	} else {
		proto, err = ValidateProtocol(TrimInput(input, "protocol"))
		if err != nil {
			return nil, err
		}
		intPort, err = strconv.Atoi(TrimInput(input, "int_port"))
		if err != nil || intPort < 1 || intPort > 65535 {
			return nil, errors.New("内网目标端口必须是 1–65535 的整数")
		}
	}

	st0, found, err := loadServiceState(svc.ID)
	if err != nil || !found {
		return nil, errors.New("未找到该服务器的固定端口记录")
	}
	cc := loadComplianceConfig()
	complianceAgreed := TrimInput(input, "agree_compliance") == "true"
	if !actorIsStaff && needsCompliancePrompt(cc, st0) && !complianceAgreed {
		return nil, errors.New("请先阅读并同意端口映射合规使用承诺后再提交")
	}
	var targetSlot *PortSlot
	for i := range st0.Slots {
		if st0.Slots[i].ID == slotID {
			cp := st0.Slots[i]
			targetSlot = &cp
			break
		}
	}
	if targetSlot == nil || targetSlot.ExtIP == "" {
		return nil, errors.New("指定的固定端口槽位不存在")
	}
	gw, pools, err := resolveSlotGateway(cfg, svc, st0, targetSlot)
	if err != nil {
		return nil, err
	}
	fc, err := newFortiClientForGateway(gw)
	if err != nil {
		return nil, err
	}
	intIP, err := SelectInternalIPv4ForGateway(svc, cfg, gw)
	if err != nil {
		return nil, err
	}
	extIPForLock := targetSlot.ExtIP
	extIntf, prefix, policyID := poolMetaForGatewayIP(pools, gw, extIPForLock)

	var updated *PortSlot
	var newlyAcceptedCompliance bool
	var recordedCompliance bool
	err = withPoolLock(poolLockKey(gw.ID, extIPForLock), func() error {
		st, found, err := loadServiceState(svc.ID)
		if err != nil || !found {
			return errors.New("未找到该服务器的固定端口记录")
		}
		if !actorIsStaff && needsCompliancePrompt(cc, st) && !complianceAgreed {
			return errors.New("请先阅读并同意端口映射合规使用承诺后再提交")
		}
		idx := -1
		for i := range st.Slots {
			if st.Slots[i].ID == slotID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errors.New("指定的固定端口槽位不存在")
		}
		slot := st.Slots[idx]
		tiers := loadPlanTiers()
		eq := ResolveQuotaForGateway(cfg, svc, gw, tiers, st.Override, pools)
		if !eq.Enabled {
			return errors.New(eq.DisabledReason)
		}

		srcFilter := BuildSrcFilter(st.Whitelist, cfg.RequireWhitelistBeforeOpen)
		vipStatus := "enable"
		if st.Suspended || st.StatusSuspendedHint(svc) {
			vipStatus = "disable"
		}
		comment := fmt.Sprintf("idc:%s vm:%d %s", svc.ID, svc.VMID, remark)
		if len([]rune(comment)) > 200 {
			comment = string([]rune(comment)[:200])
		}

		wantProtos := protocolVIPList(proto)
		wantMap := map[string]bool{}
		for _, pr := range wantProtos {
			wantMap[pr] = true
		}

		bucket := slot.VIPGroup
		if bucket == "" {
			bucket, _, err = fc.ChooseTargetBucket(prefix, maxVIPsPerBucket)
			if err != nil {
				return err
			}
		}

		existingVIPSet := map[string]bool{}
		for _, vn := range slot.VIPNames {
			existingVIPSet[vn] = true
		}

		var createdNow []string
		var boundNow []string
		rollbackNew := func() {
			for _, vn := range boundNow {
				_ = fc.RemoveVIPFromGroup(bucket, slot.ExtIP, extIntf, policyID, prefix, vn)
			}
			for _, vn := range createdNow {
				_ = fc.DeleteVIP(vn)
			}
		}

		finalVIPs := make([]string, 0, len(wantProtos))
		for _, pr := range wantProtos {
			vn := VIPName(svc.ID, slot.ExtPort, pr)
			if slot.Mapped && existingVIPSet[vn] {
				uErr := fc.UpdateVIP(vn, map[string]any{
					"mappedip":   []map[string]string{{"range": intIP}},
					"mappedport": strconv.Itoa(intPort),
					"comment":    comment,
					"src-filter": srcFilter,
					"status":     vipStatus,
				})
				if errors.Is(uErr, errNotFound) {
					uErr = fc.CreateVIP(vn, slot.ExtIP, extIntf, pr, slot.ExtPort, intIP, intPort, srcFilter, vipStatus, comment)
					if uErr == nil {
						createdNow = append(createdNow, vn)
						uErr = fc.AddVIPToGroup(bucket, extIntf, policyID, vn)
						if uErr == nil {
							boundNow = append(boundNow, vn)
						}
					}
				}
				if uErr != nil {
					rollbackNew()
					return uErr
				}
			} else {
				if cErr := fc.CreateVIP(vn, slot.ExtIP, extIntf, pr, slot.ExtPort, intIP, intPort, srcFilter, vipStatus, comment); cErr != nil {
					rollbackNew()
					return cErr
				}
				createdNow = append(createdNow, vn)
				if bErr := fc.AddVIPToGroup(bucket, extIntf, policyID, vn); bErr != nil {
					rollbackNew()
					return bErr
				}
				boundNow = append(boundNow, vn)
			}
			finalVIPs = append(finalVIPs, vn)
		}

		// Clean up old protocol VIPs that are no longer part of wantProtos (e.g. tcp_udp -> tcp).
		finalSet := map[string]bool{}
		for _, vn := range finalVIPs {
			finalSet[vn] = true
		}
		for _, oldVN := range slot.VIPNames {
			if !finalSet[oldVN] {
				if err := fc.RemoveVIPFromGroup(bucket, slot.ExtIP, extIntf, policyID, prefix, oldVN); err != nil {
					return err
				}
				if err := fc.DeleteVIP(oldVN); err != nil {
					return err
				}
			}
		}

		now := nowUTC().Format("2006-01-02 15:04:05 UTC")
		slot.GatewayID = gw.ID
		slot.Mapped = true
		slot.Protocol = proto
		slot.IntIP = intIP
		slot.IntPort = intPort
		slot.VIPNames = finalVIPs
		slot.VIPGroup = bucket
		slot.Remark = remark
		slot.UpdatedAt = now
		st.Slots[idx] = slot
		ensureStateFromService(st, svc, cfg, gw, eq)
		st.LastSyncAt = now
		st.LastSyncOK = true
		st.SyncError = ""
		if !actorIsStaff && cc.Enabled && cc.RequireMode != complianceModeOff && complianceAgreed {
			if st.ComplianceAcceptedAt == "" || st.ComplianceVersion != cc.Version {
				newlyAcceptedCompliance = true
			}
			st.ComplianceAcceptedAt = now
			st.ComplianceVersion = cc.Version
			st.ComplianceActor = actorLabel
			recordedCompliance = true
		}
		if err := saveServiceState(st); err != nil {
			return err
		}
		_ = savePortLease(&PortLeaseRecord{
			ServiceID: svc.ID,
			Hostname:  svc.Hostname,
			GatewayID: gw.ID,
			SlotID:    slot.ID,
			Mapped:    true,
			Protocol:  proto,
			ExtIP:     slot.ExtIP,
			ExtPort:   slot.ExtPort,
			IntIP:     intIP,
			IntPort:   intPort,
			VIPNames:  finalVIPs,
			VIPGroup:  bucket,
			CreatedAt: slot.AllocatedAt,
		})
		cp := slot
		updated = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	if newlyAcceptedCompliance {
		cDetail := fmt.Sprintf("%s · 版本 %s", cc.Title, cc.Version)
		host.Audit("nat.compliance.accept", "service", svc.ID, cDetail, "ok")
		appendAuditLogWithGw(actorLabel, svc.ID, svc.Hostname, gw.ID, gw.Name, "签署合规承诺", cDetail, "info")
	}
	detail := strings.TrimSpace(fmt.Sprintf("%s 绑定 %s %s:%d 转至 %s:%d %s", gw.Name, ProtocolLabel(updated.Protocol), updated.ExtIP, updated.ExtPort, updated.IntIP, updated.IntPort, updated.Remark))
	if recordedCompliance {
		detail += " · 已签署合规承诺"
	}
	host.Audit("nat.slot.bind", "service", svc.ID, detail, "ok")
	appendAuditLogWithGw(actorLabel, svc.ID, svc.Hostname, gw.ID, gw.Name, "配置内网端口", detail, "success")
	return updated, nil
}

// UnbindSlot disables NAT forwarding for a fixed slot by removing its FortiGate VIP(s)
// while keeping the fixed external port reserved for this VM so the customer can re-bind later.
func UnbindSlot(cfg *Settings, svc *sdk.Service, actorLabel string, actorIsStaff bool, slotID string) (*PortSlot, error) {
	if svc == nil {
		return nil, errors.New("未找到服务器信息")
	}
	if !actorIsStaff && !strings.EqualFold(svc.Status, "active") {
		return nil, fmt.Errorf("当前服务器状态为 %s，仅运行中(active)服务支持停用转发", svc.Status)
	}
	if slotID == "" {
		return nil, errors.New("缺少端口槽位 ID")
	}
	st0, found, err := loadServiceState(svc.ID)
	if err != nil || !found {
		return nil, errors.New("未找到该服务的端口槽位")
	}
	var targetSlot *PortSlot
	for i := range st0.Slots {
		if st0.Slots[i].ID == slotID {
			cp := st0.Slots[i]
			targetSlot = &cp
			break
		}
	}
	if targetSlot == nil || targetSlot.ExtIP == "" {
		return nil, errors.New("指定的端口槽位不存在")
	}
	gw, pools, err := resolveSlotGateway(cfg, svc, st0, targetSlot)
	if err != nil {
		return nil, err
	}
	fc, err := newFortiClientForGatewayAllowDisabled(gw)
	if err != nil {
		return nil, err
	}
	targetExtIP := targetSlot.ExtIP
	extIntf, prefix, policyID := poolMetaForGatewayIP(pools, gw, targetExtIP)

	var cleared *PortSlot
	err = withPoolLock(poolLockKey(gw.ID, targetExtIP), func() error {
		st, found, err := loadServiceState(svc.ID)
		if err != nil || !found {
			return errors.New("未找到该服务的端口槽位")
		}
		idx := -1
		for i := range st.Slots {
			if st.Slots[i].ID == slotID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errors.New("指定的端口槽位不存在")
		}
		slot := st.Slots[idx]
		if !slot.Mapped {
			cp := slot
			cleared = &cp
			return nil
		}
		for _, vn := range slot.VIPNames {
			if err := fc.RemoveVIPFromGroup(slot.VIPGroup, slot.ExtIP, extIntf, policyID, prefix, vn); err != nil {
				return err
			}
			if err := fc.DeleteVIP(vn); err != nil {
				return err
			}
		}
		now := nowUTC().Format("2006-01-02 15:04:05 UTC")
		slot.Mapped = false
		slot.Protocol = ""
		slot.IntIP = ""
		slot.IntPort = 0
		slot.VIPNames = nil
		slot.VIPGroup = ""
		slot.Remark = ""
		slot.UpdatedAt = now
		st.Slots[idx] = slot
		st.LastSyncAt = now
		st.LastSyncOK = true
		st.SyncError = ""
		if err := saveServiceState(st); err != nil {
			return err
		}
		_ = savePortLease(&PortLeaseRecord{
			ServiceID: svc.ID,
			Hostname:  svc.Hostname,
			GatewayID: gw.ID,
			SlotID:    slot.ID,
			Mapped:    false,
			ExtIP:     slot.ExtIP,
			ExtPort:   slot.ExtPort,
			CreatedAt: slot.AllocatedAt,
		})
		cp := slot
		cleared = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("%s 停用转发 %s:%d，固定公网端口已保留", gw.Name, cleared.ExtIP, cleared.ExtPort)
	host.Audit("nat.slot.unbind", "service", svc.ID, detail, "ok")
	appendAuditLogWithGw(actorLabel, svc.ID, svc.Hostname, gw.ID, gw.Name, "停用槽位转发", detail, "warning")
	return cleared, nil
}

// AdminChangeSlotExtPort allows STAFF ONLY to change a slot's external port (explicit or rerolled),
// migrating live FortiGate VIPs seamlessly before deleting the old VIP and updating leases.
func AdminChangeSlotExtPort(cfg *Settings, svc *sdk.Service, staffLabel, slotID string, newExtPort int, reroll bool) (*PortSlot, int, error) {
	if svc == nil {
		return nil, 0, errors.New("缺少服务信息")
	}
	if slotID == "" {
		return nil, 0, errors.New("缺少端口槽位 ID")
	}
	st0, found, err := loadServiceState(svc.ID)
	if err != nil || !found {
		return nil, 0, errors.New("未找到该服务的端口槽位")
	}
	var targetSlot *PortSlot
	for i := range st0.Slots {
		if st0.Slots[i].ID == slotID {
			cp := st0.Slots[i]
			targetSlot = &cp
			break
		}
	}
	if targetSlot == nil || targetSlot.ExtIP == "" {
		return nil, 0, errors.New("指定的端口槽位不存在")
	}
	gw, pools, err := resolveSlotGateway(cfg, svc, st0, targetSlot)
	if err != nil {
		return nil, 0, err
	}
	reserved := gw.ReservedPortsMap()
	if !reroll {
		if newExtPort < 1 || newExtPort > 65535 {
			return nil, 0, errors.New("外部公网端口必须是 1–65535 的整数")
		}
		if reserved[newExtPort] {
			return nil, 0, fmt.Errorf("公网端口 %d 属于网关「%s」系统保留端口，禁止分配", newExtPort, gw.Name)
		}
	}

	var fc *FortiClient
	if gw.ReadyForAPI() == nil {
		fc, _ = newFortiClientForGateway(gw)
	}
	targetExtIP := targetSlot.ExtIP
	extIntf, prefix, policyID := poolMetaForGatewayIP(pools, gw, targetExtIP)

	var oldPort int
	var updated *PortSlot
	err = withPoolLock(poolLockKey(gw.ID, targetExtIP), func() error {
		st, found, err := loadServiceState(svc.ID)
		if err != nil || !found {
			return errors.New("未找到该服务的端口槽位")
		}
		idx := -1
		for i := range st.Slots {
			if st.Slots[i].ID == slotID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errors.New("指定的端口槽位不存在")
		}
		slot := st.Slots[idx]
		oldPort = slot.ExtPort
		if !reroll && newExtPort == oldPort {
			cp := slot
			updated = &cp
			return nil
		}

		used, err := loadUsedPorts(slot.ExtIP)
		if err != nil {
			return err
		}
		for p := range collectFortiUsedPortsForGateway(gw, slot.ExtIP) {
			used[p] = true
		}

		if slot.Mapped && fc == nil {
			return fmt.Errorf("当前槽位已开启飞塔转发，需先完善网关「%s」的 API 连接配置后再更改外网端口", gw.Name)
		}

		maxAttempts := 1
		if reroll {
			maxAttempts = 8
		}
		skip := map[int]bool{}
		var chosenPort int
		var newVIPNames []string
		var newBucket string
		var lastErr error

		for attempt := 0; attempt < maxAttempts; attempt++ {
			cand := newExtPort
			if reroll {
				var pErr error
				cand, pErr = pickFreeExtPortForGateway(gw, used, skip)
				if pErr != nil {
					return pErr
				}
			} else if used[cand] {
				return fmt.Errorf("目标外网端口 %s:%d 已被占用，请更换其他端口", slot.ExtIP, cand)
			}

			if !slot.Mapped {
				chosenPort = cand
				break
			}

			// Migrate FortiGate VIP(s) atomically: create new VIP(s) & add to group BEFORE deleting old VIP(s).
			srcFilter := BuildSrcFilter(st.Whitelist, cfg.RequireWhitelistBeforeOpen)
			vipStatus := "enable"
			if st.Suspended || st.StatusSuspendedHint(svc) {
				vipStatus = "disable"
			}
			intIP := slot.IntIP
			if ipNow, iErr := SelectInternalIPv4ForGateway(svc, cfg, gw); iErr == nil {
				intIP = ipNow
			}
			newBucket = slot.VIPGroup
			if newBucket == "" {
				b, _, bErr := fc.ChooseTargetBucket(prefix, maxVIPsPerBucket)
				if bErr != nil {
					return bErr
				}
				newBucket = b
			}
			comment := fmt.Sprintf("idc:%s vm:%d %s", svc.ID, svc.VMID, slot.Remark)
			if len([]rune(comment)) > 200 {
				comment = string([]rune(comment)[:200])
			}
			protos := protocolVIPList(slot.Protocol)
			var created []string
			var bound []string
			rollback := func() {
				for _, vn := range bound {
					_ = fc.RemoveVIPFromGroup(newBucket, slot.ExtIP, extIntf, policyID, prefix, vn)
				}
				for _, vn := range created {
					_ = fc.DeleteVIP(vn)
				}
			}
			conflict := false
			for _, pr := range protos {
				vn := VIPName(svc.ID, cand, pr)
				if cErr := fc.CreateVIP(vn, slot.ExtIP, extIntf, pr, cand, intIP, slot.IntPort, srcFilter, vipStatus, comment); cErr != nil {
					lastErr = cErr
					if errors.Is(cErr, errConflict) && reroll {
						skip[cand] = true
						conflict = true
					}
					rollback()
					created = nil
					break
				}
				created = append(created, vn)
				if aErr := fc.AddVIPToGroup(newBucket, extIntf, policyID, vn); aErr != nil {
					lastErr = aErr
					rollback()
					created = nil
					break
				}
				bound = append(bound, vn)
			}
			if len(created) == len(protos) {
				chosenPort = cand
				newVIPNames = created
				slot.IntIP = intIP
				break
			}
			if conflict {
				continue
			}
			return lastErr
		}

		if chosenPort == 0 {
			if lastErr != nil {
				return lastErr
			}
			return errors.New("变更外网端口失败，请重试")
		}

		oldVIPs := append([]string{}, slot.VIPNames...)
		oldBucket := slot.VIPGroup
		if oldBucket == "" {
			oldBucket = prefix
		}

		now := nowUTC().Format("2006-01-02 15:04:05 UTC")
		lease := &PortLeaseRecord{
			ServiceID: svc.ID,
			Hostname:  svc.Hostname,
			GatewayID: gw.ID,
			SlotID:    slot.ID,
			Mapped:    slot.Mapped,
			Protocol:  slot.Protocol,
			ExtIP:     slot.ExtIP,
			ExtPort:   chosenPort,
			IntIP:     slot.IntIP,
			IntPort:   slot.IntPort,
			VIPNames:  newVIPNames,
			VIPGroup:  newBucket,
			CreatedAt: slot.AllocatedAt,
		}
		if err := savePortLease(lease); err != nil {
			return err
		}
		_ = host.KVDelete(portKVKey(slot.ExtIP, oldPort))

		// Clean up old VIPs from FortiGate now that new VIPs & leases are committed.
		if slot.Mapped && fc != nil {
			for _, vn := range oldVIPs {
				_ = fc.RemoveVIPFromGroup(oldBucket, slot.ExtIP, extIntf, policyID, prefix, vn)
				_ = fc.DeleteVIP(vn)
			}
		}

		slot.GatewayID = gw.ID
		slot.ExtPort = chosenPort
		if slot.Mapped {
			slot.VIPNames = newVIPNames
			slot.VIPGroup = newBucket
		}
		slot.UpdatedAt = now
		st.Slots[idx] = slot
		st.LastSyncAt = now
		st.LastSyncOK = true
		st.SyncError = ""
		if err := saveServiceState(st); err != nil {
			return err
		}
		cp := slot
		updated = &cp
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	detail := fmt.Sprintf("%s 调整公网端口 %s:%d 至 %d", gw.Name, updated.ExtIP, oldPort, updated.ExtPort)
	host.Audit("nat.admin.extport", "service", svc.ID, detail, "ok")
	appendAuditLogWithGw(staffLabel, svc.ID, svc.Hostname, gw.ID, gw.Name, "调整公网端口", detail, "info")
	return updated, oldPort, nil
}

// AdminRerollAllSlots re-randomizes every slot's external port on a VM (staff only).
func AdminRerollAllSlots(cfg *Settings, svc *sdk.Service, staffLabel string) (int, error) {
	if svc == nil {
		return 0, errors.New("缺少服务信息")
	}
	st, found, err := loadServiceState(svc.ID)
	if err != nil || !found || len(st.Slots) == 0 {
		return 0, errors.New("当前实例暂无可重随的端口槽位")
	}
	count := 0
	for _, s := range st.Slots {
		if _, _, err := AdminChangeSlotExtPort(cfg, svc, staffLabel, s.ID, 0, true); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// AdminAddSlot allows STAFF ONLY to add one new fixed external port slot to a VM.
func AdminAddSlot(cfg *Settings, svc *sdk.Service, staffLabel, extPortStr string) (*PortSlot, error) {
	if svc == nil {
		return nil, errors.New("缺少服务信息")
	}
	st0, _, err := loadServiceState(svc.ID)
	if err != nil {
		return nil, err
	}
	gw, eq, _, err := resolveServiceContext(cfg, svc, st0)
	if err != nil {
		return nil, err
	}
	if eq.PublicIP == "" {
		eq.PublicIP = gw.NATPublicIP
	}

	reserved := gw.ReservedPortsMap()
	customPort := 0
	if extPortStr != "" {
		p, err := strconv.Atoi(extPortStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New("指定外网端口必须在 1–65535 之间")
		}
		if reserved[p] {
			return nil, fmt.Errorf("公网端口 %d 属于网关「%s」系统保留端口，禁止分配", p, gw.Name)
		}
		customPort = p
	}

	var added *PortSlot
	err = withPoolLock(poolLockKey(gw.ID, eq.PublicIP), func() error {
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return err
		}
		used, err := loadUsedPorts(eq.PublicIP)
		if err != nil {
			return err
		}
		for p := range collectFortiUsedPortsForGateway(gw, eq.PublicIP) {
			used[p] = true
		}
		extPort := customPort
		if extPort == 0 {
			extPort, err = pickFreeExtPortForGateway(gw, used, nil)
			if err != nil {
				return err
			}
		} else if used[extPort] {
			return fmt.Errorf("公网端口 %s:%d 已被占用", eq.PublicIP, extPort)
		}

		now := nowUTC().Format("2006-01-02 15:04:05 UTC")
		slot := PortSlot{
			ID:          randomID("s"),
			GatewayID:   gw.ID,
			ExtIP:       eq.PublicIP,
			ExtPort:     extPort,
			Mapped:      false,
			AllocatedAt: now,
		}
		lease := PortLeaseRecord{
			ServiceID: svc.ID,
			Hostname:  svc.Hostname,
			GatewayID: gw.ID,
			SlotID:    slot.ID,
			Mapped:    false,
			ExtIP:     eq.PublicIP,
			ExtPort:   extPort,
			CreatedAt: now,
		}
		if err := savePortLease(&lease); err != nil {
			return err
		}
		st.Slots = append(st.Slots, slot)
		ensureStateFromService(st, svc, cfg, gw, eq)
		if err := saveServiceState(st); err != nil {
			_ = host.KVDelete(portKVKey(eq.PublicIP, extPort))
			return err
		}
		cp := slot
		added = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("%s 新增公网端口 %s:%d", gw.Name, added.ExtIP, added.ExtPort)
	host.Audit("nat.admin.slot_add", "service", svc.ID, detail, "ok")
	appendAuditLogWithGw(staffLabel, svc.ID, svc.Hostname, gw.ID, gw.Name, "新增公网端口", detail, "success")
	return added, nil
}

// AdminDeleteSlot allows STAFF ONLY to delete a port slot (and its FortiGate VIP if mapped).
func AdminDeleteSlot(cfg *Settings, svcID, hostname, staffLabel, slotID string) (*PortSlot, error) {
	if slotID == "" {
		return nil, errors.New("缺少槽位 ID")
	}
	st0, found, err := loadServiceState(svcID)
	if err != nil || !found {
		return nil, errors.New("未找到该服务的端口记录")
	}
	var target *PortSlot
	for i := range st0.Slots {
		if st0.Slots[i].ID == slotID {
			cp := st0.Slots[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return nil, errors.New("指定的端口槽位不存在")
	}

	effGwID := strings.TrimSpace(target.GatewayID)
	if effGwID == "" {
		effGwID = strings.TrimSpace(st0.GatewayID)
	}
	if effGwID == "" {
		effGwID = "default"
	}
	gw, ok := findGatewayByID(cfg, effGwID)
	if !ok {
		return nil, fmt.Errorf("未找到槽位所属飞塔网关 (%s)", effGwID)
	}
	var fc *FortiClient
	if target.Mapped {
		fc, err = newFortiClientForGatewayAllowDisabled(gw)
		if err != nil {
			return nil, err
		}
	}
	pools := loadIPPoolsForGateway(cfg, gw)
	extIntf, prefix, policyID := poolMetaForGatewayIP(pools, gw, target.ExtIP)

	err = withPoolLock(poolLockKey(gw.ID, target.ExtIP), func() error {
		if target.Mapped && fc != nil {
			for _, vn := range target.VIPNames {
				if err := fc.RemoveVIPFromGroup(target.VIPGroup, target.ExtIP, extIntf, policyID, prefix, vn); err != nil {
					return err
				}
				if err := fc.DeleteVIP(vn); err != nil {
					return err
				}
			}
		}
		_ = host.KVDelete(portKVKey(target.ExtIP, target.ExtPort))
		st2, _, err := loadServiceState(svcID)
		if err != nil {
			return err
		}
		var kept []PortSlot
		for _, item := range st2.Slots {
			if item.ID != slotID {
				kept = append(kept, item)
			}
		}
		st2.Slots = kept
		st2.LastSyncAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
		st2.LastSyncOK = true
		st2.SyncError = ""
		return saveServiceState(st2)
	})
	if err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("%s 删除公网端口槽位 %s:%d", gw.Name, target.ExtIP, target.ExtPort)
	host.Audit("nat.admin.slot_delete", "service", svcID, detail, "ok")
	appendAuditLogWithGw(staffLabel, svcID, hostname, gw.ID, gw.Name, "删除端口槽位", detail, "warning")
	return target, nil
}

// AddWhitelistIP validates and adds one public IPv4 to the VM whitelist, syncing all FortiGate VIPs.
func AddWhitelistIP(cfg *Settings, svc *sdk.Service, actorLabel string, actorIsStaff bool, rawIP string) error {
	if svc == nil {
		return errors.New("未找到服务器信息")
	}
	if !actorIsStaff && !strings.EqualFold(svc.Status, "active") {
		return fmt.Errorf("当前服务器状态为 %s，禁止修改白名单", svc.Status)
	}
	ip, err := ValidatePublicIPv4(rawIP)
	if err != nil {
		return err
	}
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return err
	}
	gw, eq, pools, err := resolveServiceContext(cfg, svc, st)
	if err != nil {
		return err
	}
	for _, existing := range st.Whitelist {
		if existing == ip {
			return fmt.Errorf("IP %s 已在白名单中", ip)
		}
	}
	if len(st.Whitelist) >= eq.WhitelistQuota {
		return fmt.Errorf("已达到白名单配额上限（最多 %d 个公网 IP）", eq.WhitelistQuota)
	}
	next := append([]string{}, st.Whitelist...)
	next = append(next, ip)
	sort.Strings(next)
	return applyWhitelistUpdate(cfg, svc, gw, pools, actorLabel, next, eq, "添加白名单 IP: "+ip)
}

// RemoveWhitelistIP removes one IP from the VM whitelist and re-syncs FortiGate src-filter (blackholing if empty).
func RemoveWhitelistIP(cfg *Settings, svc *sdk.Service, actorLabel, targetIP string) error {
	if svc == nil {
		return errors.New("未找到服务器信息")
	}
	targetIP = strings.TrimSpace(targetIP)
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return err
	}
	var next []string
	removed := false
	for _, ip := range st.Whitelist {
		if ip == targetIP {
			removed = true
			continue
		}
		next = append(next, ip)
	}
	if !removed {
		return errors.New("该 IP 不在当前白名单中")
	}
	gw, eq, pools, err := resolveServiceContext(cfg, svc, st)
	if err != nil {
		return err
	}
	return applyWhitelistUpdate(cfg, svc, gw, pools, actorLabel, next, eq, "移除白名单 IP: "+targetIP)
}

// ReplaceWhitelistIPs validates a comma/newline list of IPs and replaces the VM's whitelist atomically.
func ReplaceWhitelistIPs(cfg *Settings, svc *sdk.Service, actorLabel string, actorIsStaff bool, rawList string) error {
	if svc == nil {
		return errors.New("未找到服务器信息")
	}
	if !actorIsStaff && !strings.EqualFold(svc.Status, "active") {
		return fmt.Errorf("当前服务器状态为 %s，禁止修改白名单", svc.Status)
	}
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return err
	}
	gw, eq, pools, err := resolveServiceContext(cfg, svc, st)
	if err != nil {
		return err
	}

	seen := map[string]bool{}
	var parsed []string
	for _, tok := range strings.FieldsFunc(rawList, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		ip, err := ValidatePublicIPv4(tok)
		if err != nil {
			return fmt.Errorf("输入 %q 校验失败: %w", tok, err)
		}
		if !seen[ip] {
			seen[ip] = true
			parsed = append(parsed, ip)
		}
	}
	if len(parsed) > eq.WhitelistQuota {
		return fmt.Errorf("白名单数量超出套餐配额：提交了 %d 个，当前套餐最多允许 %d 个", len(parsed), eq.WhitelistQuota)
	}
	sort.Strings(parsed)
	detail := "批量更新白名单 " + strconv.Itoa(len(parsed)) + " 项"
	if len(parsed) > 0 {
		detail += "：" + strings.Join(parsed, ", ")
	} else {
		detail += "，已清空"
	}
	return applyWhitelistUpdate(cfg, svc, gw, pools, actorLabel, parsed, eq, detail)
}

func applyWhitelistUpdate(cfg *Settings, svc *sdk.Service, gw *FortiGateway, pools []PublicIPPool, actorLabel string, next []string, eq EffectiveQuota, detail string) error {
	stPre, _, err := loadServiceState(svc.ID)
	if err != nil {
		return err
	}
	clients := map[string]*FortiClient{}
	gateways := map[string]*FortiGateway{gw.ID: gw}
	poolsByGw := map[string][]PublicIPPool{gw.ID: pools}
	getSlotTarget := func(slotGwID string) (*FortiClient, *FortiGateway, []PublicIPPool, error) {
		effID := strings.TrimSpace(slotGwID)
		if effID == "" {
			effID = gw.ID
		}
		targetGw, ok := gateways[effID]
		if !ok {
			foundGw, exists := findGatewayByID(cfg, effID)
			if !exists {
				return nil, nil, nil, fmt.Errorf("未找到飞塔网关 %q", effID)
			}
			targetGw = foundGw
			gateways[effID] = targetGw
			poolsByGw[effID] = loadIPPoolsForGateway(cfg, targetGw)
		}
		if fc, exists := clients[effID]; exists {
			return fc, targetGw, poolsByGw[effID], nil
		}
		fc, cErr := newFortiClientForGateway(targetGw)
		if cErr != nil {
			return nil, targetGw, poolsByGw[effID], cErr
		}
		clients[effID] = fc
		return fc, targetGw, poolsByGw[effID], nil
	}

	if stPre.MappedCount() > 0 {
		for _, s := range stPre.Slots {
			if !s.Mapped {
				continue
			}
			if _, _, _, err := getSlotTarget(s.GatewayID); err != nil {
				return err
			}
		}
	}

	return withPoolLock("svc:"+svc.ID, func() error {
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return err
		}
		ensureStateFromService(st, svc, cfg, gw, eq)
		srcFilter := BuildSrcFilter(next, cfg.RequireWhitelistBeforeOpen)
		vipStatus := "enable"
		if st.Suspended || st.StatusSuspendedHint(svc) {
			vipStatus = "disable"
		}

		for _, s := range st.Slots {
			if !s.Mapped {
				continue
			}
			fc, targetGw, targetPools, cErr := getSlotTarget(s.GatewayID)
			if cErr != nil {
				st.LastSyncOK = false
				st.SyncError = cErr.Error()
				_ = saveServiceState(st)
				return cErr
			}
			extIntf, prefix, policyID := poolMetaForGatewayIP(targetPools, targetGw, s.ExtIP)
			intIP := s.IntIP
			if st.InternalIP != "" {
				intIP = st.InternalIP
			}
			for _, vn := range s.VIPNames {
				uErr := fc.UpdateVIP(vn, map[string]any{
					"src-filter": srcFilter,
					"status":     vipStatus,
				})
				if errors.Is(uErr, errNotFound) {
					pr := "tcp"
					if strings.HasSuffix(vn, "-udp") {
						pr = "udp"
					}
					uErr = fc.CreateVIP(vn, s.ExtIP, extIntf, pr, s.ExtPort, intIP, s.IntPort, srcFilter, vipStatus, s.Remark)
					if uErr == nil {
						grp := s.VIPGroup
						if grp == "" {
							grp = prefix
						}
						uErr = fc.AddVIPToGroup(grp, extIntf, policyID, vn)
					}
				}
				if uErr != nil {
					st.LastSyncOK = false
					st.SyncError = uErr.Error()
					_ = saveServiceState(st)
					return fmt.Errorf("下发白名单至飞塔 [%s] VIP %s 失败: %w", targetGw.Name, vn, uErr)
				}
			}
		}

		st.Whitelist = next
		st.LastSyncAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
		st.LastSyncOK = true
		st.SyncError = ""
		if err := saveServiceState(st); err != nil {
			return err
		}
		host.Audit("nat.whitelist.update", "service", svc.ID, detail, "ok")
		tone := "success"
		if len(next) == 0 {
			tone = "warning"
		}
		appendAuditLogWithGw(actorLabel, svc.ID, svc.Hostname, gw.ID, gw.Name, "更新白名单", detail, tone)
		return nil
	})
}

// SyncServiceToFortiGate forces full reconciliation of a single VM's mapped slots onto FortiGate.
func SyncServiceToFortiGate(cfg *Settings, svc *sdk.Service, actorLabel string) error {
	if svc == nil {
		return errors.New("缺少服务信息")
	}
	st0, _, err := loadServiceState(svc.ID)
	if err != nil {
		return err
	}
	gw, eq, pools, ctxErr := resolveServiceContext(cfg, svc, st0)
	if ctxErr != nil && st0.MappedCount() == 0 {
		return ctxErr
	}
	if gw == nil {
		gw, _ = findGatewayByID(cfg, st0.GatewayID)
		if gw == nil {
			return errors.New("未找到此实例所属飞塔网关")
		}
		pools = loadIPPoolsForGateway(cfg, gw)
	}

	return withPoolLock("svc:"+svc.ID, func() error {
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return err
		}
		ensureStateFromService(st, svc, cfg, gw, eq)
		srcFilter := BuildSrcFilter(st.Whitelist, cfg.RequireWhitelistBeforeOpen)
		vipStatus := "enable"
		if st.Suspended || st.StatusSuspendedHint(svc) {
			vipStatus = "disable"
		}
		clients := map[string]*FortiClient{}
		gateways := map[string]*FortiGateway{gw.ID: gw}
		poolsByGw := map[string][]PublicIPPool{gw.ID: pools}
		synced := 0
		for i := range st.Slots {
			s := &st.Slots[i]
			if !s.Mapped {
				continue
			}
			effID := strings.TrimSpace(s.GatewayID)
			if effID == "" {
				effID = gw.ID
			}
			targetGw, ok := gateways[effID]
			if !ok {
				fgw, exists := findGatewayByID(cfg, effID)
				if !exists {
					return fmt.Errorf("槽位关联网关 (%s) 不存在", effID)
				}
				targetGw = fgw
				gateways[effID] = targetGw
				poolsByGw[effID] = loadIPPoolsForGateway(cfg, targetGw)
			}
			fc := clients[effID]
			if fc == nil {
				c, cErr := newFortiClientForGateway(targetGw)
				if cErr != nil {
					return cErr
				}
				fc = c
				clients[effID] = fc
			}
			extIntf, prefix, policyID := poolMetaForGatewayIP(poolsByGw[effID], targetGw, s.ExtIP)
			intIP := s.IntIP
			if st.InternalIP != "" {
				intIP = st.InternalIP
				s.IntIP = intIP
			}
			for _, vn := range s.VIPNames {
				uErr := fc.UpdateVIP(vn, map[string]any{
					"mappedip":   []map[string]string{{"range": intIP}},
					"mappedport": strconv.Itoa(s.IntPort),
					"src-filter": srcFilter,
					"status":     vipStatus,
				})
				if errors.Is(uErr, errNotFound) {
					pr := "tcp"
					if strings.HasSuffix(vn, "-udp") {
						pr = "udp"
					}
					grp := s.VIPGroup
					if grp == "" {
						grp, _, uErr = fc.ChooseTargetBucket(prefix, maxVIPsPerBucket)
						if uErr != nil {
							return uErr
						}
						s.VIPGroup = grp
					}
					uErr = fc.CreateVIP(vn, s.ExtIP, extIntf, pr, s.ExtPort, intIP, s.IntPort, srcFilter, vipStatus, s.Remark)
					if uErr == nil {
						uErr = fc.AddVIPToGroup(grp, extIntf, policyID, vn)
					}
				}
				if uErr != nil {
					st.LastSyncOK = false
					st.SyncError = uErr.Error()
					_ = saveServiceState(st)
					return uErr
				}
			}
			synced++
		}
		st.LastSyncAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
		st.LastSyncOK = true
		st.SyncError = ""
		if err := saveServiceState(st); err != nil {
			return err
		}
		appendAuditLogWithGw(actorLabel, svc.ID, svc.Hostname, gw.ID, gw.Name, "同步规则", fmt.Sprintf("全量校对 %d 条已启用规则", synced), "info")
		return nil
	})
}

// RunGatewayHealthCheck probes a specific FortiGate gateway for system status & bucket capacity.
func RunGatewayHealthCheck(cfg *Settings, gw *FortiGateway) *FortiHealthSnapshot {
	snap := &FortiHealthSnapshot{
		CheckedAt: nowUTC().Format("2006-01-02 15:04:05 UTC"),
	}
	if gw != nil {
		snap.GatewayID = gw.ID
		snap.GatewayName = gw.Name
	} else {
		snap.GatewayID = "default"
		snap.GatewayName = "默认网关"
	}
	fc, err := newFortiClientForGateway(gw)
	if err != nil {
		snap.Error = err.Error()
		saveHealthSnapshot(snap)
		return snap
	}
	sys, err := fc.SystemStatus()
	if err != nil {
		snap.Error = err.Error()
		saveHealthSnapshot(snap)
		return snap
	}
	snap.Hostname = sys.Hostname
	snap.Version = sys.Version
	snap.Model = sys.Model

	vips, err := fc.ListVIPs()
	if err != nil {
		snap.Error = err.Error()
		saveHealthSnapshot(snap)
		return snap
	}
	snap.TotalVIPs = len(vips)
	for _, v := range vips {
		if strings.HasPrefix(v.Name, "idc-") && !strings.HasPrefix(v.Name, "idc-ph-") {
			snap.ManagedVIPs++
		}
	}
	_, summaries, bErr := fc.ChooseTargetBucket(gw.EffectiveVIPGrpPrefix(), maxVIPsPerBucket)
	if bErr == nil {
		snap.BucketSummaries = summaries
	}
	snap.OK = true
	saveHealthSnapshot(snap)
	return snap
}

// RunHealthCheck probes the default FortiGate gateway (backward-compatible wrapper).
func RunHealthCheck(cfg *Settings) *FortiHealthSnapshot {
	gw, ok := findGatewayByID(cfg, "default")
	if !ok {
		return RunGatewayHealthCheck(cfg, nil)
	}
	return RunGatewayHealthCheck(cfg, gw)
}

// RunAllHealthChecks probes every enabled configured FortiGate gateway.
func RunAllHealthChecks(cfg *Settings) []*FortiHealthSnapshot {
	gws := loadAllGateways(cfg)
	out := make([]*FortiHealthSnapshot, 0, len(gws))
	for i := range gws {
		if !gws[i].Enabled {
			continue
		}
		out = append(out, RunGatewayHealthCheck(cfg, &gws[i]))
	}
	return out
}

// ScanReconcile compares all active KV slot mappings against live FortiGate VIPs across all gateways.
func ScanReconcile(cfg *Settings) (*ReconcileReport, error) {
	return ScanReconcileAll(cfg)
}

// ScanReconcileAll compares all active KV slot mappings per gateway against live FortiGate VIPs.
func ScanReconcileAll(cfg *Settings) (*ReconcileReport, error) {
	gws := loadAllGateways(cfg)
	states, err := loadAllServiceStates()
	if err != nil {
		return nil, err
	}

	type expectedVIP struct {
		ServiceID string
		Hostname  string
		ExtPort   int
		IntPort   int
		Protocol  string
	}
	expectedByGw := map[string]map[string]expectedVIP{}
	for _, st := range states {
		for _, s := range st.Slots {
			if !s.Mapped {
				continue
			}
			gid := strings.TrimSpace(s.GatewayID)
			if gid == "" {
				gid = strings.TrimSpace(st.GatewayID)
			}
			if gid == "" {
				gid = "default"
			}
			if expectedByGw[gid] == nil {
				expectedByGw[gid] = map[string]expectedVIP{}
			}
			for _, vn := range s.VIPNames {
				expectedByGw[gid][vn] = expectedVIP{
					ServiceID: st.ServiceID,
					Hostname:  st.Hostname,
					ExtPort:   s.ExtPort,
					IntPort:   s.IntPort,
					Protocol:  s.Protocol,
				}
			}
		}
	}

	rep := &ReconcileReport{
		ScannedAt: nowUTC().Format("2006-01-02 15:04:05 UTC"),
	}
	var firstErr error
	scannedSuccess := 0
	for i := range gws {
		gw := &gws[i]
		if !gw.Enabled {
			continue
		}
		fc, cErr := newFortiClientForGateway(gw)
		if cErr != nil {
			if firstErr == nil {
				firstErr = cErr
			}
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("[%s] 未就绪: %s", gw.Name, cErr.Error()))
			continue
		}
		vips, vErr := fc.ListVIPs()
		if vErr != nil {
			if firstErr == nil {
				firstErr = vErr
			}
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("[%s] 读取 VIP 失败: %s", gw.Name, vErr.Error()))
			continue
		}
		scannedSuccess++
		rep.GatewayCount++

		live := make(map[string]FortiVIP, len(vips))
		for _, v := range vips {
			if strings.HasPrefix(v.Name, "idc-") && !strings.HasPrefix(v.Name, "idc-ph-") {
				live[v.Name] = v
			}
		}
		expMap := expectedByGw[gw.ID]
		for vn, exp := range expMap {
			if _, ok := live[vn]; ok {
				rep.MatchedCount++
			} else {
				rep.MissingVIPs = append(rep.MissingVIPs, MissingVIPItem{
					GatewayID:   gw.ID,
					GatewayName: gw.Name,
					ServiceID:   exp.ServiceID,
					Hostname:    exp.Hostname,
					VIPName:     vn,
					ExtPort:     exp.ExtPort,
					IntPort:     exp.IntPort,
					Protocol:    exp.Protocol,
				})
			}
		}
		for name, v := range live {
			if _, ok := expMap[name]; !ok {
				intIP := ""
				if len(v.MappedIP) > 0 {
					intIP = v.MappedIP[0].Range
				}
				rep.OrphanVIPs = append(rep.OrphanVIPs, OrphanVIPItem{
					GatewayID:   gw.ID,
					GatewayName: gw.Name,
					Name:        name,
					ExtIP:       v.ExtIP,
					ExtPort:     v.ExtPort,
					IntIP:       intIP,
					IntPort:     v.MappedPort,
					Proto:       v.Protocol,
				})
			}
		}
	}

	if scannedSuccess == 0 && firstErr != nil {
		return nil, firstErr
	}

	sort.Slice(rep.OrphanVIPs, func(i, j int) bool {
		if rep.OrphanVIPs[i].GatewayID == rep.OrphanVIPs[j].GatewayID {
			return rep.OrphanVIPs[i].Name < rep.OrphanVIPs[j].Name
		}
		return rep.OrphanVIPs[i].GatewayID < rep.OrphanVIPs[j].GatewayID
	})
	sort.Slice(rep.MissingVIPs, func(i, j int) bool {
		if rep.MissingVIPs[i].GatewayID == rep.MissingVIPs[j].GatewayID {
			return rep.MissingVIPs[i].VIPName < rep.MissingVIPs[j].VIPName
		}
		return rep.MissingVIPs[i].GatewayID < rep.MissingVIPs[j].GatewayID
	})
	saveReconcileReport(rep)
	return rep, nil
}

// CleanupOrphanVIP removes one unmanaged idc-* VIP from default FortiGate (backward-compatible wrapper).
func CleanupOrphanVIP(cfg *Settings, vipName, extIP, actorLabel string) error {
	return CleanupOrphanVIPForGateway(cfg, "default", vipName, extIP, actorLabel)
}

// CleanupOrphanVIPForGateway removes one unmanaged idc-* VIP from a specific FortiGate vipgrps and VIP table.
func CleanupOrphanVIPForGateway(cfg *Settings, gatewayID, vipName, extIP, actorLabel string) error {
	if !strings.HasPrefix(vipName, "idc-") || strings.HasPrefix(vipName, "idc-ph-") {
		return errors.New("仅允许清理插件托管前缀 idc-* 的孤儿 VIP")
	}
	gw, ok := findGatewayByID(cfg, gatewayID)
	if !ok {
		return fmt.Errorf("未找到飞塔网关 (%s)", gatewayID)
	}
	fc, err := newFortiClientForGatewayAllowDisabled(gw)
	if err != nil {
		return err
	}
	grps, err := fc.ListVIPGroups()
	if err != nil {
		return err
	}
	pools := loadIPPoolsForGateway(cfg, gw)
	extIntf, prefix, policyID := poolMetaForGatewayIP(pools, gw, extIP)
	for _, g := range grps {
		for _, m := range g.Member {
			if m.Name == vipName {
				if err := fc.RemoveVIPFromGroup(g.Name, extIP, extIntf, policyID, prefix, vipName); err != nil {
					return err
				}
			}
		}
	}
	if err := fc.DeleteVIP(vipName); err != nil {
		return err
	}
	detail := fmt.Sprintf("%s 清理游离规则 %s · %s", gw.Name, vipName, extIP)
	host.Audit("nat.orphan.cleanup", "vip", vipName, detail, "ok")
	appendAuditLogWithGw(actorLabel, "", "", gw.ID, gw.Name, "清理游离规则", detail, "warning")
	return nil
}

func joinInts(nums []int) string {
	s := make([]string, len(nums))
	for i, n := range nums {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}
