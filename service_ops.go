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
	span := cfg.PortMax - cfg.PortMin + 1
	if span <= 0 {
		return 0, errors.New("端口池区间配置无效")
	}
	start := randomStartOffset(span)
	for i := 0; i < span; i++ {
		cand := cfg.PortMin + (start+i)%span
		if cfg.ReservedPorts[cand] || used[cand] || (skip != nil && skip[cand]) {
			continue
		}
		return cand, nil
	}
	return 0, fmt.Errorf("公网入口端口池 (%d–%d) 已全部分配完毕，请联系管理员扩容", cfg.PortMin, cfg.PortMax)
}

func ensureStateFromService(st *ServiceNATState, svc *sdk.Service, cfg *Settings, eq EffectiveQuota) {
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
	if ip, err := SelectInternalIPv4(svc, cfg); err == nil {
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

// CreateMapping allocates one public NAT port mapping on FortiGate and persists KV atomically.
func CreateMapping(cfg *Settings, svc *sdk.Service, actorLabel string, actorIsStaff bool, input map[string]string) (*PortMappingRecord, error) {
	if svc == nil {
		return nil, errors.New("未找到服务器信息")
	}
	if !actorIsStaff && !strings.EqualFold(svc.Status, "active") {
		return nil, fmt.Errorf("当前服务器状态为 %s，仅运行中(active)服务支持新建端口映射", svc.Status)
	}
	fc, err := newFortiClient(cfg)
	if err != nil {
		return nil, err
	}
	intIP, err := SelectInternalIPv4(svc, cfg)
	if err != nil {
		return nil, err
	}

	proto, err := ValidateProtocol(TrimInput(input, "protocol"))
	if err != nil {
		return nil, err
	}
	intPort, err := strconv.Atoi(TrimInput(input, "int_port"))
	if err != nil || intPort < 1 || intPort > 65535 {
		return nil, errors.New("内网目标端口必须是 1–65535 的整数")
	}
	remark := SanitizeRemark(TrimInput(input, "remark"))

	tiers := loadPlanTiers()
	pools := loadIPPools(cfg)
	state, _, err := loadServiceState(svc.ID)
	if err != nil {
		return nil, err
	}
	eq := ResolveQuota(cfg, svc, tiers, state.Override, pools)
	if !eq.Enabled {
		return nil, errors.New(eq.DisabledReason)
	}
	if len(state.Mappings) >= eq.PortQuota {
		return nil, fmt.Errorf("已达到当前配额上限（%d / %d 个 NAT 端口）", len(state.Mappings), eq.PortQuota)
	}

	portMode := strings.ToLower(TrimInput(input, "port_mode"))
	extPortStr := TrimInput(input, "ext_port")
	customWanted := portMode == "custom" || (portMode == "" && extPortStr != "")
	var customPort int
	if customWanted {
		if !actorIsStaff && !cfg.AllowCustomExtPort {
			return nil, errors.New("当前系统仅允许自动分配公网端口，不支持自定义端口")
		}
		p, err := strconv.Atoi(extPortStr)
		if err != nil || p < cfg.PortMin || p > cfg.PortMax {
			return nil, fmt.Errorf("指定的公网端口必须位于允许区间 %d–%d 内", cfg.PortMin, cfg.PortMax)
		}
		if cfg.ReservedPorts[p] {
			return nil, fmt.Errorf("公网端口 %d 属于系统保留端口，禁止分配", p)
		}
		customPort = p
	}

	var created *PortMappingRecord
	err = withPoolLock(eq.PublicIP, func() error {
		// Reload latest service state inside lock.
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return err
		}
		if len(st.Mappings) >= eq.PortQuota {
			return fmt.Errorf("已达到当前配额上限（%d / %d 个 NAT 端口）", len(st.Mappings), eq.PortQuota)
		}
		used, err := loadUsedPorts(eq.PublicIP)
		if err != nil {
			return fmt.Errorf("读取已用端口池失败: %w", err)
		}
		bucket, _, err := fc.ChooseTargetBucket(eq.VIPGrpPrefix, maxVIPsPerBucket)
		if err != nil {
			return err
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

		skipPorts := map[int]bool{}
		maxAttempts := 1
		if !customWanted {
			maxAttempts = 8
		}
		var lastErr error
		for attempt := 0; attempt < maxAttempts; attempt++ {
			extPort := customPort
			if !customWanted {
				extPort, err = pickFreeExtPort(cfg, used, skipPorts)
				if err != nil {
					return err
				}
			} else if used[extPort] {
				return fmt.Errorf("公网端口 %s:%d 已被占用，请更换其他端口", eq.PublicIP, extPort)
			}

			protos := protocolVIPList(proto)
			createdVIPs := make([]string, 0, len(protos))
			boundVIPs := make([]string, 0, len(protos))
			rollback := func() {
				for _, vn := range boundVIPs {
					_ = fc.RemoveVIPFromGroup(bucket, eq.PublicIP, eq.ExtInterface, eq.PolicyID, eq.VIPGrpPrefix, vn)
				}
				for _, vn := range createdVIPs {
					_ = fc.DeleteVIP(vn)
				}
			}

			conflictDetected := false
			for _, pr := range protos {
				vName := VIPName(svc.ID, extPort, pr)
				if cErr := fc.CreateVIP(vName, eq.PublicIP, eq.ExtInterface, pr, extPort, intIP, intPort, srcFilter, vipStatus, comment); cErr != nil {
					lastErr = cErr
					if errors.Is(cErr, errConflict) && !customWanted {
						skipPorts[extPort] = true
						conflictDetected = true
					}
					rollback()
					createdVIPs = nil
					break
				}
				createdVIPs = append(createdVIPs, vName)
				if bErr := fc.AddVIPToGroup(bucket, eq.ExtInterface, eq.PolicyID, vName); bErr != nil {
					lastErr = bErr
					rollback()
					createdVIPs = nil
					break
				}
				boundVIPs = append(boundVIPs, vName)
			}

			if len(createdVIPs) != len(protos) {
				if conflictDetected {
					continue
				}
				return lastErr
			}

			now := nowUTC().Format("2006-01-02 15:04:05 UTC")
			rec := PortMappingRecord{
				ID:        randomID("m"),
				Protocol:  proto,
				ExtIP:     eq.PublicIP,
				ExtPort:   extPort,
				IntIP:     intIP,
				IntPort:   intPort,
				VIPNames:  createdVIPs,
				VIPGroup:  bucket,
				Remark:    remark,
				CreatedAt: now,
			}
			lease := PortLeaseRecord{
				ServiceID: svc.ID,
				Hostname:  svc.Hostname,
				MappingID: rec.ID,
				Protocol:  proto,
				ExtIP:     eq.PublicIP,
				ExtPort:   extPort,
				IntIP:     intIP,
				IntPort:   intPort,
				VIPNames:  createdVIPs,
				VIPGroup:  bucket,
				CreatedAt: now,
			}
			if err := savePortLease(&lease); err != nil {
				rollback()
				return fmt.Errorf("写入端口租约失败: %w", err)
			}
			ensureStateFromService(st, svc, cfg, eq)
			st.Mappings = append(st.Mappings, rec)
			st.LastSyncAt = now
			st.LastSyncOK = true
			st.SyncError = ""
			if err := saveServiceState(st); err != nil {
				_ = host.KVDelete(portKVKey(eq.PublicIP, extPort))
				rollback()
				return fmt.Errorf("保存映射状态失败: %w", err)
			}
			created = &rec
			return nil
		}
		if lastErr != nil {
			return lastErr
		}
		return errors.New("自动分配端口多次冲突，请稍后重试")
	})
	if err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("%s %s:%d -> %s:%d (%s)", ProtocolLabel(created.Protocol), created.ExtIP, created.ExtPort, created.IntIP, created.IntPort, created.Remark)
	host.Audit("nat.mapping.create", "service", svc.ID, detail, "ok")
	appendAuditLog(actorLabel, svc.ID, svc.Hostname, "新建映射", detail, "success")
	return created, nil
}

// UpdateMapping edits internal port and/or remark on an existing NAT mapping.
func UpdateMapping(cfg *Settings, svc *sdk.Service, actorLabel string, actorIsStaff bool, input map[string]string) (*PortMappingRecord, error) {
	if svc == nil {
		return nil, errors.New("未找到服务器信息")
	}
	if !actorIsStaff && !strings.EqualFold(svc.Status, "active") {
		return nil, fmt.Errorf("当前服务器状态为 %s，禁止修改映射", svc.Status)
	}
	fc, err := newFortiClient(cfg)
	if err != nil {
		return nil, err
	}
	mappingID := TrimInput(input, "mapping_id")
	if mappingID == "" {
		return nil, errors.New("缺少映射 ID")
	}
	intPort, err := strconv.Atoi(TrimInput(input, "int_port"))
	if err != nil || intPort < 1 || intPort > 65535 {
		return nil, errors.New("内网目标端口必须是 1–65535 的整数")
	}
	remark := SanitizeRemark(TrimInput(input, "remark"))

	st, found, err := loadServiceState(svc.ID)
	if err != nil || !found {
		return nil, errors.New("未找到该服务的端口映射记录")
	}
	idx := -1
	for i := range st.Mappings {
		if st.Mappings[i].ID == mappingID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, errors.New("指定的端口映射不存在")
	}
	m := &st.Mappings[idx]
	comment := fmt.Sprintf("idc:%s vm:%d %s", svc.ID, svc.VMID, remark)
	if len([]rune(comment)) > 200 {
		comment = string([]rune(comment)[:200])
	}
	for _, vipName := range m.VIPNames {
		if uErr := fc.UpdateVIP(vipName, map[string]any{
			"mappedport": strconv.Itoa(intPort),
			"comment":    comment,
		}); uErr != nil {
			return nil, fmt.Errorf("同步飞塔 VIP %s 失败: %w", vipName, uErr)
		}
	}
	m.IntPort = intPort
	m.Remark = remark
	now := nowUTC().Format("2006-01-02 15:04:05 UTC")
	st.LastSyncAt = now
	st.LastSyncOK = true
	st.SyncError = ""
	if err := saveServiceState(st); err != nil {
		return nil, err
	}
	if lease, ok, _ := loadPortLease(m.ExtIP, m.ExtPort); ok && lease != nil {
		lease.IntPort = intPort
		_ = savePortLease(lease)
	}
	detail := fmt.Sprintf("修改 %s:%d -> %s:%d (%s)", m.ExtIP, m.ExtPort, m.IntIP, m.IntPort, m.Remark)
	host.Audit("nat.mapping.update", "service", svc.ID, detail, "ok")
	appendAuditLog(actorLabel, svc.ID, svc.Hostname, "修改映射", detail, "info")
	cp := *m
	return &cp, nil
}

// DeleteMapping removes a mapping's VIPs from FortiGate in strict vipgrp-first order and releases port lease.
func DeleteMapping(cfg *Settings, svcID, hostname, actorLabel, mappingID string) (*PortMappingRecord, error) {
	if mappingID == "" {
		return nil, errors.New("缺少映射 ID")
	}
	fc, err := newFortiClient(cfg)
	if err != nil {
		return nil, err
	}
	st, found, err := loadServiceState(svcID)
	if err != nil || !found {
		return nil, errors.New("未找到该服务的 NAT 映射")
	}
	var target *PortMappingRecord
	var kept []PortMappingRecord
	for i := range st.Mappings {
		if st.Mappings[i].ID == mappingID {
			cp := st.Mappings[i]
			target = &cp
		} else {
			kept = append(kept, st.Mappings[i])
		}
	}
	if target == nil {
		return nil, errors.New("指定的端口映射不存在")
	}

	tiers := loadPlanTiers()
	pools := loadIPPools(cfg)
	extIntf := cfg.ExtInterface
	prefix := cfg.VIPGrpPrefix
	policyID := cfg.InboundPolicyID
	for _, p := range pools {
		if p.IP == target.ExtIP {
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
	_ = tiers

	err = withPoolLock(target.ExtIP, func() error {
		for _, vn := range target.VIPNames {
			if err := fc.RemoveVIPFromGroup(target.VIPGroup, target.ExtIP, extIntf, policyID, prefix, vn); err != nil {
				return err
			}
			if err := fc.DeleteVIP(vn); err != nil {
				return err
			}
		}
		_ = host.KVDelete(portKVKey(target.ExtIP, target.ExtPort))
		st2, _, err := loadServiceState(svcID)
		if err != nil {
			return err
		}
		var newKept []PortMappingRecord
		for _, item := range st2.Mappings {
			if item.ID != mappingID {
				newKept = append(newKept, item)
			}
		}
		st2.Mappings = newKept
		st2.LastSyncAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
		st2.LastSyncOK = true
		st2.SyncError = ""
		return saveServiceState(st2)
	})
	if err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("删除 %s %s:%d -> %s:%d", ProtocolLabel(target.Protocol), target.ExtIP, target.ExtPort, target.IntIP, target.IntPort)
	host.Audit("nat.mapping.delete", "service", svcID, detail, "ok")
	appendAuditLog(actorLabel, svcID, hostname, "删除映射", detail, "warning")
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
	tiers := loadPlanTiers()
	pools := loadIPPools(cfg)
	eq := ResolveQuota(cfg, svc, tiers, st.Override, pools)
	if !eq.Enabled {
		return errors.New(eq.DisabledReason)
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
	return applyWhitelistUpdate(cfg, svc, actorLabel, next, eq, "添加白名单 IP: "+ip)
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
	eq := ResolveQuota(cfg, svc, loadPlanTiers(), st.Override, loadIPPools(cfg))
	return applyWhitelistUpdate(cfg, svc, actorLabel, next, eq, "移除白名单 IP: "+targetIP)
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
	eq := ResolveQuota(cfg, svc, loadPlanTiers(), st.Override, loadIPPools(cfg))
	if !eq.Enabled {
		return errors.New(eq.DisabledReason)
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
	detail := "批量更新白名单 (" + strconv.Itoa(len(parsed)) + " 个)"
	if len(parsed) > 0 {
		detail += ": " + strings.Join(parsed, ", ")
	} else {
		detail += " -> 已清空并锁定"
	}
	return applyWhitelistUpdate(cfg, svc, actorLabel, parsed, eq, detail)
}

func applyWhitelistUpdate(cfg *Settings, svc *sdk.Service, actorLabel string, next []string, eq EffectiveQuota, detail string) error {
	fc, err := newFortiClient(cfg)
	if err != nil {
		return err
	}
	return withPoolLock("svc:"+svc.ID, func() error {
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return err
		}
		ensureStateFromService(st, svc, cfg, eq)
		srcFilter := BuildSrcFilter(next, cfg.RequireWhitelistBeforeOpen)
		vipStatus := "enable"
		if st.Suspended || st.StatusSuspendedHint(svc) {
			vipStatus = "disable"
		}

		// Sync src-filter to all active VIPs of this VM on FortiGate.
		for _, m := range st.Mappings {
			intIP := m.IntIP
			if st.InternalIP != "" {
				intIP = st.InternalIP
			}
			for _, vn := range m.VIPNames {
				err := fc.UpdateVIP(vn, map[string]any{
					"src-filter": srcFilter,
					"status":     vipStatus,
				})
				if errors.Is(err, errNotFound) {
					pr := "tcp"
					if strings.HasSuffix(vn, "-udp") {
						pr = "udp"
					}
					err = fc.CreateVIP(vn, m.ExtIP, eq.ExtInterface, pr, m.ExtPort, intIP, m.IntPort, srcFilter, vipStatus, m.Remark)
					if err == nil {
						grp := m.VIPGroup
						if grp == "" {
							grp = eq.VIPGrpPrefix
						}
						err = fc.AddVIPToGroup(grp, eq.ExtInterface, eq.PolicyID, vn)
					}
				}
				if err != nil {
					st.LastSyncOK = false
					st.SyncError = err.Error()
					_ = saveServiceState(st)
					return fmt.Errorf("下发白名单至飞塔 VIP %s 失败: %w", vn, err)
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
		appendAuditLog(actorLabel, svc.ID, svc.Hostname, "更新白名单", detail, tone)
		return nil
	})
}

// SyncServiceToFortiGate forces full reconciliation of a single VM's KV mappings onto FortiGate.
func SyncServiceToFortiGate(cfg *Settings, svc *sdk.Service, actorLabel string) error {
	if svc == nil {
		return errors.New("缺少服务信息")
	}
	st, _, err := loadServiceState(svc.ID)
	if err != nil {
		return err
	}
	eq := ResolveQuota(cfg, svc, loadPlanTiers(), st.Override, loadIPPools(cfg))
	if !eq.Enabled && len(st.Mappings) == 0 {
		return errors.New(eq.DisabledReason)
	}
	fc, err := newFortiClient(cfg)
	if err != nil {
		return err
	}
	return withPoolLock("svc:"+svc.ID, func() error {
		st, _, err := loadServiceState(svc.ID)
		if err != nil {
			return err
		}
		ensureStateFromService(st, svc, cfg, eq)
		srcFilter := BuildSrcFilter(st.Whitelist, cfg.RequireWhitelistBeforeOpen)
		vipStatus := "enable"
		if st.Suspended || st.StatusSuspendedHint(svc) {
			vipStatus = "disable"
		}
		for i := range st.Mappings {
			m := &st.Mappings[i]
			intIP := m.IntIP
			if st.InternalIP != "" {
				intIP = st.InternalIP
				m.IntIP = intIP
			}
			for _, vn := range m.VIPNames {
				err := fc.UpdateVIP(vn, map[string]any{
					"mappedip":   []map[string]string{{"range": intIP}},
					"mappedport": strconv.Itoa(m.IntPort),
					"src-filter": srcFilter,
					"status":     vipStatus,
				})
				if errors.Is(err, errNotFound) {
					pr := "tcp"
					if strings.HasSuffix(vn, "-udp") {
						pr = "udp"
					}
					grp := m.VIPGroup
					if grp == "" {
						grp, _, err = fc.ChooseTargetBucket(eq.VIPGrpPrefix, maxVIPsPerBucket)
						if err != nil {
							return err
						}
						m.VIPGroup = grp
					}
					err = fc.CreateVIP(vn, m.ExtIP, eq.ExtInterface, pr, m.ExtPort, intIP, m.IntPort, srcFilter, vipStatus, m.Remark)
					if err == nil {
						err = fc.AddVIPToGroup(grp, eq.ExtInterface, eq.PolicyID, vn)
					}
				}
				if err != nil {
					st.LastSyncOK = false
					st.SyncError = err.Error()
					_ = saveServiceState(st)
					return err
				}
			}
		}
		st.LastSyncAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
		st.LastSyncOK = true
		st.SyncError = ""
		if err := saveServiceState(st); err != nil {
			return err
		}
		appendAuditLog(actorLabel, svc.ID, svc.Hostname, "同步飞塔", fmt.Sprintf("全量校对 %d 条映射", len(st.Mappings)), "info")
		return nil
	})
}

// RunHealthCheck probes FortiGate system status and VIP group bucket capacity.
func RunHealthCheck(cfg *Settings) *FortiHealthSnapshot {
	snap := &FortiHealthSnapshot{
		CheckedAt: nowUTC().Format("2006-01-02 15:04:05 UTC"),
	}
	fc, err := newFortiClient(cfg)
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
	_, summaries, bErr := fc.ChooseTargetBucket(cfg.VIPGrpPrefix, maxVIPsPerBucket)
	if bErr == nil {
		snap.BucketSummaries = summaries
	}
	snap.OK = true
	saveHealthSnapshot(snap)
	return snap
}

// ScanReconcile compares all KV service mappings against live FortiGate VIPs.
func ScanReconcile(cfg *Settings) (*ReconcileReport, error) {
	fc, err := newFortiClient(cfg)
	if err != nil {
		return nil, err
	}
	vips, err := fc.ListVIPs()
	if err != nil {
		return nil, err
	}
	live := make(map[string]FortiVIP, len(vips))
	for _, v := range vips {
		if strings.HasPrefix(v.Name, "idc-") && !strings.HasPrefix(v.Name, "idc-ph-") {
			live[v.Name] = v
		}
	}

	states, err := loadAllServiceStates()
	if err != nil {
		return nil, err
	}
	expected := map[string]bool{}
	rep := &ReconcileReport{
		ScannedAt: nowUTC().Format("2006-01-02 15:04:05 UTC"),
	}
	for _, st := range states {
		for _, m := range st.Mappings {
			for _, vn := range m.VIPNames {
				expected[vn] = true
				if _, ok := live[vn]; ok {
					rep.MatchedCount++
				} else {
					rep.MissingVIPs = append(rep.MissingVIPs, MissingVIPItem{
						ServiceID: st.ServiceID,
						Hostname:  st.Hostname,
						VIPName:   vn,
						ExtPort:   m.ExtPort,
						IntPort:   m.IntPort,
						Protocol:  m.Protocol,
					})
				}
			}
		}
	}
	for name, v := range live {
		if !expected[name] {
			intIP := ""
			if len(v.MappedIP) > 0 {
				intIP = v.MappedIP[0].Range
			}
			rep.OrphanVIPs = append(rep.OrphanVIPs, OrphanVIPItem{
				Name:    name,
				ExtIP:   v.ExtIP,
				ExtPort: v.ExtPort,
				IntIP:   intIP,
				IntPort: v.MappedPort,
				Proto:   v.Protocol,
			})
		}
	}
	sort.Slice(rep.OrphanVIPs, func(i, j int) bool { return rep.OrphanVIPs[i].Name < rep.OrphanVIPs[j].Name })
	sort.Slice(rep.MissingVIPs, func(i, j int) bool { return rep.MissingVIPs[i].VIPName < rep.MissingVIPs[j].VIPName })
	saveReconcileReport(rep)
	return rep, nil
}

// CleanupOrphanVIP removes one unmanaged idc-* VIP from FortiGate vipgrps and VIP table.
func CleanupOrphanVIP(cfg *Settings, vipName, extIP, actorLabel string) error {
	if !strings.HasPrefix(vipName, "idc-") || strings.HasPrefix(vipName, "idc-ph-") {
		return errors.New("仅允许清理插件托管前缀 idc-* 的孤儿 VIP")
	}
	fc, err := newFortiClient(cfg)
	if err != nil {
		return err
	}
	grps, err := fc.ListVIPGroups()
	if err != nil {
		return err
	}
	for _, g := range grps {
		for _, m := range g.Member {
			if m.Name == vipName {
				if err := fc.RemoveVIPFromGroup(g.Name, extIP, cfg.ExtInterface, cfg.InboundPolicyID, cfg.VIPGrpPrefix, vipName); err != nil {
					return err
				}
			}
		}
	}
	if err := fc.DeleteVIP(vipName); err != nil {
		return err
	}
	host.Audit("nat.orphan.cleanup", "vip", vipName, "清理孤儿 VIP "+vipName, "ok")
	appendAuditLog(actorLabel, "", "", "清理孤儿 VIP", vipName+" ("+extIP+")", "warning")
	return nil
}
