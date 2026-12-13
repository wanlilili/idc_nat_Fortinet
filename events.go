package main

import (
	"fmt"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

func handleEvent(cfg *Settings, req *sdk.Request) *sdk.Response {
	if req.Event == nil {
		return &sdk.Response{}
	}
	switch req.Event.Name {
	case sdk.EventPluginConfigured:
		clearHealthSnapshot()
		return &sdk.Response{}

	case sdk.EventServiceSuspended:
		if req.Service == nil {
			return &sdk.Response{}
		}
		if err := setServiceSuspended(cfg, req.Service, true); err != nil {
			return &sdk.Response{Error: "suspend nat sync: " + err.Error()}
		}
		return &sdk.Response{}

	case sdk.EventServiceUnsuspended:
		if req.Service == nil {
			return &sdk.Response{}
		}
		if err := setServiceSuspended(cfg, req.Service, false); err != nil {
			return &sdk.Response{Error: "unsuspend nat sync: " + err.Error()}
		}
		return &sdk.Response{}

	case sdk.EventServiceTerminated:
		if req.Service == nil {
			return &sdk.Response{}
		}
		if err := terminateServiceNAT(cfg, req.Service); err != nil {
			return &sdk.Response{Error: "terminate nat cleanup: " + err.Error()}
		}
		return &sdk.Response{}

	case sdk.EventServiceReconfigured:
		if req.Service == nil {
			return &sdk.Response{}
		}
		st, found, err := loadServiceState(req.Service.ID)
		if err != nil || !found {
			return &sdk.Response{}
		}
		oldIP := st.InternalIP
		st.PlanID = req.Service.PlanID
		st.PlanName = req.Service.PlanName
		st.Hostname = req.Service.Hostname
		if newIP, err := SelectInternalIPv4(req.Service, cfg); err == nil {
			st.InternalIP = newIP
		}
		_ = saveServiceState(st)
		if oldIP != "" && st.InternalIP != "" && oldIP != st.InternalIP && len(st.Mappings) > 0 {
			if err := SyncServiceToFortiGate(cfg, req.Service, "system:reconfigure"); err != nil {
				return &sdk.Response{Error: "reconfigure nat sync: " + err.Error()}
			}
		}
		return &sdk.Response{}
	}
	return &sdk.Response{}
}

func setServiceSuspended(cfg *Settings, svc *sdk.Service, suspended bool) error {
	st, found, err := loadServiceState(svc.ID)
	if err != nil || !found {
		return err
	}
	if len(st.Mappings) == 0 {
		st.Suspended = suspended
		return saveServiceState(st)
	}
	fc, err := newFortiClient(cfg)
	if err != nil {
		return err
	}
	statusVal := "enable"
	if suspended {
		statusVal = "disable"
	}
	srcFilter := BuildSrcFilter(st.Whitelist, cfg.RequireWhitelistBeforeOpen)
	for _, m := range st.Mappings {
		for _, vn := range m.VIPNames {
			patch := map[string]any{"status": statusVal}
			if !suspended {
				patch["src-filter"] = srcFilter
			}
			if uErr := fc.UpdateVIP(vn, patch); uErr != nil {
				st.LastSyncOK = false
				st.SyncError = uErr.Error()
				_ = saveServiceState(st)
				return uErr
			}
		}
	}
	st.Suspended = suspended
	st.LastSyncAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
	st.LastSyncOK = true
	st.SyncError = ""
	if err := saveServiceState(st); err != nil {
		return err
	}
	action := "service.unsuspended"
	desc := fmt.Sprintf("恢复开启 %d 条 VIP", len(st.Mappings))
	if suspended {
		action = "service.suspended"
		desc = fmt.Sprintf("停机冻结 %d 条 VIP", len(st.Mappings))
	}
	host.Audit(action, "service", svc.ID, desc, "ok")
	appendAuditLog("system", svc.ID, svc.Hostname, action, desc, "info")
	return nil
}

func terminateServiceNAT(cfg *Settings, svc *sdk.Service) error {
	st, found, err := loadServiceState(svc.ID)
	if err != nil || !found {
		return nil
	}
	if len(st.Mappings) == 0 {
		_ = host.KVDelete(svcKVKey(svc.ID))
		return nil
	}
	fc, err := newFortiClient(cfg)
	if err != nil {
		return err
	}
	pools := loadIPPools(cfg)
	count := len(st.Mappings)
	var errs []string
	for _, m := range st.Mappings {
		extIntf, prefix, policyID := cfg.ExtInterface, cfg.VIPGrpPrefix, cfg.InboundPolicyID
		for _, p := range pools {
			if p.IP == m.ExtIP {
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
		_ = withPoolLock(m.ExtIP, func() error {
			for _, vn := range m.VIPNames {
				if rErr := fc.RemoveVIPFromGroup(m.VIPGroup, m.ExtIP, extIntf, policyID, prefix, vn); rErr != nil {
					errs = append(errs, rErr.Error())
				}
				if dErr := fc.DeleteVIP(vn); dErr != nil {
					errs = append(errs, dErr.Error())
				}
			}
			_ = host.KVDelete(portKVKey(m.ExtIP, m.ExtPort))
			return nil
		})
	}
	if len(errs) > 0 {
		st.SyncError = strings.Join(errs, "; ")
		_ = saveServiceState(st)
		return fmt.Errorf("%s", st.SyncError)
	}
	_ = host.KVDelete(svcKVKey(svc.ID))
	desc := fmt.Sprintf("服务销户自动回收 %d 个公网端口及全部 VIP", count)
	host.Audit("nat.service.terminated", "service", svc.ID, desc, "ok")
	appendAuditLog("system", svc.ID, svc.Hostname, "销户清理", desc, "warning")
	return nil
}
