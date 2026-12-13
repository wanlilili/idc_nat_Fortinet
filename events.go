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

	case sdk.EventServiceProvisioned:
		if req.Service == nil {
			return &sdk.Response{}
		}
		if _, err := EnsureServiceSlots(cfg, req.Service, "system:provisioned"); err != nil {
			return &sdk.Response{Error: "provision slots: " + err.Error()}
		}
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
		if err != nil {
			return &sdk.Response{Error: "reconfigure load state: " + err.Error()}
		}
		oldIP := ""
		if found {
			oldIP = st.InternalIP
		}
		// Automatically top up random external slots if the plan upgrade increased PortQuota (e.g. 5 -> 10).
		if _, err := EnsureServiceSlots(cfg, req.Service, "system:reconfigure"); err != nil {
			return &sdk.Response{Error: "reconfigure top-up slots: " + err.Error()}
		}
		st, found, _ = loadServiceState(req.Service.ID)
		if !found {
			return &sdk.Response{}
		}
		st.PlanID = req.Service.PlanID
		st.PlanName = req.Service.PlanName
		st.Hostname = req.Service.Hostname
		if newIP, err := SelectInternalIPv4(req.Service, cfg); err == nil {
			st.InternalIP = newIP
		}
		_ = saveServiceState(st)
		if oldIP != "" && st.InternalIP != "" && oldIP != st.InternalIP && st.MappedCount() > 0 {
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
	if st.MappedCount() == 0 {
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
	count := 0
	for _, s := range st.Slots {
		if !s.Mapped {
			continue
		}
		for _, vn := range s.VIPNames {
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
		count++
	}
	st.Suspended = suspended
	st.LastSyncAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
	st.LastSyncOK = true
	st.SyncError = ""
	if err := saveServiceState(st); err != nil {
		return err
	}
	action := "service.unsuspended"
	desc := fmt.Sprintf("恢复开启 %d 条 VIP 规则", count)
	if suspended {
		action = "service.suspended"
		desc = fmt.Sprintf("停机冻结 %d 条 VIP 规则", count)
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
	if len(st.Slots) == 0 {
		_ = host.KVDelete(svcKVKey(svc.ID))
		return nil
	}
	var fc *FortiClient
	if st.MappedCount() > 0 {
		fc, err = newFortiClient(cfg)
		if err != nil {
			return err
		}
	}
	pools := loadIPPools(cfg)
	totalSlots := len(st.Slots)
	mappedSlots := st.MappedCount()
	var errs []string
	for _, s := range st.Slots {
		extIntf, prefix, policyID := poolMetaForIP(pools, cfg, s.ExtIP)
		_ = withPoolLock(s.ExtIP, func() error {
			if s.Mapped && fc != nil {
				for _, vn := range s.VIPNames {
					if rErr := fc.RemoveVIPFromGroup(s.VIPGroup, s.ExtIP, extIntf, policyID, prefix, vn); rErr != nil {
						errs = append(errs, rErr.Error())
					}
					if dErr := fc.DeleteVIP(vn); dErr != nil {
						errs = append(errs, dErr.Error())
					}
				}
			}
			_ = host.KVDelete(portKVKey(s.ExtIP, s.ExtPort))
			return nil
		})
	}
	if len(errs) > 0 {
		st.SyncError = strings.Join(errs, "; ")
		_ = saveServiceState(st)
		return fmt.Errorf("%s", st.SyncError)
	}
	_ = host.KVDelete(svcKVKey(svc.ID))
	desc := fmt.Sprintf("服务销户自动回收 %d 个固定外部端口槽位（清理 %d 条激活 VIP）", totalSlots, mappedSlots)
	host.Audit("nat.service.terminated", "service", svc.ID, desc, "ok")
	appendAuditLog("system", svc.ID, svc.Hostname, "销户清理", desc, "warning")
	return nil
}
