package main

import (
	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

func handle(req *sdk.Request) *sdk.Response {
	if req == nil {
		return &sdk.Response{Error: "nil request"}
	}
	cfg, err := parseSettings(req.Config)
	if err != nil {
		switch req.Kind {
		case sdk.KindClientPanel:
			return &sdk.Response{
				Blocks: []sdk.Block{{
					Type:  "callout",
					Tone:  "warning",
					Title: "服务配置待完善",
					Text:  "请联系管理员核对插件参数配置：" + err.Error(),
				}},
			}
		case sdk.KindAdminPage, sdk.KindAdminServicePanel:
			return &sdk.Response{
				Blocks: []sdk.Block{{
					Type:  "callout",
					Tone:  "danger",
					Title: "插件配置参数异常",
					Text:  "请前往插件设置修正以下参数：" + err.Error(),
				}},
			}
		default:
			return &sdk.Response{Error: "invalid config: " + err.Error()}
		}
	}
	cfg = effectiveSettingsWithDefaultQuota(cfg)

	switch req.Kind {
	case sdk.KindClientPanel:
		return handleClientPanel(cfg, req)
	case sdk.KindAdminPage:
		return handleAdminPage(cfg, req)
	case sdk.KindAdminServicePanel:
		return handleAdminServicePanel(cfg, req)
	case sdk.KindEvent:
		return handleEvent(cfg, req)
	}
	return &sdk.Response{}
}
