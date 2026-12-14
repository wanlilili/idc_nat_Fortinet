package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

const (
	complianceModeEveryBind       = "every_bind"
	complianceModeFirstPerService = "first_per_service"
	complianceModeOff             = "off"
)

type ComplianceConfig struct {
	Enabled       bool   `json:"enabled"`
	Title         string `json:"title"`
	Content       string `json:"content"`
	CheckboxLabel string `json:"checkbox_label"`
	RequireMode   string `json:"require_mode"` // every_bind | first_per_service | off
	Version       string `json:"version"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

func defaultComplianceConfig() ComplianceConfig {
	c := ComplianceConfig{
		Enabled:       true,
		Title:         "端口映射合规使用承诺书",
		Content:       "严禁利用端口映射从事违法违规网络活动、恶意扫描、网络攻击、钓鱼诈骗、传播违禁信息、私设未备案违法服务或未授权穿透代理。本人承诺所映射服务均符合法律法规及平台安全规范，并依法承担对应网络安全责任。",
		CheckboxLabel: "合规承诺确认",
		RequireMode:   complianceModeEveryBind,
	}
	c.Version = computeComplianceVersion(c)
	return c
}

func computeComplianceVersion(c ComplianceConfig) string {
	sum := sha256.Sum256([]byte(c.Title + "\n" + c.Content + "\n" + c.CheckboxLabel))
	return hex.EncodeToString(sum[:6])
}

func normalizeComplianceConfig(c ComplianceConfig) ComplianceConfig {
	def := defaultComplianceConfig()
	c.Title = cleanComplianceText(c.Title)
	if c.Title == "" {
		c.Title = def.Title
	}
	c.Content = cleanComplianceText(c.Content)
	if c.Content == "" {
		c.Content = def.Content
	}
	c.CheckboxLabel = cleanComplianceText(c.CheckboxLabel)
	if c.CheckboxLabel == "" {
		c.CheckboxLabel = def.CheckboxLabel
	}
	switch strings.TrimSpace(c.RequireMode) {
	case complianceModeEveryBind, complianceModeFirstPerService, complianceModeOff:
		c.RequireMode = strings.TrimSpace(c.RequireMode)
	default:
		c.RequireMode = complianceModeEveryBind
	}
	if !c.Enabled {
		c.RequireMode = complianceModeOff
	} else if c.RequireMode == complianceModeOff {
		c.Enabled = false
	}
	c.Version = computeComplianceVersion(c)
	return c
}

// cleanComplianceText normalizes newlines and surrounding whitespace in custom agreement copy.
func cleanComplianceText(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

func parseComplianceConfigRaw(raw string, ok bool) ComplianceConfig {
	if !ok || raw == "" {
		return defaultComplianceConfig()
	}
	var c ComplianceConfig
	if json.Unmarshal([]byte(raw), &c) != nil {
		return defaultComplianceConfig()
	}
	return normalizeComplianceConfig(c)
}

func loadComplianceConfig() ComplianceConfig {
	raw, ok, err := host.KVGet(kvKeyCompliance)
	if err != nil {
		return defaultComplianceConfig()
	}
	return parseComplianceConfigRaw(raw, ok)
}

func saveComplianceConfig(c ComplianceConfig) error {
	c = normalizeComplianceConfig(c)
	c.UpdatedAt = nowUTC().Format("2006-01-02 15:04:05 UTC")
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return host.KVSet(kvKeyCompliance, string(b))
}

func needsCompliancePrompt(cc ComplianceConfig, st *ServiceNATState) bool {
	if !cc.Enabled || cc.RequireMode == complianceModeOff {
		return false
	}
	if cc.RequireMode == complianceModeFirstPerService && st != nil {
		if st.ComplianceAcceptedAt != "" && st.ComplianceVersion == cc.Version {
			return false
		}
	}
	return true
}

func buildComplianceDescription(cc ComplianceConfig, baseDesc string) string {
	agreement := fmt.Sprintf("%s：%s", cc.Title, cc.Content)
	if strings.TrimSpace(baseDesc) == "" {
		return agreement
	}
	return baseDesc + "\n\n" + agreement
}

func buildComplianceField(cc ComplianceConfig) sdk.FormField {
	return sdk.FormField{
		Key:      "agree_compliance",
		Label:    emptyFallback(strings.TrimSpace(cc.CheckboxLabel), "合规承诺确认"),
		Type:     "select",
		Value:    "",
		Required: true,
		Help:     "请选择同意上述合规使用条款后提交配置",
		Options: []sdk.SelectOption{
			{Value: "", Label: "请选择是否同意并承诺合规使用"},
			{Value: "true", Label: "我已阅读并承诺严格遵守上述合规使用条款"},
		},
	}
}

func complianceModeLabel(cc ComplianceConfig) string {
	if !cc.Enabled || cc.RequireMode == complianceModeOff {
		return "已停用"
	}
	switch cc.RequireMode {
	case complianceModeFirstPerService:
		return "每实例首次配置签署"
	default:
		return "每次新增或修改均需签署"
	}
}
