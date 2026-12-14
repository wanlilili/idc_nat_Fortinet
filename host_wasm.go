//go:build wasip1

package main

import (
	"errors"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

func init() {
	host = wasmHost{}
	sdk.Serve(handle)
}

func main() {}

type wasmHost struct{}

func (wasmHost) HTTP(method, rawURL string, headers map[string]string, body, caPEM string, timeoutMS int) (int, string, error) {
	if timeoutMS <= 0 {
		timeoutMS = 12000
	}
	r, err := sdk.HTTP(sdk.HostCall{
		Method:    method,
		URL:       rawURL,
		Headers:   headers,
		Body:      body,
		CAPEM:     caPEM,
		TimeoutMS: timeoutMS,
	})
	if err != nil {
		return 0, "", err
	}
	return r.Status, r.Body, nil
}

func (wasmHost) KVGet(key string) (string, bool, error) { return sdk.KVGet(key) }
func (wasmHost) KVSet(key, value string) error          { return sdk.KVSet(key, value) }
func (wasmHost) KVDelete(key string) error              { return sdk.KVDelete(key) }

func (wasmHost) KVList(prefix string) ([]string, error) {
	var all []string
	cursor := ""
	for {
		keys, next, more, err := sdk.KVListPage(prefix, cursor, 1000)
		if err != nil {
			return nil, err
		}
		all = append(all, keys...)
		if !more || next == "" {
			break
		}
		cursor = next
	}
	return all, nil
}

func (wasmHost) KVBatchGet(keys []string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	for start := 0; start < len(keys); start += 100 {
		end := start + 100
		if end > len(keys) {
			end = len(keys)
		}
		part, err := sdk.KVBatchGet(keys[start:end])
		if err != nil {
			return nil, err
		}
		for k, v := range part {
			out[k] = v
		}
	}
	return out, nil
}

func (wasmHost) LockAcquire(key string, ttlSec int) (bool, string, error) {
	acq, tok, _, err := sdk.LockAcquire(key, ttlSec)
	return acq, tok, err
}

func (wasmHost) LockRelease(key, ownerToken string) error {
	_, err := sdk.LockRelease(key, ownerToken)
	return err
}

func (wasmHost) Service(id string) (*sdk.Service, error) {
	s, err := sdk.GetService(id)
	if err == nil && s == nil {
		return nil, errors.New("no such service")
	}
	return s, err
}

func (wasmHost) Services(query string, limit, offset int) ([]sdk.Service, int, error) {
	return sdk.ListServices("", query, limit, offset)
}

func (wasmHost) Nodes() ([]sdk.Node, error) { return sdk.ListNodes() }
func (wasmHost) Plans() ([]sdk.Plan, error) { return sdk.PlansList() }

func (wasmHost) Audit(action, targetType, targetID, detail, result string) {
	_ = sdk.AuditWrite(action, targetType, targetID, detail, result)
}

func (wasmHost) Log(level, msg string) { sdk.Log(level, msg) }

func (wasmHost) NotifySend(targetUserID, channel, title, body string) error {
	_, err := sdk.Call(&sdk.HostCall{
		Op:          sdk.OpNotifySend,
		Target:      targetUserID,
		Channel:     channel,
		NotifyTitle: title,
		NotifyBody:  body,
	})
	return err
}
