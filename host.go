package main

import (
	"time"

	sdk "github.com/wanlilili/idc_nat_Fortinet/sdk/pluginsdk"
)

// Host abstracts all billing host capabilities so core plugin logic can be
// tested natively with fakes while compiled cleanly to WASI reactor wasm.
type Host interface {
	HTTP(method, rawURL string, headers map[string]string, body, caPEM string, timeoutMS int) (status int, respBody string, err error)
	KVGet(key string) (string, bool, error)
	KVSet(key, value string) error
	KVDelete(key string) error
	KVList(prefix string) ([]string, error)
	KVBatchGet(keys []string) (map[string]string, error)
	LockAcquire(key string, ttlSec int) (acquired bool, ownerToken string, err error)
	LockRelease(key, ownerToken string) error
	Service(id string) (*sdk.Service, error)
	Services(query string, limit, offset int) ([]sdk.Service, int, error)
	Nodes() ([]sdk.Node, error)
	Plans() ([]sdk.Plan, error)
	Audit(action, targetType, targetID, detail, result string)
	Log(level, msg string)
	NotifySend(targetUserID, channel, title, body string) error
}

var host Host

var nowUTC = func() time.Time {
	return time.Now().UTC()
}
