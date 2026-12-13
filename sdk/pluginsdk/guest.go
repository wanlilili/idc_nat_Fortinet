//go:build wasip1

package pluginsdk

import (
	"encoding/json"
	"errors"
	"runtime"
	"unsafe"
)

// Handler answers one request. Register it with Serve from an init function.
type Handler func(*Request) *Response

var handler Handler

// Serve registers the plugin's handler. Call it from init(); main stays empty:
//
//	func init() { pluginsdk.Serve(handle) }
//	func main() {}
func Serve(h Handler) { handler = h }

// The host writes the request into a buffer it asks for, then calls handle.
// Both buffers are package-level so the collector cannot free them while the
// host still holds the address.
var inbuf, outbuf []byte

//go:wasmexport plugin_alloc
func pluginAlloc(size uint32) uint32 {
	inbuf = make([]byte, size)
	if size == 0 {
		return 0
	}
	return uint32(uintptr(unsafe.Pointer(&inbuf[0])))
}

//go:wasmexport plugin_handle
func pluginHandle(ptr, size uint32) uint64 {
	var resp *Response
	var req Request
	if err := json.Unmarshal(inbuf[:size], &req); err != nil {
		resp = &Response{Error: "bad request: " + err.Error()}
	} else if handler == nil {
		resp = &Response{Error: "plugin registered no handler"}
	} else {
		resp = safeHandle(&req)
	}
	outbuf, _ = json.Marshal(resp)
	if len(outbuf) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&outbuf[0])))<<32 | uint64(len(outbuf))
}

func safeHandle(req *Request) (resp *Response) {
	defer func() {
		if r := recover(); r != nil {
			resp = &Response{Error: "plugin panicked"}
		}
	}()
	resp = handler(req)
	if resp == nil {
		resp = &Response{}
	}
	return resp
}

//go:wasmimport idc call
func hostCall(ptr, size uint32) uint32

// The host reads the call while hostCall runs, so in must stay reachable
// until then; runtime.KeepAlive after the call guarantees that.

//go:wasmimport idc result
func hostResult(ptr uint32)

// Call performs one host operation. Prefer the typed helpers below.
func Call(c *HostCall) (*HostReply, error) {
	in, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	n := hostCall(uint32(uintptr(unsafe.Pointer(&in[0]))), uint32(len(in)))
	runtime.KeepAlive(in)
	out := make([]byte, n)
	if n > 0 {
		hostResult(uint32(uintptr(unsafe.Pointer(&out[0]))))
	}
	runtime.KeepAlive(out)
	var r HostReply
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, errors.New("host reply: " + err.Error())
	}
	if r.Error != "" {
		return &r, errors.New(r.Error)
	}
	return &r, nil
}

// HTTP sends a request through the host, to a host the manifest allows.
func HTTP(c HostCall) (*HostReply, error) {
	c.Op = OpHTTP
	return Call(&c)
}

// KVGet reads the plugin's own store; found is false when the key is unset.
func KVGet(key string) (value string, found bool, err error) {
	r, err := Call(&HostCall{Op: OpKVGet, Key: key})
	if err != nil {
		return "", false, err
	}
	return r.Value, r.Found, nil
}

func KVSet(key, value string) error {
	_, err := Call(&HostCall{Op: OpKVSet, Key: key, Value: value})
	return err
}

func KVDelete(key string) error {
	_, err := Call(&HostCall{Op: OpKVDelete, Key: key})
	return err
}

// KVList returns the keys starting with prefix, sorted.
func KVList(prefix string) ([]string, error) {
	r, err := Call(&HostCall{Op: OpKVList, Key: prefix})
	if err != nil {
		return nil, err
	}
	return r.Keys, nil
}

func GetService(id string) (*Service, error) {
	r, err := Call(&HostCall{Op: OpServiceGet, ID: id})
	if err != nil {
		return nil, err
	}
	return r.Service, nil
}

// ListServices pages through services; status "" means every one not terminated.
func ListServices(status, query string, limit, offset int) ([]Service, int, error) {
	r, err := Call(&HostCall{Op: OpServicesList, Status: status, Query: query, Limit: limit, Offset: offset})
	if err != nil {
		return nil, 0, err
	}
	return r.Services, r.Total, nil
}

func ListNodes() ([]Node, error) {
	r, err := Call(&HostCall{Op: OpNodesList})
	if err != nil {
		return nil, err
	}
	return r.Nodes, nil
}

// TCPProbe tries to connect to each target count times, timeoutMS each, and
// says how many attempts were answered. Only addresses of the system's own
// live servers may be probed; any other target comes back with Error set.
func TCPProbe(targets []ProbeTarget, count, timeoutMS int) ([]ProbeResult, error) {
	r, err := Call(&HostCall{Op: OpTCPProbe, Probes: targets, Count: count, TimeoutMS: timeoutMS})
	if err != nil {
		return nil, err
	}
	return r.Probes, nil
}

// Log writes to the system log, tagged with the plugin. Level: info, warn, error.
func Log(level, message string) {
	_, _ = Call(&HostCall{Op: OpLog, Level: level, Message: message})
}

// ---- P0 platform helpers --------------------------------------------------

// KVGetV2 reads a key with its version and expiry. version is 0 when unset.
func KVGetV2(key string) (value string, found bool, version int64, expiresAt string, err error) {
	r, err := Call(&HostCall{Op: OpKVGet, Key: key})
	if err != nil {
		return "", false, 0, "", err
	}
	return r.Value, r.Found, r.Version, r.ExpiresAt, nil
}

// KVSetTTL writes a key that expires after ttlSec seconds (0 = no expiry).
func KVSetTTL(key, value string, ttlSec int) error {
	_, err := Call(&HostCall{Op: OpKVSet, Key: key, Value: value, TTLSec: ttlSec})
	return err
}

// KVCAS writes value only when the key's current version equals expectedVersion
// (0 = create only if the key does not exist). On a mismatch it returns
// conflict=true with the current version, and writes nothing.
func KVCAS(key, value string, expectedVersion int64, ttlSec int) (ok bool, conflict bool, currentVersion int64, err error) {
	r, err := Call(&HostCall{Op: OpKVCAS, Key: key, Value: value, ExpectedVersion: expectedVersion, TTLSec: ttlSec})
	if err != nil {
		return false, false, 0, err
	}
	return !r.Conflict, r.Conflict, r.Version, nil
}

// KVBatchGet reads up to 100 keys at once; missing keys are absent from the map.
func KVBatchGet(keys []string) (map[string]string, error) {
	r, err := Call(&HostCall{Op: OpKVBatchGet, Keys: keys})
	if err != nil {
		return nil, err
	}
	return r.Values, nil
}

// KVListPage returns one page of keys starting with prefix. Pass the returned
// nextCursor back to continue; hasMore is false on the last page.
func KVListPage(prefix, cursor string, limit int) (keys []string, nextCursor string, hasMore bool, err error) {
	r, err := Call(&HostCall{Op: OpKVList, Key: prefix, Cursor: cursor, Limit: limit})
	if err != nil {
		return nil, "", false, err
	}
	return r.Keys, r.NextCursor, r.HasMore, nil
}

// LockAcquire takes a named lease for ttlSec (1–300). acquired is false when
// another holder owns it. The returned ownerToken and fenceToken are needed to
// renew or release, and the fence token orders competing holders.
func LockAcquire(lockKey string, ttlSec int) (acquired bool, ownerToken string, fenceToken int64, err error) {
	r, err := Call(&HostCall{Op: OpLockAcquire, Key: lockKey, TTLSec: ttlSec})
	if err != nil {
		return false, "", 0, err
	}
	return r.Acquired, r.OwnerToken, r.FenceToken, nil
}

// LockRelease drops a lease the caller holds. It reports whether it was released.
func LockRelease(lockKey, ownerToken string) (bool, error) {
	r, err := Call(&HostCall{Op: OpLockRelease, Key: lockKey, OwnerToken: ownerToken})
	if err != nil {
		return false, err
	}
	return r.Acquired, nil
}

// LockRenew extends a lease the caller holds by ttlSec more seconds.
func LockRenew(lockKey, ownerToken string, ttlSec int) (bool, error) {
	r, err := Call(&HostCall{Op: OpLockRenew, Key: lockKey, OwnerToken: ownerToken, TTLSec: ttlSec})
	if err != nil {
		return false, err
	}
	return r.Acquired, nil
}

// AuditWrite records a structured audit entry from a background path (job,
// event, webhook) where there is no foreground action to carry it.
func AuditWrite(action, targetType, targetID, detail, result string) error {
	_, err := Call(&HostCall{Op: OpAuditWrite, Audit: &AuditEntry{
		Action: action, TargetType: targetType, TargetID: targetID, Detail: detail, Result: result,
	}})
	return err
}

// ---- P1 async jobs, schedules, catalog and metadata helpers ---------------

// JobEnqueue queues a background job and returns its id. payload is a JSON
// object (<=64KiB); serviceID is optional but, when set, must be the caller's
// own. idempotencyKey (optional) dedups: a repeat returns the existing job id.
// maxAttempts 1–5, timeoutSec 10–120; a long task returns RequeueAfter to run
// as a multi-stage state machine instead of one long wake.
func JobEnqueue(kind string, payload map[string]any, serviceID, idempotencyKey string, runAfterSec, maxAttempts, timeoutSec int) (string, error) {
	r, err := Call(&HostCall{Op: OpJobEnqueue, Kind: kind, Payload: payload, ServiceID: serviceID,
		IdempotencyKey: idempotencyKey, RunAfterSec: runAfterSec, MaxAttempts: maxAttempts, TimeoutSec: timeoutSec})
	if err != nil {
		return "", err
	}
	if r.Job != nil {
		return r.Job.ID, nil
	}
	return "", nil
}

// JobGet reads one job the caller may see (own actor or own service).
func JobGet(id string) (*Job, error) {
	r, err := Call(&HostCall{Op: OpJobGet, JobID: id})
	if err != nil {
		return nil, err
	}
	return r.Job, nil
}

// JobList pages the caller's jobs; status "" means every status.
func JobList(status string, limit, offset int) ([]Job, int, error) {
	r, err := Call(&HostCall{Op: OpJobList, Status: status, Limit: limit, Offset: offset})
	if err != nil {
		return nil, 0, err
	}
	return r.Jobs, r.Total, nil
}

// JobProgress updates the CURRENT job (only valid inside Kind == "job"):
// percent 0–100, a stage label, and one incremental log line.
func JobProgress(percent int, stage, logLine string) error {
	_, err := Call(&HostCall{Op: OpJobProgress, Progress: percent, Stage: stage, LogLine: logLine})
	return err
}

// JobCancel cancels one of the caller's own unfinished jobs.
func JobCancel(id string) (bool, error) {
	r, err := Call(&HostCall{Op: OpJobCancel, JobID: id})
	if err != nil {
		return false, err
	}
	return r.Acquired, nil
}

// ScheduleUpsert creates or updates a cron schedule. cron is a standard 5-field
// expression (minimum interval 1 minute), timezone an IANA name. A customer's
// schedule must bind serviceID to one of their own servers.
func ScheduleUpsert(key, cron, timezone, serviceID string, payload map[string]any, enabled bool) (*Schedule, error) {
	r, err := Call(&HostCall{Op: OpScheduleUpsert, ScheduleKey: key, CronExpr: cron, Timezone: timezone,
		ServiceID: serviceID, Payload: payload, Enabled: &enabled})
	if err != nil {
		return nil, err
	}
	return r.Schedule, nil
}

// ScheduleDelete removes a schedule by key; reports whether it existed.
func ScheduleDelete(key string) (bool, error) {
	r, err := Call(&HostCall{Op: OpScheduleDelete, ScheduleKey: key})
	if err != nil {
		return false, err
	}
	return r.Acquired, nil
}

// ScheduleList pages the plugin's schedules.
func ScheduleList(limit, offset int) ([]Schedule, error) {
	r, err := Call(&HostCall{Op: OpScheduleList, Limit: limit, Offset: offset})
	if err != nil {
		return nil, err
	}
	return r.Schedules, nil
}

// PlansList returns the catalog plans visible to the caller (active, non-internal).
func PlansList() ([]Plan, error) {
	r, err := Call(&HostCall{Op: OpPlansList})
	if err != nil {
		return nil, err
	}
	return r.Plans, nil
}

// PlanGet returns one visible plan.
func PlanGet(id string) (*Plan, error) {
	r, err := Call(&HostCall{Op: OpPlanGet, ID: id})
	if err != nil {
		return nil, err
	}
	return r.Plan, nil
}

// TemplatesList returns the visible OS/app templates.
func TemplatesList() ([]Template, error) {
	r, err := Call(&HostCall{Op: OpTemplatesList})
	if err != nil {
		return nil, err
	}
	return r.Templates, nil
}

// OrdersList pages the caller's OWN orders; status "" means every status.
func OrdersList(status string, limit, offset int) ([]Order, int, error) {
	r, err := Call(&HostCall{Op: OpOrdersList, Status: status, Limit: limit, Offset: offset})
	if err != nil {
		return nil, 0, err
	}
	return r.Orders, r.Total, nil
}

// OrderGet returns one of the caller's OWN orders.
func OrderGet(id string) (*Order, error) {
	r, err := Call(&HostCall{Op: OpOrderGet, ID: id})
	if err != nil {
		return nil, err
	}
	return r.Order, nil
}

// UserGet returns the caller's OWN basic profile (no ID numbers).
func UserGet() (*UserProfile, error) {
	r, err := Call(&HostCall{Op: OpUserGet})
	if err != nil {
		return nil, err
	}
	return r.User, nil
}

// ServiceMetadataGet reads this plugin's own metadata namespace on a service.
func ServiceMetadataGet(serviceID string) (map[string]any, error) {
	r, err := Call(&HostCall{Op: OpServiceMetadataGet, ServiceID: serviceID})
	if err != nil {
		return nil, err
	}
	return r.Metadata, nil
}

// ServiceMetadataSet replaces this plugin's own metadata namespace on a service
// (<=32KiB). Requires services.meta.write (L3); the service must be the caller's own.
func ServiceMetadataSet(serviceID string, metadata map[string]any) error {
	_, err := Call(&HostCall{Op: OpServiceMetadataSet, ServiceID: serviceID, Metadata: metadata})
	return err
}
