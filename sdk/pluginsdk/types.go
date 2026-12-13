package pluginsdk

// ---- manifest -------------------------------------------------------------

// Manifest is plugin.json at the root of the uploaded zip.
type Manifest struct {
	ID          string `json:"id"` // ^[a-z][a-z0-9_]{1,39}$, stable across versions
	Name        string `json:"name"`
	Version     string `json:"version"` // semver, compared on upgrade
	Author      string `json:"author,omitempty"`
	Description string `json:"description,omitempty"`
	ABI         int    `json:"abi"`
	// Entry is the wasm file inside the zip; "plugin.wasm" when empty.
	Entry string `json:"entry,omitempty"`

	// Permissions the plugin asks for; the operator sees them before enabling.
	// One of PermHTTP, PermKV, PermServicesRead, PermNodesRead.
	Permissions []string `json:"permissions,omitempty"`
	// HTTPHosts are where PermHTTP may connect: "host", "host:port",
	// "*.example.com", "$nodes" / "$nodes:8765" (the hosts of the system's
	// own nodes), "$config" (hosts named in this plugin's url / textarea
	// settings). Anything else is refused by the host, whatever the plugin asks.
	HTTPHosts []string `json:"http_hosts,omitempty"`

	Config []ConfigField `json:"config,omitempty"`

	// Surfaces the plugin draws. Nil means it has none.
	AdminPage   *Surface `json:"admin_page,omitempty"`
	ClientPanel *Surface `json:"client_panel,omitempty"`
	// Events it wants: EventServiceSuspended, EventServiceUnsuspended, EventServiceTerminated.
	Events []string `json:"events,omitempty"`

	// ClientPage is an independent customer navigation page (a game-server
	// centre, app store or cloud-save vault). The manifest only SUGGESTS the
	// sidebar placement; the operator may override visibility, group and order.
	ClientPage *ClientPageSurface `json:"client_page,omitempty"`
	// AdminServicePanel draws a card on the back-office server detail page.
	AdminServicePanel *Surface `json:"admin_service_panel,omitempty"`
	// APIEndpoints declares machine-readable JSON endpoints (plugin_api).
	APIEndpoints []APIEndpointSpec `json:"api_endpoints,omitempty"`
	// Webhooks declares inbound external callback hooks.
	Webhooks []WebhookSpec `json:"webhooks,omitempty"`
	// P2 checkout_hook + data-plane auth surfaces.
	CheckoutHook *CheckoutHookSpec `json:"checkout_hook,omitempty"`
	StreamAuth   bool              `json:"stream_auth,omitempty"`
	FileAuth     bool              `json:"file_auth,omitempty"`
}

// Surface is a place in the UI a plugin draws into.
type Surface struct {
	Title string `json:"title"`
	// Icon is one of the console's icon names; empty is a generic puzzle piece.
	Icon string `json:"icon,omitempty"`
}

const (
	PermHTTP         = "http"
	PermKV           = "kv"
	PermServicesRead = "services.read"
	PermNodesRead    = "nodes.read"
	// PermTCPProbe lets a plugin test whether a TCP port answers, and only
	// on an address the system has given to one of its own live servers.
	PermTCPProbe = "tcp.probe"
)

// The extended permission vocabulary. These are the platform's approval
// contract: a manifest may declare them and the operator approves the blast
// radius (see permRisk). The host wires each permission's ops in its own
// milestone — declaring a permission whose ops have not landed yet simply
// means the plugin cannot call them, not that it silently gains the capability.
const (
	PermBlobs       = "blobs"        // L1: own-namespace object storage (P2)
	PermCatalogRead = "catalog.read" // L1: plans / templates (P1)
	PermOrdersRead  = "orders.read"  // L1: own orders (P1)
	PermUsersRead   = "users.read"   // L1: own profile (P1)
	PermUDPProbe    = "udp.probe"    // L2: UDP reachability (P2)
	PermJobs        = "jobs"         // L2: async background jobs (P1)
	PermSchedules   = "schedules"    // L2: cron schedules (P1)
	PermNotifySend  = "notify.send"  // L2: outbound notifications (P2)
	PermWebhook     = "webhook"      // L2: inbound external callbacks (P1)
	PermStream      = "stream"       // L2: long-lived data-plane proxy (P2)

	PermServicesPower     = "services.power"      // L3 (P2)
	PermServicesBackup    = "services.backup"     // L3 (P2)
	PermServicesSnapshot  = "services.snapshot"   // L3 (P3)
	PermServicesNetwork   = "services.network"    // L3 (P2)
	PermServicesReinstall = "services.reinstall"  // L3 (P2)
	PermServicesProvision = "services.provision"  // L3 (P3)
	PermServicesMetaWrite = "services.meta.write" // L3: own-namespace service metadata (P1)
	PermOrdersCreate      = "orders.create"       // L3 (P2)
	PermBillingCharge     = "billing.charge"      // L3 (P2)
	PermAgentExec         = "agent.exec"          // L3: named host-agent actions (P3)
	PermGuestExec         = "guest.exec"          // L3: in-guest command exec (P3)
	PermGuestFiles        = "guest.files"         // L3: in-guest file access (P3)
	PermAIChat            = "ai.chat"             // L2: invoke billing AI using Triage config
)

const (
	EventServiceSuspended   = "service.suspended"
	EventServiceUnsuspended = "service.unsuspended"
	EventServiceTerminated  = "service.terminated"
	// P1 lifecycle events delivered through the plugin_events outbox.
	EventServiceCreated      = "service.created"
	EventServiceProvisioned  = "service.provisioned"
	EventServiceReinstalled  = "service.reinstalled"
	EventServiceReconfigured = "service.reconfigured"
	EventServiceMigrated     = "service.migrated"
	EventServiceRenewed      = "service.renewed"
	EventJobCompleted        = "job.completed"
	EventJobFailed           = "job.failed"
	EventScheduleTriggered   = "schedule.triggered"
	EventPluginEnabled       = "plugin.enabled"
	EventPluginUpgraded      = "plugin.upgraded"
	EventPluginConfigured    = "plugin.configured"
	// EventTick is delivered about every 15 seconds, with no Service, for a
	// plugin that has to watch something on its own (a monitor). It shares
	// the event worker, so a tick that runs long delays the next one rather
	// than overlapping it.
	EventTick = "tick"
)

// ConfigField is one setting on the plugin's configuration form.
type ConfigField struct {
	Key   string `json:"key"` // ^[a-z][a-z0-9_]{0,39}$
	Label string `json:"label"`
	// Type: text, textarea, url, secret, select, multiselect, bool, number.
	// A secret is encrypted at rest and never shown again after saving.
	// A multiselect holds the chosen values joined by commas.
	Type     string         `json:"type"`
	Default  string         `json:"default,omitempty"`
	Help     string         `json:"help,omitempty"`
	Required bool           `json:"required,omitempty"`
	Options  []SelectOption `json:"options,omitempty"`
	// Source names where a select / multiselect takes its options from, so a
	// plugin picks the system's own nodes or plans instead of asking the
	// operator to retype their names: SourceNodes or SourcePlans. The host
	// fills Options when it sends the form, and refuses a value that is not
	// one of them. Options in the manifest are ignored when Source is set.
	Source string `json:"source,omitempty"`
}

// Where a sourced config field takes its options from. The value saved is the
// entity's id, so a rename does not silently change what was configured.
const (
	SourceNodes = "nodes"
	SourcePlans = "plans"
	// P1 catalog sources for the operator config form.
	SourceTemplates  = "templates"
	SourcePlanGroups = "plan_groups"
	SourceLocations  = "locations"
	SourceStorages   = "storages"
)

type SelectOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Icon  string `json:"icon,omitempty"`
}

// ---- request / response ---------------------------------------------------

// Request kinds.
const (
	KindAdminPage   = "admin_page"   // draw the back-office page; Action set when a button was pressed
	KindClientPanel = "client_panel" // draw the card on a customer's server page; Action set likewise
	KindEvent       = "event"        // something happened to a service
	// P1 request kinds.
	KindJob               = "job"                 // an async background job woke up
	KindAPI               = "api"                 // a machine-readable plugin_api call
	KindWebhook           = "webhook"             // an inbound external callback
	KindClientPage        = "client_page"         // the independent customer page
	KindAdminServicePanel = "admin_service_panel" // back-office server detail card
)

// Request is what the host sends to plugin_handle.
type Request struct {
	Kind   string            `json:"kind"`
	Config map[string]string `json:"config"`
	// Action and Input are set when the user pressed a button or submitted a
	// form the plugin drew. Input holds the form's fields and the button's
	// own values; treat all of it as untrusted.
	Action string            `json:"action,omitempty"`
	Input  map[string]string `json:"input,omitempty"`
	// Service is the server the client panel or event is about. The host has
	// already checked the customer owns it.
	Service *Service `json:"service,omitempty"`
	Event   *Event   `json:"event,omitempty"`
	Actor   Actor    `json:"actor"`
	Lang    string   `json:"lang"` // "zh" or "en"
	// Endpoint names the api / webhook hook being called (Kind api / webhook).
	Endpoint string `json:"endpoint,omitempty"`
	// Job is set when Kind == "job"; Webhook when Kind == "webhook".
	Job     *JobContext     `json:"job,omitempty"`
	Webhook *WebhookContext `json:"webhook,omitempty"`
}

type Actor struct {
	Type  string `json:"type"` // "customer", "staff" or "system"
	ID    string `json:"id,omitempty"`
	Email string `json:"email,omitempty"`
}

type Event struct {
	Name string `json:"name"`
	From string `json:"from,omitempty"` // previous status
	// Payload carries event-specific data from the outbox (e.g. provisioned
	// vmid, reconfigured before/after, job.completed result).
	Payload map[string]any `json:"payload,omitempty"`
}

// Response is what plugin_handle returns.
type Response struct {
	Blocks []Block `json:"blocks,omitempty"`
	// Notice is shown once after an action, as a toast.
	Notice *Notice `json:"notice,omitempty"`
	// Audit, when set, is recorded in the system audit log with the actor and
	// target; actions that change something should say what they did.
	Audit string `json:"audit,omitempty"`
	// Error refuses the request. It is an INTERNAL diagnostic: the host logs
	// it for operators and shows the user a generic refusal, never this text.
	Error string `json:"error,omitempty"`
	// UserError is the one refusal message a plugin may put in front of the
	// person who clicked: plain text, capped at 300 characters, sanitised by
	// the host. Set it instead of Error when the user should read the reason.
	UserError string `json:"user_error,omitempty"`
	// Redirect sends the user to a console-relative path after the action
	// (e.g. "/client/services?open=<id>"). The host accepts only safe internal
	// links; an absolute or off-site URL is dropped.
	Redirect string `json:"redirect,omitempty"`
	// Hidden: for a client panel, draw nothing on this server (not applicable).
	Hidden bool `json:"hidden,omitempty"`
	// Data carries a machine-readable payload beside the declarative UI, for
	// API consumers that must not parse display blocks: a label is prose, and
	// a field disappears whenever a rendering gate hides it (one exit, whole
	// machine mode, a node with no presets). Optional both ways — a plugin that
	// never sets it keeps the UI-only contract, and a host that predates it
	// ignores the key.
	Data map[string]any `json:"data,omitempty"`
	// StatusCode controls the HTTP status for Kind == "api" (200/201/400/404/409).
	StatusCode int `json:"status_code,omitempty"`
	// RequeueAfter, for Kind == "job", asks the host to wake the job again after
	// this many seconds so a long task can run as a multi-stage state machine.
	RequeueAfter int `json:"requeue_after_sec,omitempty"`
	// JobResult is the machine-readable result a job stores on completion.
	JobResult map[string]any `json:"job_result,omitempty"`
	// P2 data-plane directives: the host proxies bytes, never the WASM.
	StreamTarget *StreamTarget      `json:"stream_target,omitempty"`
	FileTarget   *FileTarget        `json:"file_target,omitempty"`
	Download     *DownloadDirective `json:"download,omitempty"`
}

type Notice struct {
	Tone string `json:"tone"` // success, info, warning, danger
	Text string `json:"text"`
}

// Block is one piece of declarative UI. The console renders it with its own
// components; a plugin never ships HTML or script into the page.
type Block struct {
	// Type: heading, text, callout, kv, table, form, actions, stats.
	Type  string `json:"type"`
	Text  string `json:"text,omitempty"`
	Tone  string `json:"tone,omitempty"` // callout / badge colour: info, success, warning, danger, neutral
	Title string `json:"title,omitempty"`

	Items   []KV     `json:"items,omitempty"`   // kv, stats
	Columns []string `json:"columns,omitempty"` // table
	Rows    []Row    `json:"rows,omitempty"`    // table

	Fields  []FormField `json:"fields,omitempty"`  // form
	Submit  *Button     `json:"submit,omitempty"`  // form
	Buttons []Button    `json:"buttons,omitempty"` // actions

	// progress: an async job progress card. Title/Tone above are reused; the
	// console polls the job and fires OnCompleteAction when it finishes.
	JobID            string         `json:"job_id,omitempty"`
	Stage            string         `json:"stage,omitempty"`
	Percent          int            `json:"percent,omitempty"`
	Steps            []ProgressStep `json:"steps,omitempty"`
	PollIntervalMS   int            `json:"poll_interval_ms,omitempty"` // host floors at 1500
	OnCompleteAction string         `json:"on_complete_action,omitempty"`
	Cancellable      bool           `json:"cancellable,omitempty"`
	// tabs: an explicit multi-tab container; a lazy tab fetches on first click.
	Tabs      []TabSpec `json:"tabs,omitempty"`
	ActiveTab string    `json:"active_tab,omitempty"`
	// cards: an image/text grid selector. CardColumns is 2/3/4 (the table
	// Columns above is a []string, so cards use their own field).
	CardColumns int        `json:"card_columns,omitempty"`
	Cards       []CardSpec `json:"cards,omitempty"`
	// P2/P3 declarative UI batch 2/3.
	Terminal    *TerminalSpec    `json:"terminal,omitempty"`
	FileBrowser *FileBrowserSpec `json:"file_browser,omitempty"`
	CodeEditor  *CodeEditorSpec  `json:"code_editor,omitempty"`
	Chart       *ChartSpec       `json:"chart,omitempty"`
	// Guided instance hero banner and PCL-style community resource browser.
	Hero            *HeroSpec            `json:"hero,omitempty"`
	ResourceBrowser *ResourceBrowserSpec `json:"resource_browser,omitempty"`
}

type KV struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Tone  string `json:"tone,omitempty"` // shown as a badge when set
	Mono  bool   `json:"mono,omitempty"`
}

type Row struct {
	Cells   []Cell   `json:"cells"`
	Buttons []Button `json:"buttons,omitempty"`
}

type Cell struct {
	Text string `json:"text"`
	Sub  string `json:"sub,omitempty"`
	Tone string `json:"tone,omitempty"`
	Mono bool   `json:"mono,omitempty"`
	Link string `json:"link,omitempty"` // console-relative path only, e.g. /admin/services?open=<id>
}

type Button struct {
	Label       string            `json:"label"`
	Description string            `json:"description,omitempty"`
	Badge       string            `json:"badge,omitempty"`
	Action      string            `json:"action"`
	Values      map[string]string `json:"values,omitempty"`
	// Style: primary, secondary, danger, ghost.
	Style string `json:"style,omitempty"`
	// Confirm, when set, is asked before the action runs.
	Confirm string `json:"confirm,omitempty"`
	// Disabled greys the button out; DisabledReason explains why in a tooltip.
	Disabled       bool   `json:"disabled,omitempty"`
	DisabledReason string `json:"disabled_reason,omitempty"`
	// ConfirmInput requires the user to type this exact word (e.g. RESTORE)
	// before the confirm button unlocks — a high-risk second check.
	ConfirmInput string `json:"confirm_input,omitempty"`
	// CopyValue is copied to the clipboard client-side with a toast; no action.
	CopyValue string `json:"copy_value,omitempty"`
	// Modal, when set, opens a form dialog before the action runs.
	Modal *ModalSpec `json:"modal,omitempty"`
	// Menu opens a dropdown list of sub-actions when clicked instead of a single immediate action.
	Menu []Button `json:"menu,omitempty"`
}

type FormField struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Icon  string `json:"icon,omitempty"`
	// Type: text, textarea, select, multiselect, bool, number. A multiselect
	// submits the chosen values joined by commas.
	Type        string         `json:"type"`
	Value       string         `json:"value,omitempty"`
	Placeholder string         `json:"placeholder,omitempty"`
	Help        string         `json:"help,omitempty"`
	Options     []SelectOption `json:"options,omitempty"`
	// P1: password / cron / slider / tags / datetime are additional types.
	Required  bool             `json:"required,omitempty"`
	DependsOn *FieldDependency `json:"depends_on,omitempty"`
	// slider bounds; Unit is a display suffix (e.g. "MB", "players").
	Min  float64 `json:"min,omitempty"`
	Max  float64 `json:"max,omitempty"`
	Step float64 `json:"step,omitempty"`
	Unit string  `json:"unit,omitempty"`
}

// ---- what the host knows --------------------------------------------------

type Service struct {
	ID            string   `json:"id"`
	UserID        string   `json:"user_id"`
	UserEmail     string   `json:"user_email,omitempty"`
	Hostname      string   `json:"hostname"`
	Status        string   `json:"status"`
	SuspendReason string   `json:"suspend_reason,omitempty"`
	PlanID        string   `json:"plan_id,omitempty"`
	PlanName      string   `json:"plan_name,omitempty"`
	IPv4          []string `json:"ipv4"` // primary first
	// IPv6 is the service's IPv6 as CIDR prefixes, primary first: a
	// delegated prefix as such ("2001:db8:1::/64"), a single address as /128.
	IPv6      []string `json:"ipv6,omitempty"`
	Node      Node     `json:"node"`
	ExpiresAt string   `json:"expires_at,omitempty"`

	// P0 platform fields. All optional: a plugin built against the older SDK
	// simply never reads them, and the host fills only what the row carries.
	VMID          int32  `json:"vmid,omitempty"`
	VirtType      string `json:"virt_type,omitempty"` // "kvm" or "lxc"
	CPUCores      int32  `json:"cpu_cores,omitempty"`
	MemoryMB      int32  `json:"memory_mb,omitempty"`
	DiskGB        int32  `json:"disk_gb,omitempty"`
	BandwidthMbps int32  `json:"bandwidth_mbps,omitempty"`
	TrafficGB     int32  `json:"traffic_gb,omitempty"`
	PowerState    string `json:"power_state,omitempty"`
	TemplateID    string `json:"template_id,omitempty"`
	TemplateSlug  string `json:"template_slug,omitempty"`
	ProductType   string `json:"product_type,omitempty"`
	SSHPort       int32  `json:"ssh_port,omitempty"`
	BootStorageID string `json:"boot_storage_id,omitempty"`
	MachineNo     string `json:"machine_no,omitempty"`
	// PluginMetadata is this plugin's own namespace on the service, never
	// another plugin's: the host scopes it by the calling plugin id. RESERVED:
	// NOT populated in P0 — the service.metadata.get/set ops land in P1, so this
	// map is always empty until then.
	PluginMetadata map[string]any `json:"plugin_metadata,omitempty"`
}

type Node struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Host     string `json:"host"` // the host part of the node's Proxmox API address; staff-only, cleared for customers
	Location string `json:"location"`

	// Platform fields. Status and AgentStatus are always filled. VirtTypes,
	// TotalCPU, TotalMemoryMB, FreeMemoryMB and Storages are populated from a
	// read-only PVE inventory query (ABC milestone) when the node is reachable;
	// a reader must treat empty/0 as "unknown", never as "none".
	Status        string        `json:"status,omitempty"`
	AgentStatus   string        `json:"agent_status,omitempty"` // "online", "offline" or "ssh"
	VirtTypes     []string      `json:"virt_types,omitempty"`
	TotalCPU      int32         `json:"total_cpu,omitempty"`
	TotalMemoryMB int32         `json:"total_memory_mb,omitempty"`
	FreeMemoryMB  int32         `json:"free_memory_mb,omitempty"`
	Storages      []NodeStorage `json:"storages,omitempty"`
}

// NodeStorage is one storage pool a node offers. Populated only when the node
// has reported its inventory; empty otherwise.
type NodeStorage struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type,omitempty"`
	TotalGB int32  `json:"total_gb,omitempty"`
	FreeGB  int32  `json:"free_gb,omitempty"`
}

// ---- host calls -----------------------------------------------------------

// Host call ops.
const (
	OpHTTP         = "http"
	OpKVGet        = "kv.get"
	OpKVSet        = "kv.set"
	OpKVDelete     = "kv.delete"
	OpKVList       = "kv.list"
	OpServiceGet   = "service.get"
	OpServicesList = "services.list"
	OpNodesList    = "nodes.list"
	OpLog          = "log"
	OpTCPProbe     = "tcp.probe"

	// P0 platform ops.
	OpKVCAS       = "kv.cas"
	OpKVBatchGet  = "kv.batch_get"
	OpLockAcquire = "lock.acquire"
	OpLockRelease = "lock.release"
	OpLockRenew   = "lock.renew"
	OpAuditWrite  = "audit.write"

	// P1 async jobs.
	OpJobEnqueue  = "job.enqueue"
	OpJobGet      = "job.get"
	OpJobList     = "job.list"
	OpJobProgress = "job.progress"
	OpJobCancel   = "job.cancel"
	// P1 cron schedules.
	OpScheduleUpsert = "schedule.upsert"
	OpScheduleDelete = "schedule.delete"
	OpScheduleList   = "schedule.list"
	// P1 catalog / account reads.
	OpPlansList     = "plans.list"
	OpPlanGet       = "plan.get"
	OpTemplatesList = "templates.list"
	OpOrdersList    = "orders.list"
	OpOrderGet      = "order.get"
	OpUserGet       = "user.get"
	// P1 service-bound metadata (own plugin namespace).
	OpServiceMetadataGet = "service.metadata.get"
	OpServiceMetadataSet = "service.metadata.set"
)

// HostCall is the JSON a plugin passes to the idc.call import.
type HostCall struct {
	Op string `json:"op"`

	// http
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// CAPEM, when set, is the only root trusted for this request (a
	// self-signed control API). Certificate checks are never switched off.
	CAPEM     string `json:"ca_pem,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`

	// kv
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
	// kv.cas: ExpectedVersion is the version the caller believes the key has;
	// 0 means create-if-not-exists. TTLSec expires the key after that many
	// seconds (0 = no expiry). kv.list uses Cursor + Limit; kv.batch_get uses
	// Keys (at most 100).
	ExpectedVersion int64    `json:"expected_version,omitempty"`
	TTLSec          int      `json:"ttl_sec,omitempty"`
	Cursor          string   `json:"cursor,omitempty"`
	Keys            []string `json:"keys,omitempty"`

	// lock.acquire / release / renew: Key is the lock name, OwnerToken is the
	// holder's token (returned by acquire), TTLSec the lease (1–300s).
	OwnerToken string `json:"owner_token,omitempty"`
	FenceToken int64  `json:"fence_token,omitempty"`

	// audit.write: a structured audit record from a background path.
	Audit *AuditEntry `json:"audit,omitempty"`

	// service.get / services.list
	ID     string `json:"id,omitempty"`
	Status string `json:"status,omitempty"` // services.list filter; "" is every live one
	Query  string `json:"query,omitempty"`  // hostname, address or email contains
	Limit  int    `json:"limit,omitempty"`
	Offset int    `json:"offset,omitempty"`

	// log
	Level   string `json:"level,omitempty"`
	Message string `json:"message,omitempty"`

	// tcp.probe: Count connection attempts to each target, TimeoutMS each.
	// Targets are probed in parallel; one call takes about Count×TimeoutMS
	// at worst.
	Probes []ProbeTarget `json:"probes,omitempty"`
	Count  int           `json:"count,omitempty"`

	// job.enqueue / schedule.upsert: Kind is the plugin's task name, Payload a
	// JSON object (<=64KiB), ServiceID optional, IdempotencyKey dedups enqueue.
	Kind           string         `json:"kind,omitempty"`
	Payload        map[string]any `json:"payload,omitempty"`
	ServiceID      string         `json:"service_id,omitempty"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
	RunAfterSec    int            `json:"run_after_sec,omitempty"`
	MaxAttempts    int            `json:"max_attempts,omitempty"`
	TimeoutSec     int            `json:"timeout_sec,omitempty"`
	// job.progress / job.get / job.cancel.
	JobID    string `json:"job_id,omitempty"`
	Progress int    `json:"progress,omitempty"`
	Stage    string `json:"stage,omitempty"`
	LogLine  string `json:"log_line,omitempty"`
	// schedule.upsert / delete.
	ScheduleKey string `json:"schedule_key,omitempty"`
	CronExpr    string `json:"cron_expr,omitempty"`
	Timezone    string `json:"timezone,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
	// service.metadata.set: the plugin's own namespace object (<=32KiB).
	Metadata map[string]any `json:"metadata,omitempty"`
	// P2/P3 op inputs. Params carries op-specific keys not modelled below.
	Params      map[string]any    `json:"params,omitempty"`
	Action      string            `json:"action,omitempty"`
	Command     string            `json:"command,omitempty"`
	Path        string            `json:"path,omitempty"`
	Content     string            `json:"content,omitempty"`
	PlanID      string            `json:"plan_id,omitempty"`
	Months      int               `json:"months,omitempty"`
	TemplateID  string            `json:"template_id,omitempty"`
	Hostname    string            `json:"hostname,omitempty"`
	UserData    string            `json:"cloud_init_user_data,omitempty"`
	KeepMeta    bool              `json:"keep_metadata,omitempty"`
	Volid       string            `json:"volid,omitempty"`
	Protocol    string            `json:"protocol,omitempty"`
	Port        int               `json:"port,omitempty"`
	PortLabel   string            `json:"port_label,omitempty"`
	Channel     string            `json:"channel,omitempty"`
	NotifyTitle string            `json:"notify_title,omitempty"`
	NotifyBody  string            `json:"notify_body,omitempty"`
	Target      string            `json:"target,omitempty"`
	NodeID      string            `json:"node_id,omitempty"`
	AgentKind   string            `json:"agent_kind,omitempty"`
	Prefix      string            `json:"prefix,omitempty"`
	Size        int64             `json:"size,omitempty"`
	SHA256      string            `json:"sha256,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Tags        map[string]string `json:"tags,omitempty"`
	Cascade     bool              `json:"cascade_on_terminate,omitempty"`
	SKU         string            `json:"sku,omitempty"`
	OrderID     string            `json:"order_id,omitempty"`
	Range       string            `json:"range,omitempty"`
	// OrderKind selects the order.create branch: "" or "new" = machine order,
	// "addon" = entitlement purchase (requires Entitlement below).
	OrderKind   string                `json:"order_kind,omitempty"`
	Entitlement *EntitlementGrantSpec `json:"entitlement,omitempty"`
}

// AuditEntry is one structured audit record a plugin writes from a job, event
// or webhook path, where there is no foreground Request.Audit to carry it.
type AuditEntry struct {
	Action     string `json:"action"`
	TargetType string `json:"target_type,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Result     string `json:"result,omitempty"`
}

// ProbeTarget is one address and port for tcp.probe.
type ProbeTarget struct {
	Address string `json:"address"` // a bare IPv4 or IPv6 address
	Port    int    `json:"port"`
}

// ProbeResult is what tcp.probe saw for one target. Error is set, and
// nothing was sent, when the target may not be probed.
type ProbeResult struct {
	Address string  `json:"address"`
	Port    int     `json:"port"`
	Sent    int     `json:"sent"`
	OK      int     `json:"ok"`
	AvgMS   float64 `json:"avg_ms,omitempty"`
	Error   string  `json:"error,omitempty"`
}

// HostReply is what comes back. Error is set when the host refused or the
// operation failed; the other fields are then empty.
type HostReply struct {
	Error string `json:"error,omitempty"`

	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`

	Value string   `json:"value,omitempty"`
	Found bool     `json:"found,omitempty"`
	Keys  []string `json:"keys,omitempty"`
	// kv v2: Version and ExpiresAt come back from kv.get; Conflict is set by
	// kv.cas when ExpectedVersion did not match (Version then holds the current
	// one). kv.list pages with NextCursor + HasMore; kv.batch_get returns Values.
	Version    int64             `json:"version,omitempty"`
	ExpiresAt  string            `json:"expires_at,omitempty"`
	Conflict   bool              `json:"conflict,omitempty"`
	NextCursor string            `json:"next_cursor,omitempty"`
	HasMore    bool              `json:"has_more,omitempty"`
	Values     map[string]string `json:"values,omitempty"`
	// lock: Acquired reports whether acquire took the lock; OwnerToken and
	// FenceToken identify the lease for release / renew.
	Acquired   bool   `json:"acquired,omitempty"`
	OwnerToken string `json:"owner_token,omitempty"`
	FenceToken int64  `json:"fence_token,omitempty"`

	Service  *Service  `json:"service,omitempty"`
	Services []Service `json:"services,omitempty"`
	Total    int       `json:"total,omitempty"`
	Nodes    []Node    `json:"nodes,omitempty"`

	Probes []ProbeResult `json:"probes,omitempty"`

	// P1 jobs / schedules.
	Job       *Job       `json:"job,omitempty"`
	Jobs      []Job      `json:"jobs,omitempty"`
	Schedule  *Schedule  `json:"schedule,omitempty"`
	Schedules []Schedule `json:"schedules,omitempty"`
	// P1 catalog / account reads.
	Plan      *Plan        `json:"plan,omitempty"`
	Plans     []Plan       `json:"plans,omitempty"`
	Templates []Template   `json:"templates,omitempty"`
	Order     *Order       `json:"order,omitempty"`
	Orders    []Order      `json:"orders,omitempty"`
	User      *UserProfile `json:"user,omitempty"`
	// service.metadata.get returns the plugin's own namespace object.
	Metadata map[string]any `json:"metadata,omitempty"`
	// P2/P3 op outputs.
	Blob         *BlobMeta          `json:"blob,omitempty"`
	Blobs        []BlobMeta         `json:"blobs,omitempty"`
	BlobQuota    *BlobQuotaInfo     `json:"blob_quota,omitempty"`
	UploadURL    string             `json:"upload_url,omitempty"`
	DownloadURL  string             `json:"download_url,omitempty"`
	GuestOutput  string             `json:"guest_output,omitempty"`
	GuestFiles   []FileEntry        `json:"guest_files,omitempty"`
	AgentJobID   string             `json:"agent_job_id,omitempty"`
	AgentStatus  string             `json:"agent_status,omitempty"`
	Entitlements []Entitlement      `json:"entitlements,omitempty"`
	Entitled     bool               `json:"entitled,omitempty"`
	Quote        *QuoteResult       `json:"quote,omitempty"`
	OrderResult  *OrderCreateResult `json:"order_result,omitempty"`
	Ports        []PortMapping      `json:"ports,omitempty"`
	Backups      []BackupInfo       `json:"backups,omitempty"`
	Snapshots    []SnapshotInfo     `json:"snapshots,omitempty"`
	Metrics      *MetricsResult     `json:"metrics,omitempty"`
	PowerJobID   string             `json:"power_job_id,omitempty"`
	Data         map[string]any     `json:"data,omitempty"`
}

// ---- permission risk ------------------------------------------------------

// Risk levels group permissions by what they can touch, so the operator sees
// the blast radius before enabling a plugin and the host can demand a second
// factor for the highest tier.
const (
	RiskL1 = "L1" // read-only / own-namespace state
	RiskL2 = "L2" // outbound network, background work, notifications
	RiskL3 = "L3" // changes a customer's machine, money or identity
)

// permRisk covers every permission the platform defines, including ones a
// later milestone wires; an unknown permission is refused by manifest
// validation before it ever reaches this map.
var permRisk = map[string]string{
	"kv": RiskL1, "blobs": RiskL1, "services.read": RiskL1, "nodes.read": RiskL1,
	"catalog.read": RiskL1, "orders.read": RiskL1, "users.read": RiskL1,
	"http": RiskL2, "tcp.probe": RiskL2, "udp.probe": RiskL2, "jobs": RiskL2,
	"schedules": RiskL2, "notify.send": RiskL2, "webhook": RiskL2, "stream": RiskL2,
	"services.power": RiskL3, "services.backup": RiskL3, "services.snapshot": RiskL3,
	"services.network": RiskL3, "services.reinstall": RiskL3, "services.provision": RiskL3,
	"services.meta.write": RiskL3, "orders.create": RiskL3, "billing.charge": RiskL3,
	"agent.exec": RiskL3, "guest.exec": RiskL3, "guest.files": RiskL3,
	"billing.read": RiskL1, "entitlement": RiskL1,
	"ai.chat": RiskL2,
}

// RiskLevel returns the tier of a permission, defaulting to L2 for anything
// unrecognised so a new permission is never silently treated as harmless.
func RiskLevel(perm string) string {
	if r, ok := permRisk[perm]; ok {
		return r
	}
	return RiskL2
}

// IsHighRisk reports whether enabling a permission must require step-up.
func IsHighRisk(perm string) bool { return RiskLevel(perm) == RiskL3 }

// AnyHighRisk reports whether any permission in the set is L3.
func AnyHighRisk(perms []string) bool {
	for _, p := range perms {
		if IsHighRisk(p) {
			return true
		}
	}
	return false
}

// ---- P1 surfaces, contexts and declarative UI -----------------------------

// ClientPageSurface is the independent customer page a plugin declares. The
// fields are a SUGGESTION: the operator governs final visibility/order (D3).
type ClientPageSurface struct {
	Title string `json:"title"`
	Icon  string `json:"icon,omitempty"`
	// NavGroup is the suggested sidebar group key.
	NavGroup string `json:"nav_group,omitempty"`
	Order    int    `json:"order,omitempty"`
	// ShowWhen gates the page: "" / "always" shows it to every customer;
	// "has_services" only to customers owning at least one service.
	ShowWhen string `json:"show_when,omitempty"`
}

// APIEndpointSpec declares one machine-readable plugin_api endpoint.
type APIEndpointSpec struct {
	Name string `json:"name"`
	// Scope: "service" (bound to a server), "account" (the customer) or "admin".
	Scope   string   `json:"scope"`
	Methods []string `json:"methods,omitempty"` // default GET and POST
	// RateLimit is requests/minute; the host caps it.
	RateLimit int `json:"rate_limit,omitempty"`
}

// WebhookSpec declares one inbound callback hook.
type WebhookSpec struct {
	Name string `json:"name"` // the {hook} path segment
	// SecretConfigKey names a secret config field whose value the host uses to
	// verify an HMAC-SHA256 signature before delivery; empty = plugin verifies.
	SecretConfigKey string `json:"secret_config_key,omitempty"`
}

// JobContext is what a plugin receives when Kind == "job".
type JobContext struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"`
	Payload map[string]any `json:"payload,omitempty"`
	Attempt int            `json:"attempt"`
	Service *Service       `json:"service,omitempty"`
}

// WebhookContext is what a plugin receives when Kind == "webhook". The host
// strips sensitive internal headers and caps RawBody at 1 MiB.
type WebhookContext struct {
	Hook     string            `json:"hook"`
	Method   string            `json:"method"`
	Headers  map[string]string `json:"headers,omitempty"`
	RawBody  string            `json:"raw_body,omitempty"`
	RemoteIP string            `json:"remote_ip,omitempty"`
}

// ProgressStep is one labelled step on a progress block.
type ProgressStep struct {
	Label  string `json:"label"`
	Status string `json:"status"` // pending, running, done, failed
}

// TabSpec is one tab in a tabs block. A lazy tab fetches its data on first
// click via Action instead of loading everything up front.
type TabSpec struct {
	ID     string  `json:"id"`
	Label  string  `json:"label"`
	Icon   string  `json:"icon,omitempty"`
	Badge  string  `json:"badge,omitempty"`
	Action string  `json:"action,omitempty"`
	Lazy   bool    `json:"lazy,omitempty"`
	Blocks []Block `json:"blocks,omitempty"`
}

// CardSpec is one card in a cards grid. Asset and Cover reference only a
// sanitised image inside the plugin zip (assets/*) or a built-in icon — never a URL.
// CoverMode is ""/"banner" (default 16:9 top cover) or "ambient" (faded blurred
// frosted-glass background cover with compact card body).
type CardSpec struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Subtitle    string   `json:"subtitle,omitempty"`
	Description string   `json:"description,omitempty"`
	Icon        string   `json:"icon,omitempty"`
	Asset       string   `json:"asset,omitempty"`
	Cover       string   `json:"cover,omitempty"`
	CoverMode   string   `json:"cover_mode,omitempty"`
	Badges      []string `json:"badges,omitempty"`
	Meta        []KV     `json:"meta,omitempty"`
	Buttons     []Button `json:"buttons,omitempty"`
}

// ModalSpec is the form dialog a Button opens before its action runs.
type ModalSpec struct {
	Title       string      `json:"title"`
	Description string      `json:"description,omitempty"`
	Fields      []FormField `json:"fields,omitempty"`
	SubmitLabel string      `json:"submit_label,omitempty"`
}

// FieldDependency shows a form field only when another field matches Equals
// or (for select/multiselect fields) matches one of In.
type FieldDependency struct {
	Field  string   `json:"field"`
	Equals string   `json:"equals,omitempty"`
	In     []string `json:"in,omitempty"`
}

// Job is the plugin-facing view of one async background job.
type Job struct {
	ID         string         `json:"id"`
	Kind       string         `json:"kind"`
	Status     string         `json:"status"` // queued/running/succeeded/failed/cancelled
	Progress   int            `json:"progress"`
	Stage      string         `json:"stage,omitempty"`
	Result     map[string]any `json:"result,omitempty"`
	Error      string         `json:"error,omitempty"`
	ServiceID  string         `json:"service_id,omitempty"`
	CreatedAt  string         `json:"created_at"`
	UpdatedAt  string         `json:"updated_at"`
	FinishedAt string         `json:"finished_at,omitempty"`
}

// Schedule is the plugin-facing view of one cron schedule.
type Schedule struct {
	ID          string         `json:"id"`
	ScheduleKey string         `json:"schedule_key"`
	Cron        string         `json:"cron"`
	Timezone    string         `json:"timezone"`
	ServiceID   string         `json:"service_id,omitempty"`
	Payload     map[string]any `json:"payload,omitempty"`
	Enabled     bool           `json:"enabled"`
	NextRunAt   string         `json:"next_run_at,omitempty"`
	LastRunAt   string         `json:"last_run_at,omitempty"`
}

// Plan is the plugin-facing view of a sellable plan (catalog.read).
type Plan struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	GroupName     string           `json:"group_name,omitempty"`
	Location      string           `json:"location,omitempty"`
	VirtType      string           `json:"virt_type,omitempty"`
	CPUCores      int              `json:"cpu_cores,omitempty"`
	MemoryMB      int              `json:"memory_mb,omitempty"`
	DiskGB        int              `json:"disk_gb,omitempty"`
	BandwidthMbps int              `json:"bandwidth_mbps,omitempty"`
	TrafficGB     int              `json:"traffic_gb,omitempty"`
	Stock         int              `json:"stock,omitempty"`
	Active        bool             `json:"active"`
	Templates     []string         `json:"templates,omitempty"`
	Prices        map[string]int64 `json:"prices,omitempty"` // cycle -> cents
}

// Template is the plugin-facing view of an OS/app template (catalog.read).
type Template struct {
	ID        string   `json:"id"`
	Slug      string   `json:"slug"`
	Name      string   `json:"name"`
	OSFamily  string   `json:"os_family,omitempty"`
	VirtTypes []string `json:"virt_types,omitempty"`
	MinDiskGB int      `json:"min_disk_gb,omitempty"`
}

// Order is the plugin-facing view of the caller's own order (orders.read).
type Order struct {
	ID             string         `json:"id"`
	OrderNumber    string         `json:"order_number"`
	Status         string         `json:"status"`
	PlanID         string         `json:"plan_id,omitempty"`
	ServiceID      string         `json:"service_id,omitempty"`
	AmountCents    int64          `json:"amount_cents"`
	Currency       string         `json:"currency,omitempty"`
	PaidAt         string         `json:"paid_at,omitempty"`
	CreatedAt      string         `json:"created_at"`
	PluginMetadata map[string]any `json:"plugin_metadata,omitempty"`
}

// UserProfile is the caller's own basic profile (users.read); no ID numbers.
type UserProfile struct {
	ID               string   `json:"id"`
	Email            string   `json:"email"`
	DisplayName      string   `json:"display_name,omitempty"`
	RealNameVerified bool     `json:"real_name_verified"`
	WalletBalance    int64    `json:"wallet_balance"` // cents
	Currency         string   `json:"currency,omitempty"`
	Tags             []string `json:"tags,omitempty"`
}

// ---- P2/P3 permissions, ops, events, kinds (frozen contract) --------------

const (
	PermBillingRead = "billing.read" // L1: authoritative server-side quote (P2)
	PermEntitlement = "entitlement"  // L1: own purchased plugin entitlements (P3)
)

const (
	EventServicePowerChanged = "service.power_changed" // P2
	EventOrderPaid           = "order.paid"            // P2
	EventOrderRefunded       = "order.refunded"        // P2
)

const (
	KindStreamAuth   = "stream_auth"   // P2: authorise a plugin_stream data-plane proxy
	KindFileAuth     = "file_auth"     // P2: authorise a plugin_file upload/download
	KindCheckoutHook = "checkout_hook" // P2: render/validate/post_provision order flow
)

const (
	OpBlobPutURL              = "blob.put_url"
	OpBlobGetURL              = "blob.get_url"
	OpBlobStat                = "blob.stat"
	OpBlobList                = "blob.list"
	OpBlobDelete              = "blob.delete"
	OpBlobQuota               = "blob.quota"
	OpServicePower            = "service.power"
	OpServiceReinstall        = "service.reinstall"
	OpServiceBackupList       = "service.backup.list"
	OpServiceBackupCreate     = "service.backup.create"
	OpServiceBackupRestore    = "service.backup.restore"
	OpServiceBackupDelete     = "service.backup.delete"
	OpServicePortsList        = "service.ports.list"
	OpServicePortsAllocate    = "service.ports.allocate"
	OpServicePortsRelease     = "service.ports.release"
	OpServiceMetrics          = "service.metrics"
	OpUDPProbe                = "udp.probe"
	OpNotifySend              = "notify.send"
	OpBillingQuote            = "billing.quote"
	OpOrderCreate             = "order.create"
	OpAgentJobSubmit          = "agent.job.submit"
	OpAgentJobStatus          = "agent.job.status"
	OpGuestExec               = "guest.exec"
	OpGuestFileRead           = "guest.file.read"
	OpGuestFileWrite          = "guest.file.write"
	OpGuestFileList           = "guest.file.list"
	OpServiceSnapshotList     = "service.snapshot.list"
	OpServiceSnapshotCreate   = "service.snapshot.create"
	OpServiceSnapshotRollback = "service.snapshot.rollback"
	OpServiceSnapshotDelete   = "service.snapshot.delete"
	OpServiceProvision        = "service.provision"
	OpEntitlementList         = "entitlement.list"
	OpEntitlementCheck        = "entitlement.check"
	OpAIChat                  = "ai.chat"
)

type BlobMeta struct {
	ID          string            `json:"id"`
	Key         string            `json:"key"`
	SizeBytes   int64             `json:"size_bytes"`
	SHA256      string            `json:"sha256,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Tags        map[string]string `json:"tags,omitempty"`
	ServiceID   string            `json:"service_id,omitempty"`
	CreatedAt   string            `json:"created_at,omitempty"`
}

type BlobQuotaInfo struct {
	UsedBytes  int64 `json:"used_bytes"`
	LimitBytes int64 `json:"limit_bytes"`
}

type StreamTarget struct {
	Mode       string `json:"mode"` // ws | sse
	URL        string `json:"url,omitempty"`
	CAPEM      string `json:"ca_pem,omitempty"`
	AgentJobID string `json:"agent_job_id,omitempty"`
	JobID      string `json:"job_id,omitempty"`
	ReadOnly   bool   `json:"read_only,omitempty"`
}

type FileTarget struct {
	Mode        string `json:"mode"` // blob | upstream
	BlobID      string `json:"blob_id,omitempty"`
	URL         string `json:"url,omitempty"`
	CAPEM       string `json:"ca_pem,omitempty"`
	MaxBytes    int64  `json:"max_bytes,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Filename    string `json:"filename,omitempty"`
}

type DownloadDirective struct {
	BlobID   string `json:"blob_id,omitempty"`
	URL      string `json:"url,omitempty"`
	Filename string `json:"filename,omitempty"`
}

type CheckoutHookSpec struct {
	Plans         []string `json:"plans,omitempty"`
	ProductTypes  []string `json:"product_types,omitempty"`
	Render        bool     `json:"render,omitempty"`
	Validate      bool     `json:"validate,omitempty"`
	PostProvision bool     `json:"post_provision,omitempty"`
}

type TerminalSpec struct {
	Title              string   `json:"title,omitempty"`
	StreamToken        string   `json:"stream_token,omitempty"`
	Mode               string   `json:"mode,omitempty"` // readonly_log | interactive_console
	CommandPlaceholder string   `json:"command_placeholder,omitempty"`
	InitialLines       []string `json:"initial_lines,omitempty"`
	Downloadable       bool     `json:"downloadable,omitempty"`
	AutoConnect        bool     `json:"auto_connect,omitempty"`
}

type FileEntry struct {
	Name       string   `json:"name"`
	IsDir      bool     `json:"is_dir,omitempty"`
	Size       int64    `json:"size,omitempty"`
	ItemCount  int      `json:"item_count,omitempty"`
	ModifiedAt string   `json:"modified_at,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Buttons    []Button `json:"buttons,omitempty"`
}

type FileUploadSpec struct {
	Action string `json:"action"`
	Accept string `json:"accept,omitempty"`
	MaxMB  int    `json:"max_mb,omitempty"`
}

type FileBrowserSpec struct {
	RootLabel      string          `json:"root_label,omitempty"`
	Scope          string          `json:"scope,omitempty"`
	FastList       bool            `json:"fast_list,omitempty"`
	Path           string          `json:"path,omitempty"`
	Entries        []FileEntry     `json:"entries,omitempty"`
	NavigateAction string          `json:"navigate_action,omitempty"`
	Upload         *FileUploadSpec `json:"upload,omitempty"`
	CanCreateDir   bool            `json:"can_create_dir,omitempty"`
}

// FileDirectoryPayload is returned by host GET /plugins/{id}/files/list when proxying
// fast directory listings or whole-workspace tree snapshots without invoking WASM per click.
type FileDirectoryPayload struct {
	Path          string                 `json:"path"`
	Entries       []FileEntry            `json:"entries"`
	Tree          map[string][]FileEntry `json:"tree,omitempty"`
	TruncatedDirs []string               `json:"truncated_dirs,omitempty"`
	Engine        string                 `json:"engine,omitempty"`
}

type CodeEditorSpec struct {
	Title      string            `json:"title,omitempty"`
	Filename   string            `json:"filename,omitempty"`
	Language   string            `json:"language,omitempty"`
	Value      string            `json:"value,omitempty"`
	ReadOnly   bool              `json:"read_only,omitempty"`
	SaveAction string            `json:"save_action,omitempty"`
	SaveValues map[string]string `json:"save_values,omitempty"`
	MaxBytes   int               `json:"max_bytes,omitempty"`
}

type ChartPoint struct {
	Ts    int64   `json:"ts"`
	Value float64 `json:"value"`
}

type ChartSeries struct {
	Name   string       `json:"name"`
	Tone   string       `json:"tone,omitempty"`
	Points []ChartPoint `json:"points,omitempty"`
}

type ChartSpec struct {
	Title     string        `json:"title,omitempty"`
	ChartType string        `json:"chart_type,omitempty"`
	Unit      string        `json:"unit,omitempty"`
	Series    []ChartSeries `json:"series,omitempty"`
}

type HeroMetric struct {
	Label   string `json:"label"`
	Value   string `json:"value"`
	Sub     string `json:"sub,omitempty"`
	Percent int    `json:"percent,omitempty"`
	ShowBar bool   `json:"show_bar,omitempty"`
	Tone    string `json:"tone,omitempty"`
}

type HeroSpec struct {
	Cover          string            `json:"cover,omitempty"`
	Icon           string            `json:"icon,omitempty"`
	Eyebrow        string            `json:"eyebrow,omitempty"`
	Title          string            `json:"title"`
	Subtitle       string            `json:"subtitle,omitempty"`
	StatusLabel    string            `json:"status_label,omitempty"`
	StatusTone     string            `json:"status_tone,omitempty"`
	Badges         []string          `json:"badges,omitempty"`
	AddressLabel   string            `json:"address_label,omitempty"`
	Address        string            `json:"address,omitempty"`
	AddressHint    string            `json:"address_hint,omitempty"`
	Metrics        []HeroMetric      `json:"metrics,omitempty"`
	GuideTitle     string            `json:"guide_title,omitempty"`
	GuideTone      string            `json:"guide_tone,omitempty"`
	GuideText      string            `json:"guide_text,omitempty"`
	GuideSteps     []string          `json:"guide_steps,omitempty"`
	GuideActions   []Button          `json:"guide_actions,omitempty"`
	Actions        []Button          `json:"actions,omitempty"`
	PollAction     string            `json:"poll_action,omitempty"`
	PollValues     map[string]string `json:"poll_values,omitempty"`
	PollIntervalMS int               `json:"poll_interval_ms,omitempty"`
}

type ResourceNavItem struct {
	ID     string            `json:"id"`
	Label  string            `json:"label"`
	Icon   string            `json:"icon,omitempty"`
	Badge  string            `json:"badge,omitempty"`
	Active bool              `json:"active,omitempty"`
	Action string            `json:"action"`
	Values map[string]string `json:"values,omitempty"`
}

type ResourceNavGroup struct {
	Title string            `json:"title,omitempty"`
	Items []ResourceNavItem `json:"items,omitempty"`
}

type ResourceItemSpec struct {
	ID             string            `json:"id"`
	IconURL        string            `json:"icon_url,omitempty"`
	Icon           string            `json:"icon,omitempty"`
	Title          string            `json:"title"`
	SecondaryTitle string            `json:"secondary_title,omitempty"`
	StatusBadge    string            `json:"status_badge,omitempty"`
	StatusTone     string            `json:"status_tone,omitempty"`
	Tags           []string          `json:"tags,omitempty"`
	Summary        string            `json:"summary,omitempty"`
	VersionSummary string            `json:"version_summary,omitempty"`
	Downloads      int64             `json:"downloads,omitempty"`
	DownloadsText  string            `json:"downloads_text,omitempty"`
	UpdatedAt      string            `json:"updated_at,omitempty"`
	UpdatedText    string            `json:"updated_text,omitempty"`
	SourceLabel    string            `json:"source_label,omitempty"`
	DetailAction   string            `json:"detail_action,omitempty"`
	DetailValues   map[string]string `json:"detail_values,omitempty"`
	Actions        []Button          `json:"actions,omitempty"`
}

type ResourceDepSpec struct {
	Title    string            `json:"title"`
	Required bool              `json:"required,omitempty"`
	Action   string            `json:"action,omitempty"`
	Values   map[string]string `json:"values,omitempty"`
}

type ResourceFileSpec struct {
	ID              string   `json:"id"`
	Title           string   `json:"title"`
	FileName        string   `json:"file_name,omitempty"`
	ReleaseType     string   `json:"release_type,omitempty"`
	VersionSummary  string   `json:"version_summary,omitempty"`
	SizeText        string   `json:"size_text,omitempty"`
	UpdatedText     string   `json:"updated_text,omitempty"`
	Compatible      bool     `json:"compatible,omitempty"`
	CompatibleLabel string   `json:"compatible_label,omitempty"`
	Actions         []Button `json:"actions,omitempty"`
}

type ResourceDetailSpec struct {
	BackAction   string             `json:"back_action"`
	BackValues   map[string]string  `json:"back_values,omitempty"`
	BackLabel    string             `json:"back_label,omitempty"`
	Item         ResourceItemSpec   `json:"item"`
	Description  string             `json:"description,omitempty"`
	WebsiteURL   string             `json:"website_url,omitempty"`
	Dependencies []ResourceDepSpec  `json:"dependencies,omitempty"`
	FilesTitle   string             `json:"files_title,omitempty"`
	Files        []ResourceFileSpec `json:"files,omitempty"`
}

type ResourceVersionRow struct {
	ID       string   `json:"id"`
	IconKind string   `json:"icon_kind,omitempty"`
	Title    string   `json:"title"`
	Subtitle string   `json:"subtitle,omitempty"`
	Badges   []string `json:"badges,omitempty"`
	Active   bool     `json:"active,omitempty"`
	Actions  []Button `json:"actions,omitempty"`
}

type ResourceVersionGroup struct {
	Title     string               `json:"title"`
	Collapsed bool                 `json:"collapsed,omitempty"`
	Items     []ResourceVersionRow `json:"items,omitempty"`
}

type ResourceInstalledSpec struct {
	Title          string             `json:"title,omitempty"`
	Subtitle       string             `json:"subtitle,omitempty"`
	Filters        []Button           `json:"filters,omitempty"`
	ToolbarActions []Button           `json:"toolbar_actions,omitempty"`
	Items          []ResourceItemSpec `json:"items,omitempty"`
	EmptyText      string             `json:"empty_text,omitempty"`
}

type ResourceBrowserSpec struct {
	NavSections []ResourceNavGroup `json:"nav_sections,omitempty"`
	Mode        string             `json:"mode"`

	SearchTitle                 string             `json:"search_title,omitempty"`
	SearchHint                  string             `json:"search_hint,omitempty"`
	SearchHintTone              string             `json:"search_hint_tone,omitempty"`
	SearchAction                string             `json:"search_action,omitempty"`
	ResetAction                 string             `json:"reset_action,omitempty"`
	MatchVersionAction          string             `json:"match_version_action,omitempty"`
	HiddenValues                map[string]string  `json:"hidden_values,omitempty"`
	Query                       string             `json:"query,omitempty"`
	QueryPlaceholder            string             `json:"query_placeholder,omitempty"`
	Source                      string             `json:"source,omitempty"`
	SourceOptions               []SelectOption     `json:"source_options,omitempty"`
	MCVersion                   string             `json:"mc_version,omitempty"`
	VersionPlaceholder          string             `json:"version_placeholder,omitempty"`
	VersionOptions              []SelectOption     `json:"version_options,omitempty"`
	ShowLoader                  bool               `json:"show_loader,omitempty"`
	Loader                      string             `json:"loader,omitempty"`
	LoaderOptions               []SelectOption     `json:"loader_options,omitempty"`
	InstanceVersion             string             `json:"instance_version,omitempty"`
	InstanceLoader              string             `json:"instance_loader,omitempty"`
	InstanceMatchLabel          string             `json:"instance_match_label,omitempty"`
	InstanceMatchDisabledReason string             `json:"instance_match_disabled_reason,omitempty"`
	Category                    string             `json:"category,omitempty"`
	CategoryOptions             []SelectOption     `json:"category_options,omitempty"`
	Sort                        string             `json:"sort,omitempty"`
	SortOptions                 []SelectOption     `json:"sort_options,omitempty"`
	Strategy                    string             `json:"strategy,omitempty"`
	StrategyOptions             []SelectOption     `json:"strategy_options,omitempty"`
	ExtraActions                []Button           `json:"extra_actions,omitempty"`
	Warnings                    []string           `json:"warnings,omitempty"`
	Items                       []ResourceItemSpec `json:"items,omitempty"`
	EmptyTitle                  string             `json:"empty_title,omitempty"`
	EmptyText                   string             `json:"empty_text,omitempty"`
	Page                        int                `json:"page,omitempty"`
	HasMore                     bool               `json:"has_more,omitempty"`
	PageAction                  string             `json:"page_action,omitempty"`

	Detail *ResourceDetailSpec `json:"detail,omitempty"`

	VersionGroups []ResourceVersionGroup `json:"version_groups,omitempty"`

	Installed *ResourceInstalledSpec `json:"installed,omitempty"`
}

type Entitlement struct {
	ID        string `json:"id"`
	SKU       string `json:"sku"`
	Quantity  int    `json:"quantity"`
	ServiceID string `json:"service_id,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type QuoteLine struct {
	Label string `json:"label"`
	Cents int64  `json:"cents"`
}

type QuoteResult struct {
	Currency   string      `json:"currency"`
	TotalCents int64       `json:"total_cents"`
	LineItems  []QuoteLine `json:"line_items,omitempty"`
}

type OrderCreateResult struct {
	OrderID     string `json:"order_id"`
	OrderNumber string `json:"order_number"`
	InvoiceID   string `json:"invoice_id,omitempty"`
	PayURL      string `json:"pay_url,omitempty"`
}

type PortMapping struct {
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Label    string `json:"label,omitempty"`
}

type BackupInfo struct {
	Volid     string `json:"volid"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

type SnapshotInfo struct {
	Name      string `json:"name"`
	CreatedAt string `json:"created_at,omitempty"`
}

type MetricsResult struct {
	CPUPercent  []ChartPoint `json:"cpu_percent,omitempty"`
	MemoryBytes []ChartPoint `json:"memory_bytes,omitempty"`
	DiskIOBytes []ChartPoint `json:"disk_io_bytes,omitempty"`
	NetInBytes  []ChartPoint `json:"net_in_bytes,omitempty"`
	NetOutBytes []ChartPoint `json:"net_out_bytes,omitempty"`
}

// EntitlementGrantSpec declares the purchased right an addon order grants when
// it is paid. The plugin never prices it: the order references an operator-priced
// plan, and fulfilment (not a plugin op) writes the grant with the paying order id.
type EntitlementGrantSpec struct {
	PluginID  string `json:"plugin_id"`
	SKU       string `json:"sku"`
	Quantity  int    `json:"quantity"`
	ServiceID string `json:"service_id,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"` // RFC3339; empty = never lapses
}

// NodeInventory is the read-only capacity snapshot of one node (PVE status +
// storage list). Empty/0 fields mean "unknown", never "none".
type NodeInventory struct {
	VirtTypes     []string      `json:"virt_types,omitempty"`
	TotalCPU      int32         `json:"total_cpu,omitempty"`
	TotalMemoryMB int32         `json:"total_memory_mb,omitempty"`
	FreeMemoryMB  int32         `json:"free_memory_mb,omitempty"`
	Storages      []NodeStorage `json:"storages,omitempty"`
}
