// Package pluginsdk is what a plugin for the billing system is written
// against. A plugin is a WebAssembly module (GOOS=wasip1 GOARCH=wasm) shipped
// in a zip with a plugin.json manifest. The host loads it into a sandbox: no
// file system, no clock skew tricks, no network except the hosts the manifest
// declares and the operator approved, and a fresh instance per call.
//
// # ABI
//
// The module exports
//
//	plugin_alloc(size u32) -> ptr u32       // host writes the request here
//	plugin_handle(ptr u32, len u32) -> u64  // returns (ptr<<32 | len) of the reply
//
// Both request and reply are JSON: a Request in, a Response out. The host
// provides two imports in module "idc" for everything a plugin asks of the
// system (HTTP, its key-value store, service lookups, logging):
//
//	call(ptr u32, len u32) -> u32   // JSON HostCall in; returns the reply's length
//	result(ptr u32)                 // copies that reply into the plugin's buffer
//
// One generic call keeps the ABI stable: new host functions are new
// HostCall.Op values, not new wasm imports an older plugin would fail to link.
//
// Build a plugin as a WASI reactor:
//
//	GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o plugin.wasm .
package pluginsdk

// ABIVersion is bumped only for an incompatible change to the exports or the
// envelope. A manifest naming another version is refused at install.
const ABIVersion = 1
