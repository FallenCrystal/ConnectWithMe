// Package protocol defines the versioned, length-prefixed JSON RPC protocol,
// error mapping, secret redaction rules, and shared slot adapters used by both
// the external process bridge (plugins/bridge/process) and the WebAssembly
// wazero bridge (plugins/bridge/wasm).
//
// Wire framing (stream transports such as stdio):
//
//	[4-byte big-endian uint32 PayloadLen][UTF-8 JSON Request or Response]
//
// PayloadLen MUST be in [1, MaxPayloadBytes] (default 4 MiB, hard cap 16 MiB).
//
// WASM guest ABI passes the exact same UTF-8 JSON Request bytes into
// cwm_call(req_ptr, req_len) and receives UTF-8 JSON Response bytes back via
// u64(resp_ptr<<32 | resp_len).
//
// Security invariants enforced by this package:
//   - Raw private keys are never exposed across the bridge.
//   - Sensitive headers, claims, and config keys are redacted before export.
//   - LinkMeta observations returned by bridge decorators may only be marked
//     Verified when the host independently verifies EffectiveRemote() against
//     the decorator's configured trusted_cidrs (01 §3.1).
//   - Claims set by bridge decorators are strictly namespaced under the
//     decorator plugin type prefix.
package protocol
