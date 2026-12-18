//go:build wasip1 && wasm

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"unsafe"
)

//go:wasmimport cwm cwm_log
func hostLog(level int32, ptr uint32, length uint32)

func logMsg(level int32, msg string) {
	if msg == "" {
		return
	}
	b := []byte(msg)
	ptr := uint32(uintptr(unsafe.Pointer(&b[0])))
	hostLog(level, ptr, uint32(len(b)))
}

var (
	allocs     = make(map[uint32][]byte)
	guestCfg   = make(map[string]any)
	svcPullIdx = make(map[uint64]int)
)

//go:wasmexport cwm_alloc
func cwmAlloc(size uint32) uint32 {
	if size == 0 {
		size = 1
	}
	buf := make([]byte, size)
	ptr := uint32(uintptr(unsafe.Pointer(&buf[0])))
	allocs[ptr] = buf
	return ptr
}

//go:wasmexport cwm_free
func cwmFree(ptr uint32, _ uint32) {
	delete(allocs, ptr)
}

type request struct {
	V      int             `json:"v"`
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type response struct {
	V      int             `json:"v"`
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *rpcError       `json:"error,omitempty"`
}

func packResponse(resp response) uint64 {
	b, err := json.Marshal(resp)
	if err != nil || len(b) == 0 {
		return 0
	}
	buf := make([]byte, len(b))
	copy(buf, b)
	ptr := uint32(uintptr(unsafe.Pointer(&buf[0])))
	allocs[ptr] = buf
	return (uint64(ptr) << 32) | uint64(len(buf))
}

func okResp(id uint64, result any) uint64 {
	var raw json.RawMessage
	if result != nil {
		b, _ := json.Marshal(result)
		raw = b
	}
	return packResponse(response{V: 1, ID: id, Result: raw})
}

func errResp(id uint64, code, msg string) uint64 {
	return packResponse(response{V: 1, ID: id, Error: &rpcError{Code: code, Message: msg}})
}

func cfgString(key string) string {
	v, _ := guestCfg[key].(string)
	return v
}

//go:wasmexport cwm_call
func cwmCall(reqPtr, reqLen uint32) uint64 {
	if reqPtr == 0 || reqLen == 0 {
		return errResp(0, "invalid_request", "empty request")
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(reqPtr))), reqLen)
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		return errResp(0, "invalid_request", err.Error())
	}

	switch req.Method {
	case "bridge.init":
		var p struct {
			Slot   string         `json:"slot"`
			Config map[string]any `json:"config"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.Config != nil {
			guestCfg = p.Config
		} else {
			guestCfg = make(map[string]any)
		}
		logMsg(0, "wasm guest debug init")
		logMsg(1, "wasm guest info initialized slot="+p.Slot)
		logMsg(2, "wasm guest warn sample")
		logMsg(3, "wasm guest error sample")
		return okResp(req.ID, map[string]any{
			"protocol_version": 1,
			"plugin_name":      "go-wasip1-test-guest",
			"plugin_version":   "1.0.0",
		})

	case "bridge.ping":
		var p struct {
			Hang bool `json:"hang"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.Hang {
			for {
			}
		}
		return okResp(req.ID, map[string]any{"ok": true})

	case "bridge.shutdown":
		logMsg(1, "wasm guest shutting down")
		return okResp(req.ID, map[string]any{"ok": true})

	case "codec.open":
		return okResp(req.ID, map[string]any{"ok": true})

	case "codec.close":
		return okResp(req.ID, map[string]any{"ok": true})

	case "codec.encode":
		var p struct {
			Headers map[string]string `json:"headers"`
			Data    []byte            `json:"data"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if string(p.Data) == "TRIGGER_RESET" {
			return okResp(req.ID, map[string]any{"reset_code": 3})
		}
		if cfgString("mode") == "split" {
			parts := bytes.Split(p.Data, []byte("|"))
			frames := make([]map[string]any, 0, len(parts))
			for _, part := range parts {
				frames = append(frames, map[string]any{
					"proto":   "codec/wasm-split-v1",
					"headers": map[string]string{"wasm": "split"},
					"data":    bytes.ToUpper(part),
				})
			}
			return okResp(req.ID, map[string]any{"frames": frames})
		}
		out := make([]byte, len(p.Data))
		for i, b := range p.Data {
			out[i] = b ^ 0xA5
		}
		return okResp(req.ID, map[string]any{
			"frames": []map[string]any{{"proto": "codec/wasm-v1", "headers": p.Headers, "data": out}},
		})

	case "codec.decode":
		var p struct {
			Headers map[string]string `json:"headers"`
			Data    []byte            `json:"data"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if cfgString("mode") == "split" {
			return okResp(req.ID, map[string]any{
				"frames": []map[string]any{{"proto": "raw/bytes", "headers": p.Headers, "data": bytes.ToLower(p.Data)}},
			})
		}
		out := make([]byte, len(p.Data))
		for i, b := range p.Data {
			out[i] = b ^ 0xA5
		}
		return okResp(req.ID, map[string]any{
			"frames": []map[string]any{{"proto": "raw/bytes", "headers": p.Headers, "data": out}},
		})

	case "decorator.decorate":
		var p struct {
			Meta struct {
				EffectiveRemote struct {
					Value string `json:"value"`
				} `json:"effective_remote"`
			} `json:"meta"`
			Preamble []byte `json:"preamble"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if strings.HasPrefix(p.Meta.EffectiveRemote.Value, "198.51.100.") {
			return okResp(req.ID, map[string]any{
				"allow":       false,
				"deny_code":   "denied",
				"deny_reason": "blocked by wasm decorator",
			})
		}
		if cfgString("mode") == "untrusted_obs" {
			return okResp(req.ID, map[string]any{
				"allow": true,
				"observation": map[string]any{
					"endpoint":         map[string]any{"kind": "ip", "value": "1.2.3.4:5555"},
					"request_verified": true,
				},
			})
		}
		res := map[string]any{
			"allow": true,
			"set_claims": map[string]any{
				"checked":     "wasm-ok",
				"private_key": "must-be-dropped",
			},
		}
		if bytes.HasPrefix(p.Preamble, []byte("WASM:")) {
			res["consume_preamble"] = 5
			res["prepend_inbound"] = []byte("WASM-PRE:")
			res["write_preamble"] = []byte("WASM-ACK")
			res["observation"] = map[string]any{
				"endpoint":         map[string]any{"kind": "ip", "value": "203.0.113.55:9999", "transport": "tcp"},
				"request_verified": true,
				"note":             "wasm-preamble",
			}
		}
		return okResp(req.ID, res)

	case "service.open":
		var p struct {
			Handle uint64 `json:"handle"`
			Spec   struct {
				Metadata map[string]string `json:"metadata"`
			} `json:"spec"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.Spec.Metadata["reject"] == "yes" {
			return okResp(req.ID, map[string]any{"accept": false, "reset_code": 5})
		}
		if cfgString("mode") == "pull" {
			svcPullIdx[p.Handle] = 0
			return okResp(req.ID, map[string]any{
				"accept":         true,
				"initial_writes": []map[string]any{{"data": []byte("WINIT:")}},
				"has_more":       true,
			})
		}
		return okResp(req.ID, map[string]any{"accept": true})

	case "service.read":
		var p struct {
			Handle uint64 `json:"handle"`
		}
		_ = json.Unmarshal(req.Params, &p)
		idx := svcPullIdx[p.Handle]
		svcPullIdx[p.Handle] = idx + 1
		if idx == 0 {
			return okResp(req.ID, map[string]any{
				"writes":   []map[string]any{{"data": []byte("W1:")}},
				"has_more": true,
			})
		}
		return okResp(req.ID, map[string]any{
			"writes": []map[string]any{{"data": []byte("W2")}},
			"eof":    true,
			"close":  true,
		})

	case "service.write":
		var p struct {
			Handle uint64 `json:"handle"`
			Proto  string `json:"proto"`
			Data   []byte `json:"data"`
			EOF    bool   `json:"eof"`
		}
		_ = json.Unmarshal(req.Params, &p)
		var writes []map[string]any
		if len(p.Data) > 0 {
			prefix := cfgString("prefix")
			if prefix == "" {
				prefix = "WECHO:"
			}
			writes = append(writes, map[string]any{
				"proto":   p.Proto,
				"headers": map[string]string{"x-wasm": "1"},
				"data":    append([]byte(prefix), p.Data...),
			})
		}
		return okResp(req.ID, map[string]any{
			"writes":      writes,
			"close_write": p.EOF,
			"close":       p.EOF,
		})

	case "service.close":
		var p struct {
			Handle uint64 `json:"handle"`
		}
		_ = json.Unmarshal(req.Params, &p)
		delete(svcPullIdx, p.Handle)
		return okResp(req.ID, map[string]any{"ok": true})

	default:
		return errResp(req.ID, "method_not_found", "unknown method "+req.Method)
	}
}

func main() {}
