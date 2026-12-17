package noiseauth

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"ConnectWithMe/core/contract"
	"github.com/tailscale/hujson"
)

func toolSpecs() []contract.ToolSpec {
	return []contract.ToolSpec{
		{
			Name:    "keygen",
			Summary: "Generate a new .cwmkey X25519 node keypair",
			Usage:   "keygen --name <display_name> --out <file.cwmkey>",
			Run:     runKeygenTool,
		},
		{
			Name:    "pubkey",
			Summary: "Display NodeID, public key, and PeerEntry JSON from a .cwmkey file",
			Usage:   "pubkey <file.cwmkey>",
			Run:     runPubkeyTool,
		},
		{
			Name:    "authorize",
			Summary: "Add an authorized peer to a profile JSONC file (preserving comments)",
			Usage:   "authorize --profile <host.jsonc> [--network <id>] --name <name> (--key <file.cwmkey> | --public-key base64:...) [--publish <pattern>...]",
			Run:     runAuthorizeTool,
		},
		{
			Name:    "revoke",
			Summary: "Disable an authorized peer in a profile JSONC file (preserving comments)",
			Usage:   "revoke --profile <host.jsonc> [--network <id>] --name <name>",
			Run:     runRevokeTool,
		},
	}
}

type keyToolOutput struct {
	Name      string    `json:"name,omitempty"`
	NodeID    string    `json:"node_id"`
	PublicKey string    `json:"public_key"`
	KeyFile   string    `json:"key_file,omitempty"`
	PeerEntry PeerEntry `json:"peer_entry"`
}

func runKeygenTool(tc contract.ToolContext, args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("name", "", "peer display name")
	out := fs.String("out", "", "output .cwmkey file path")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(tc.Stderr, err)
		return 2
	}
	if strings.TrimSpace(*name) == "" || strings.TrimSpace(*out) == "" {
		fmt.Fprintln(tc.Stderr, "usage: keygen --name <display_name> --out <file.cwmkey>")
		return 2
	}

	priv, pub, err := GenerateKeypair()
	if err != nil {
		fmt.Fprintf(tc.Stderr, "keygen failed: %v\n", err)
		return 1
	}
	if err := WriteKeyFile(*out, *name, priv); err != nil {
		fmt.Fprintf(tc.Stderr, "write key file: %v\n", err)
		return 1
	}

	pubStr := EncodeKey(pub)
	nodeID := string(DeriveNodeID(pub))
	allowRelay := true
	res := keyToolOutput{
		Name:      *name,
		NodeID:    nodeID,
		PublicKey: pubStr,
		KeyFile:   *out,
		PeerEntry: PeerEntry{
			Name:       *name,
			PublicKey:  pubStr,
			AllowRelay: &allowRelay,
		},
	}
	printKeyOutput(tc, res)
	return 0
}

func runPubkeyTool(tc contract.ToolContext, args []string) int {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(tc.Stderr, err)
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(tc.Stderr, "usage: pubkey <file.cwmkey>")
		return 2
	}
	keyPath := fs.Arg(0)
	_, pub, name, _, err := LoadKeyFile(keyPath)
	if err != nil {
		fmt.Fprintf(tc.Stderr, "load key file: %v\n", err)
		return 2
	}

	pubStr := EncodeKey(pub)
	nodeID := string(DeriveNodeID(pub))
	allowRelay := true
	res := keyToolOutput{
		Name:      name,
		NodeID:    nodeID,
		PublicKey: pubStr,
		KeyFile:   keyPath,
		PeerEntry: PeerEntry{
			Name:       name,
			PublicKey:  pubStr,
			AllowRelay: &allowRelay,
		},
	}
	printKeyOutput(tc, res)
	return 0
}

func printKeyOutput(tc contract.ToolContext, res keyToolOutput) {
	if tc.JSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(tc.Stdout, string(b))
		return
	}
	entryJSON, _ := json.Marshal(res.PeerEntry)
	fmt.Fprintf(tc.Stdout, "NodeID:     %s\nPublicKey:  %s\nPeerEntry:  %s\n", res.NodeID, res.PublicKey, string(entryJSON))
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runAuthorizeTool(tc contract.ToolContext, args []string) int {
	fs := flag.NewFlagSet("authorize", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	profilePath := fs.String("profile", "", "host profile JSONC path")
	networkID := fs.String("network", "", "target network id (optional)")
	name := fs.String("name", "", "peer display name")
	keyFile := fs.String("key", "", ".cwmkey file path")
	pubKeyArg := fs.String("public-key", "", "public key (base64:...)")
	allowRelay := fs.Bool("allow-relay", true, "allow relay")
	var publishPatterns stringSliceFlag
	fs.Var(&publishPatterns, "publish", "publish_services pattern (repeatable)")

	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(tc.Stderr, err)
		return 2
	}
	if *profilePath == "" || *name == "" || (*keyFile == "" && *pubKeyArg == "") || (*keyFile != "" && *pubKeyArg != "") {
		fmt.Fprintln(tc.Stderr, "usage: authorize --profile <host.jsonc> [--network <id>] --name <name> (--key <file.cwmkey> | --public-key base64:...) [--publish <pattern>...]")
		return 2
	}
	if tc.PatchJSONC == nil {
		fmt.Fprintln(tc.Stderr, "PatchJSONC hook not provided")
		return 1
	}

	var pubStr string
	if *keyFile != "" {
		_, pub, _, _, err := LoadKeyFile(*keyFile)
		if err != nil {
			fmt.Fprintf(tc.Stderr, "load key file: %v\n", err)
			return 2
		}
		pubStr = EncodeKey(pub)
	} else {
		if _, err := DecodeKey(*pubKeyArg); err != nil {
			fmt.Fprintf(tc.Stderr, "invalid public-key: %v\n", err)
			return 2
		}
		pubStr = *pubKeyArg
	}

	raw, err := os.ReadFile(*profilePath)
	if err != nil {
		fmt.Fprintf(tc.Stderr, "read profile: %v\n", err)
		return 2
	}
	std, err := hujson.Standardize(raw)
	if err != nil {
		fmt.Fprintf(tc.Stderr, "parse profile JSONC: %v\n", err)
		return 2
	}

	netIdx, authCfg, hasConfig, hasPeers, err := inspectProfileNetwork(std, *networkID)
	if err != nil {
		fmt.Fprintln(tc.Stderr, err)
		return 2
	}
	_ = authCfg

	entry := PeerEntry{
		Name:            *name,
		PublicKey:       pubStr,
		PublishServices: []string(publishPatterns),
		AllowRelay:      allowRelay,
	}

	type patchOp struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value"`
	}
	var ops []patchOp
	base := fmt.Sprintf("/networks/%d/auth", netIdx)
	if !hasConfig {
		ops = append(ops, patchOp{
			Op:   "add",
			Path: base + "/config",
			Value: map[string]any{
				"authorized_peers": []PeerEntry{entry},
			},
		})
	} else if !hasPeers {
		ops = append(ops, patchOp{
			Op:    "add",
			Path:  base + "/config/authorized_peers",
			Value: []PeerEntry{entry},
		})
	} else {
		ops = append(ops, patchOp{
			Op:    "add",
			Path:  base + "/config/authorized_peers/-",
			Value: entry,
		})
	}

	patchBytes, err := json.Marshal(ops)
	if err != nil {
		fmt.Fprintln(tc.Stderr, err)
		return 1
	}
	if err := tc.PatchJSONC(*profilePath, patchBytes); err != nil {
		fmt.Fprintf(tc.Stderr, "patch profile: %v\n", err)
		return 1
	}

	if tc.JSON {
		out, _ := json.MarshalIndent(map[string]any{
			"authorized": true,
			"profile":    *profilePath,
			"network":    netIdx,
			"peer":       entry,
		}, "", "  ")
		fmt.Fprintln(tc.Stdout, string(out))
	} else {
		fmt.Fprintf(tc.Stdout, "Authorized peer %q (%s) in %s\n", *name, pubStr, *profilePath)
	}
	return 0
}

func runRevokeTool(tc contract.ToolContext, args []string) int {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	profilePath := fs.String("profile", "", "host profile JSONC path")
	networkID := fs.String("network", "", "target network id (optional)")
	name := fs.String("name", "", "peer display name to revoke")

	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(tc.Stderr, err)
		return 2
	}
	if *profilePath == "" || *name == "" {
		fmt.Fprintln(tc.Stderr, "usage: revoke --profile <host.jsonc> [--network <id>] --name <name>")
		return 2
	}
	if tc.PatchJSONC == nil {
		fmt.Fprintln(tc.Stderr, "PatchJSONC hook not provided")
		return 1
	}

	raw, err := os.ReadFile(*profilePath)
	if err != nil {
		fmt.Fprintf(tc.Stderr, "read profile: %v\n", err)
		return 2
	}
	std, err := hujson.Standardize(raw)
	if err != nil {
		fmt.Fprintf(tc.Stderr, "parse profile JSONC: %v\n", err)
		return 2
	}

	netIdx, authCfg, hasConfig, hasPeers, err := inspectProfileNetwork(std, *networkID)
	if err != nil {
		fmt.Fprintln(tc.Stderr, err)
		return 2
	}
	if !hasConfig || !hasPeers {
		fmt.Fprintf(tc.Stderr, "peer %q not found in authorized_peers\n", *name)
		return 2
	}

	rawPeers, _ := authCfg["authorized_peers"].([]any)
	peerIdx := -1
	for i, item := range rawPeers {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if n, _ := obj["name"].(string); n == *name {
			peerIdx = i
			break
		}
	}
	if peerIdx < 0 {
		fmt.Fprintf(tc.Stderr, "peer %q not found in authorized_peers\n", *name)
		return 2
	}

	ops := []map[string]any{
		{
			"op":    "add",
			"path":  fmt.Sprintf("/networks/%d/auth/config/authorized_peers/%d/disabled", netIdx, peerIdx),
			"value": true,
		},
	}
	patchBytes, err := json.Marshal(ops)
	if err != nil {
		fmt.Fprintln(tc.Stderr, err)
		return 1
	}
	if err := tc.PatchJSONC(*profilePath, patchBytes); err != nil {
		fmt.Fprintf(tc.Stderr, "patch profile: %v\n", err)
		return 1
	}

	if tc.JSON {
		out, _ := json.MarshalIndent(map[string]any{
			"revoked": true,
			"profile": *profilePath,
			"network": netIdx,
			"name":    *name,
		}, "", "  ")
		fmt.Fprintln(tc.Stdout, string(out))
	} else {
		fmt.Fprintf(tc.Stdout, "Revoked peer %q in %s\n", *name, *profilePath)
	}
	return 0
}

func inspectProfileNetwork(stdJSON []byte, networkID string) (netIdx int, authCfg map[string]any, hasConfig bool, hasPeers bool, err error) {
	var root map[string]any
	if err := json.Unmarshal(stdJSON, &root); err != nil {
		return 0, nil, false, false, fmt.Errorf("decode profile: %w", err)
	}
	nets, ok := root["networks"].([]any)
	if !ok || len(nets) == 0 {
		return 0, nil, false, false, fmt.Errorf("profile has no networks")
	}

	netIdx = -1
	if networkID == "" {
		netIdx = 0
	} else {
		for i, item := range nets {
			if m, ok := item.(map[string]any); ok {
				if id, _ := m["id"].(string); id == networkID {
					netIdx = i
					break
				}
			}
		}
	}
	if netIdx < 0 || netIdx >= len(nets) {
		return 0, nil, false, false, fmt.Errorf("network %q not found", networkID)
	}
	netObj, ok := nets[netIdx].(map[string]any)
	if !ok {
		return 0, nil, false, false, fmt.Errorf("invalid network[%d] object", netIdx)
	}
	authObj, ok := netObj["auth"].(map[string]any)
	if !ok {
		return 0, nil, false, false, fmt.Errorf("network[%d] missing auth", netIdx)
	}
	cfgRaw, ok := authObj["config"]
	if !ok || cfgRaw == nil {
		return netIdx, nil, false, false, nil
	}
	authCfg, ok = cfgRaw.(map[string]any)
	if !ok {
		return 0, nil, false, false, fmt.Errorf("network[%d].auth.config is not an object", netIdx)
	}
	peersRaw, hasPeers := authCfg["authorized_peers"]
	if !hasPeers || peersRaw == nil {
		return netIdx, authCfg, true, false, nil
	}
	return netIdx, authCfg, true, true, nil
}
