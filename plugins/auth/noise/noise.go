package noiseauth

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"github.com/flynn/noise"
	"github.com/tailscale/hujson"
)

const (
	PluginType      = "auth.noise"
	RosterNamespace = "auth.noise.roster.v1"

	defaultHandshakeTimeout = 5 * time.Second
	retransmitInitial       = 400 * time.Millisecond
	retransmitMax           = 2 * time.Second
	respCacheTTL            = 10 * time.Second
	ephemLRUTTL             = 120 * time.Second
	ephemLRUMaxEntries      = 16384
)

var (
	noisePrologue = []byte("cwm/1 auth.noise")
	cipherSuite   = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryAuth,
		Summary:   "Noise_IK_25519_ChaChaPoly_SHA256 mutual authentication and per-link AEAD encryption",
		NewConfig: func() any { return defaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
		Tools:     toolSpecs(),
	})
}

// PeerEntry describes a pinned trusted host or authorized peer.
type PeerEntry struct {
	Name            string   `json:"name" jsonschema:"required,description=展示名，如 玩家B"`
	PublicKey       string   `json:"public_key" jsonschema:"required,pattern=^base64:[A-Za-z0-9+/]{43}=$,description=X25519 公钥（base64:<32字节>）"`
	PublishServices []string `json:"publish_services,omitempty" jsonschema:"description=允许发布的 ServiceID 通配模式；空=不允许发布"`
	AllowRelay      *bool    `json:"allow_relay,omitempty" jsonschema:"default=true,description=是否允许中继"`
	Disabled        bool     `json:"disabled,omitempty" jsonschema:"description=吊销：保留条目但拒绝接入"`
}

// IsAllowRelay returns true if AllowRelay is nil or *AllowRelay is true.
func (e PeerEntry) IsAllowRelay() bool {
	return e.AllowRelay == nil || *e.AllowRelay
}

// Config configures auth.noise.
type Config struct {
	KeyFile             schema.FilePath `json:"key_file" jsonschema:"required,description=本节点私钥文件"`
	TrustedHosts        []PeerEntry     `json:"trusted_hosts,omitempty" jsonschema:"description=本节点作为客户端时信任的房主/锚点（公钥钉扎）"`
	AuthorizedPeers     []PeerEntry     `json:"authorized_peers,omitempty" jsonschema:"description=本节点作为房主时允许接入的对端"`
	AuthorizedPeersFile schema.FilePath `json:"authorized_peers_file,omitempty" jsonschema:"description=可选：外部 JSONC 文件（PeerEntry 数组）与 authorized_peers 合并"`
	ShareRoster         bool            `json:"share_roster,omitempty" jsonschema:"default=true,description=是否向已连接授权对端下发名册"`
	AcceptRoster        bool            `json:"accept_roster,omitempty" jsonschema:"default=true,description=是否采纳锚点下发的名册"`
	HandshakeTimeout    schema.Duration `json:"handshake_timeout,omitempty" jsonschema:"default=5s,description=握手超时时间"`
}

func defaultConfig() *Config {
	return &Config{
		ShareRoster:      true,
		AcceptRoster:     true,
		HandshakeTimeout: schema.Duration(defaultHandshakeTimeout),
	}
}

// Validate validates Config.
func (c *Config) Validate() error {
	if c.KeyFile == "" {
		return errors.New("auth.noise: key_file is required")
	}
	if c.HandshakeTimeout < 0 {
		return errors.New("auth.noise: handshake_timeout must be non-negative")
	}
	seen := make(map[[32]byte]string)
	checkEntries := func(section string, entries []PeerEntry) error {
		for i, e := range entries {
			if e.Name == "" {
				return fmt.Errorf("auth.noise: %s[%d].name is required", section, i)
			}
			pub, err := DecodeKey(e.PublicKey)
			if err != nil {
				return fmt.Errorf("auth.noise: %s[%d].public_key: %w", section, i, err)
			}
			if prev, dup := seen[pub]; dup {
				return fmt.Errorf("auth.noise: duplicate public_key in %s[%d] (already listed in %s)", section, i, prev)
			}
			seen[pub] = fmt.Sprintf("%s[%d]", section, i)
		}
		return nil
	}
	if err := checkEntries("trusted_hosts", c.TrustedHosts); err != nil {
		return err
	}
	if err := checkEntries("authorized_peers", c.AuthorizedPeers); err != nil {
		return err
	}
	return nil
}

type peerRecord struct {
	identity model.PeerIdentity
	pubKey   [32]byte
	disabled bool
	isStatic bool
}

type rosterMessage struct {
	Version uint64        `json:"version"`
	Peers   []rosterEntry `json:"peers"`
}

type rosterEntry struct {
	Name            string   `json:"name"`
	PublicKey       string   `json:"public_key"`
	PublishServices []string `json:"publish_services,omitempty"`
	AllowRelay      bool     `json:"allow_relay"`
}

// Plugin implements contract.AuthenticatorPlugin, Provisioner, Reloadable, HostBinder, Starter, Stopper.
type Plugin struct {
	mu           sync.RWMutex
	cfg          Config
	logger       *slog.Logger
	host         contract.NetworkHost
	localPriv    [32]byte
	localPub     [32]byte
	localIdent   model.PeerIdentity
	provisioned  bool
	staticPeers    map[model.NodeID]peerRecord
	trustedList    []peerRecord
	authPeerList   []peerRecord
	rosterByAnchor map[model.NodeID]map[model.NodeID]peerRecord
	rosterPeers    map[model.NodeID]peerRecord
	rosterVer      map[model.NodeID]uint64
	localRosterV   uint64

	replay *replayGuard

	runMu      sync.Mutex
	started    bool
	runCtx     context.Context
	unregSig   func()
	unsubEv    func()
	cancelFunc context.CancelFunc
	wg         sync.WaitGroup
}

var _ contract.Reloadable = (*Plugin)(nil)

// New creates a new auth.noise plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg:            *defaultConfig(),
		logger:         slog.Default(),
		staticPeers:    make(map[model.NodeID]peerRecord),
		rosterByAnchor: make(map[model.NodeID]map[model.NodeID]peerRecord),
		rosterPeers:    make(map[model.NodeID]peerRecord),
		rosterVer:      make(map[model.NodeID]uint64),
		replay:         newReplayGuard(time.Now),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

// BindNetworkHost binds NetworkHost.
func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

type preparedAuthState struct {
	cfg         Config
	logger      *slog.Logger
	priv        [32]byte
	pub         [32]byte
	localIdent  model.PeerIdentity
	staticMap   map[model.NodeID]peerRecord
	trustedList []peerRecord
	authList    []peerRecord
}

func prepareAuthState(ctx contract.ProvisionContext, rawCfg any, fallbackLogger *slog.Logger) (*preparedAuthState, error) {
	var cfg Config
	switch v := rawCfg.(type) {
	case nil:
		cfg = *defaultConfig()
	case *Config:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultConfig()
		}
	case Config:
		cfg = v
	default:
		return nil, fmt.Errorf("auth.noise: unexpected config type %T", rawCfg)
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = schema.Duration(defaultHandshakeTimeout)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	logger := ctx.Logger
	if logger == nil {
		logger = fallbackLogger
	}
	if logger == nil {
		logger = slog.Default()
	}

	resolve := func(fp schema.FilePath) string {
		if ctx.ResolvePath != nil {
			return ctx.ResolvePath(fp)
		}
		return string(fp)
	}

	keyPath := resolve(cfg.KeyFile)
	priv, pub, keyName, mode, err := LoadKeyFile(keyPath)
	if err != nil {
		return nil, contract.WrapAuthError("bad_credentials", err)
	}
	if runtime.GOOS != "windows" && mode&0o077 != 0 {
		logger.Warn("node key file permissions are too open; recommend 0600", "key_file", keyPath, "mode", fmt.Sprintf("%04o", mode))
	}

	localNodeID := DeriveNodeID(pub)
	localIdent := model.PeerIdentity{
		NodeID:      localNodeID,
		DisplayName: keyName,
	}

	var allAuthPeers []PeerEntry
	allAuthPeers = append(allAuthPeers, cfg.AuthorizedPeers...)
	if cfg.AuthorizedPeersFile != "" {
		extPath := resolve(cfg.AuthorizedPeersFile)
		extEntries, err := loadPeersFile(extPath)
		if err != nil {
			return nil, contract.WrapAuthError("bad_credentials", err)
		}
		allAuthPeers = append(allAuthPeers, extEntries...)
	}

	staticMap := make(map[model.NodeID]peerRecord)
	seenPub := make(map[[32]byte]bool)
	var trustedList []peerRecord
	var authList []peerRecord

	for _, e := range cfg.TrustedHosts {
		pPub, err := DecodeKey(e.PublicKey)
		if err != nil {
			return nil, err
		}
		if seenPub[pPub] {
			return nil, fmt.Errorf("auth.noise: duplicate public key for %q", e.Name)
		}
		seenPub[pPub] = true
		nid := DeriveNodeID(pPub)
		rec := peerRecord{
			identity: model.PeerIdentity{
				NodeID:      nid,
				DisplayName: e.Name,
				Grants: model.PeerGrants{
					PublishServices: []string{"*"},
					AllowRelay:      true,
					IsAnchor:        true,
				},
			},
			pubKey:   pPub,
			disabled: e.Disabled,
			isStatic: true,
		}
		staticMap[nid] = rec
		trustedList = append(trustedList, rec)
	}

	for _, e := range allAuthPeers {
		pPub, err := DecodeKey(e.PublicKey)
		if err != nil {
			return nil, err
		}
		if seenPub[pPub] {
			return nil, fmt.Errorf("auth.noise: duplicate public key for %q", e.Name)
		}
		seenPub[pPub] = true
		nid := DeriveNodeID(pPub)
		rec := peerRecord{
			identity: model.PeerIdentity{
				NodeID:      nid,
				DisplayName: e.Name,
				Grants: model.PeerGrants{
					PublishServices: slices.Clone(e.PublishServices),
					AllowRelay:      e.IsAllowRelay(),
					IsAnchor:        false,
				},
			},
			pubKey:   pPub,
			disabled: e.Disabled,
			isStatic: true,
		}
		staticMap[nid] = rec
		authList = append(authList, rec)
	}

	return &preparedAuthState{
		cfg:         cfg,
		logger:      logger,
		priv:        priv,
		pub:         pub,
		localIdent:  localIdent,
		staticMap:   staticMap,
		trustedList: trustedList,
		authList:    authList,
	}, nil
}

// Provision loads the local .cwmkey and builds the static peer authorization table.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	st, err := prepareAuthState(ctx, rawCfg, nil)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = st.cfg
	p.logger = st.logger
	p.localPriv = st.priv
	p.localPub = st.pub
	p.localIdent = st.localIdent
	p.staticPeers = st.staticMap
	p.trustedList = st.trustedList
	p.authPeerList = st.authList
	p.rosterByAnchor = make(map[model.NodeID]map[model.NodeID]peerRecord)
	p.rosterPeers = make(map[model.NodeID]peerRecord)
	p.rosterVer = make(map[model.NodeID]uint64)
	p.localRosterV++
	p.provisioned = true
	p.mu.Unlock()

	st.logger.Info("auth.noise provisioned",
		"peer", st.localIdent.NodeID,
		"public_key", EncodeKey(st.pub),
		"trusted_hosts", len(st.trustedList),
		"authorized_peers", len(st.authList))
	return nil
}

// Reload atomically reloads key_file, authorized_peers, authorized_peers_file, trusted_hosts,
// roster settings, and handshake_timeout. If the derived local NodeID changed, returns
// contract.ErrReloadRequiresRestart without mutating state.
func (p *Plugin) Reload(ctx contract.ProvisionContext, rawCfg any) error {
	p.mu.RLock()
	curLogger := p.logger
	wasProvisioned := p.provisioned
	curNodeID := p.localIdent.NodeID
	p.mu.RUnlock()

	st, err := prepareAuthState(ctx, rawCfg, curLogger)
	if err != nil {
		return err
	}
	if wasProvisioned && st.localIdent.NodeID != curNodeID {
		st.logger.Warn("auth.noise local identity key changed; requires network restart",
			"old_peer", curNodeID,
			"new_peer", st.localIdent.NodeID)
		return contract.ErrReloadRequiresRestart
	}

	p.mu.Lock()
	oldAuthList := p.authPeerList
	oldShare := p.cfg.ShareRoster
	p.cfg = st.cfg
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	p.localPriv = st.priv
	p.localPub = st.pub
	p.localIdent = st.localIdent
	p.staticPeers = st.staticMap
	p.trustedList = st.trustedList
	p.authPeerList = st.authList
	p.provisioned = true
	if !st.cfg.AcceptRoster {
		p.rosterByAnchor = make(map[model.NodeID]map[model.NodeID]peerRecord)
		p.rosterPeers = make(map[model.NodeID]peerRecord)
		p.rosterVer = make(map[model.NodeID]uint64)
	} else {
		// Prune any roster entries and version tracking learned from anchors that were removed or disabled.
		for anchorID := range p.rosterByAnchor {
			rec, ok := p.staticPeers[anchorID]
			if !ok || rec.disabled || !rec.identity.Grants.IsAnchor {
				delete(p.rosterByAnchor, anchorID)
				delete(p.rosterVer, anchorID)
			}
		}
		for anchorID := range p.rosterVer {
			rec, ok := p.staticPeers[anchorID]
			if !ok || rec.disabled || !rec.identity.Grants.IsAnchor {
				delete(p.rosterVer, anchorID)
			}
		}
		p.rebuildRosterPeersLocked()
	}
	rosterChanged := !enabledRosterEqual(oldAuthList, st.authList)
	if rosterChanged {
		p.localRosterV++
	}
	newRosterV := p.localRosterV
	h := p.host
	logger := p.logger
	hasAuthPeers := len(st.authList) > 0
	shouldBroadcast := st.cfg.ShareRoster && hasAuthPeers && (rosterChanged || !oldShare)
	p.mu.Unlock()

	p.runMu.Lock()
	started := p.started
	if started && h != nil {
		if st.cfg.AcceptRoster && p.unregSig == nil {
			p.unregSig = h.RegisterSignalHandler(RosterNamespace, p.handleRosterSignal)
		} else if !st.cfg.AcceptRoster && p.unregSig != nil {
			p.unregSig()
			p.unregSig = nil
		}

		if st.cfg.ShareRoster && hasAuthPeers && p.unsubEv == nil {
			p.startShareRosterLoopLocked(h)
		} else if (!st.cfg.ShareRoster || !hasAuthPeers) && p.unsubEv != nil {
			p.unsubEv()
			p.unsubEv = nil
		}
	}
	p.runMu.Unlock()

	if started && shouldBroadcast && h != nil {
		baseCtx := ctx.Context
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		bCtx, cancel := context.WithTimeout(baseCtx, 2*time.Second)
		sent := 0
		for _, si := range h.Sessions() {
			if si.Peer.NodeID != "" && p.sendRosterToPeer(bCtx, h, si.Peer.NodeID) {
				sent++
			}
		}
		cancel()
		if logger != nil {
			logger.Info("auth.noise broadcasted updated roster",
				"roster_version", newRosterV,
				"recipients", sent)
		}
	}

	if logger != nil {
		logger.Info("auth.noise configuration reloaded",
			"peer", st.localIdent.NodeID,
			"trusted_hosts", len(st.trustedList),
			"authorized_peers", len(st.authList),
			"roster_version", newRosterV,
			"roster_changed", rosterChanged)
	}
	return nil
}

func enabledRosterEqual(a, b []peerRecord) bool {
	extract := func(list []peerRecord) []rosterEntry {
		out := make([]rosterEntry, 0, len(list))
		for _, r := range list {
			if r.disabled {
				continue
			}
			pubs := slices.Clone(r.identity.Grants.PublishServices)
			slices.Sort(pubs)
			out = append(out, rosterEntry{
				Name:            r.identity.DisplayName,
				PublicKey:       EncodeKey(r.pubKey),
				PublishServices: pubs,
				AllowRelay:      r.identity.Grants.AllowRelay,
			})
		}
		slices.SortFunc(out, func(x, y rosterEntry) int {
			if x.PublicKey < y.PublicKey {
				return -1
			}
			if x.PublicKey > y.PublicKey {
				return 1
			}
			return 0
		})
		return out
	}
	ea := extract(a)
	eb := extract(b)
	if len(ea) != len(eb) {
		return false
	}
	for i := range ea {
		if ea[i].Name != eb[i].Name ||
			ea[i].PublicKey != eb[i].PublicKey ||
			ea[i].AllowRelay != eb[i].AllowRelay ||
			!slices.Equal(ea[i].PublishServices, eb[i].PublishServices) {
			return false
		}
	}
	return true
}

func loadPeersFile(path string) ([]PeerEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("auth.noise: read authorized_peers_file %q: %w", path, err)
	}
	std, err := hujson.Standardize(raw)
	if err != nil {
		return nil, fmt.Errorf("auth.noise: parse authorized_peers_file %q: %w", path, err)
	}
	var entries []PeerEntry
	if err := json.Unmarshal(std, &entries); err != nil {
		return nil, fmt.Errorf("auth.noise: decode authorized_peers_file %q: %w", path, err)
	}
	for i, e := range entries {
		if e.Name == "" {
			return nil, fmt.Errorf("auth.noise: %s[%d].name is required", path, i)
		}
		if _, err := DecodeKey(e.PublicKey); err != nil {
			return nil, fmt.Errorf("auth.noise: %s[%d].public_key: %w", path, i, err)
		}
	}
	return entries, nil
}

// LocalIdentity returns the derived NodeID and display name.
func (p *Plugin) LocalIdentity() model.PeerIdentity {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.localIdent
}

// PublicKey implements contract.PublicKeyProvider, returning the base64-encoded
// local public key when provisioned, or "".
func (p *Plugin) PublicKey() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.provisioned {
		return ""
	}
	return EncodeKey(p.localPub)
}

// HandshakeTimeout returns the configured handshake timeout duration.
func (p *Plugin) HandshakeTimeout() time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfg.HandshakeTimeout.AsDuration()
}

// LookupPeer returns the authorized PeerIdentity for id if present and not disabled.
func (p *Plugin) LookupPeer(id model.NodeID) (model.PeerIdentity, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if rec, ok := p.staticPeers[id]; ok {
		if rec.disabled {
			return model.PeerIdentity{}, false
		}
		return cloneIdentity(rec.identity), true
	}
	if rec, ok := p.rosterPeers[id]; ok && !rec.disabled {
		return cloneIdentity(rec.identity), true
	}
	return model.PeerIdentity{}, false
}

func cloneIdentity(id model.PeerIdentity) model.PeerIdentity {
	id.Grants.PublishServices = slices.Clone(id.Grants.PublishServices)
	id.Grants.Tags = slices.Clone(id.Grants.Tags)
	return id
}

func (p *Plugin) resolveInitiatorTarget(expected model.NodeID) (peerRecord, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if expected == "" {
		var active []peerRecord
		for _, r := range p.trustedList {
			if !r.disabled {
				active = append(active, r)
			}
		}
		if len(active) == 1 {
			return active[0], nil
		}
		return peerRecord{}, contract.ErrUnknownPeer
	}

	if rec, ok := p.staticPeers[expected]; ok {
		if rec.disabled {
			return peerRecord{}, contract.ErrUnauthorized
		}
		return rec, nil
	}
	if rec, ok := p.rosterPeers[expected]; ok {
		if rec.disabled {
			return peerRecord{}, contract.ErrUnauthorized
		}
		return rec, nil
	}
	return peerRecord{}, contract.ErrUnknownPeer
}

func (p *Plugin) checkResponderPeer(id model.NodeID) (peerRecord, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if rec, ok := p.staticPeers[id]; ok {
		if rec.disabled {
			return peerRecord{}, false
		}
		return rec, true
	}
	if rec, ok := p.rosterPeers[id]; ok && !rec.disabled {
		return rec, true
	}
	return peerRecord{}, false
}

// Initiate performs the Noise_IK initiator handshake over raw.
func (p *Plugin) Initiate(ctx context.Context, raw contract.FrameCarrier, meta *model.LinkMeta, req contract.InitiatorRequest) (*contract.HandshakeResult, error) {
	if raw == nil || meta == nil {
		return nil, errors.New("auth.noise: nil carrier or metadata")
	}

	p.mu.RLock()
	if !p.provisioned {
		p.mu.RUnlock()
		return nil, contract.NewAuthError("bad_credentials", "auth.noise: plugin not provisioned")
	}
	priv := p.localPriv
	pub := p.localPub
	timeout := p.cfg.HandshakeTimeout.AsDuration()
	logger := p.logger
	p.mu.RUnlock()

	target, err := p.resolveInitiatorTarget(req.ExpectedPeer)
	if err != nil {
		if logger != nil {
			logger.Warn("noise initiator target resolution failed",
				"peer", req.ExpectedPeer,
				"link_id", meta.LinkID(),
				"remote", meta.EffectiveRemote().String(),
				"err", err)
		}
		return nil, err
	}

	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var hsIDBytes [4]byte
	if _, err := rand.Read(hsIDBytes[:]); err != nil {
		return nil, err
	}
	hsID := binary.BigEndian.Uint32(hsIDBytes[:])

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Random:        rand.Reader,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		Prologue:      noisePrologue,
		StaticKeypair: noise.DHKey{Private: priv[:], Public: pub[:]},
		PeerStatic:    target.pubKey[:],
	})
	if err != nil {
		return nil, contract.WrapAuthError("protocol_error", err)
	}

	msg1, _, _, err := hs.WriteMessage(nil, req.Payload)
	if err != nil {
		return nil, contract.WrapAuthError("protocol_error", err)
	}

	hsInitBytes := make([]byte, 5+len(msg1))
	hsInitBytes[0] = frameTypeHSInit
	binary.BigEndian.PutUint32(hsInitBytes[1:5], hsID)
	copy(hsInitBytes[5:], msg1)

	sendInit := func() error {
		b := model.AcquireBuffer(len(hsInitBytes))
		copy(b.Bytes(), hsInitBytes)
		return raw.SendFrame(ctx, b)
	}

	if err := sendInit(); err != nil {
		return nil, mapTimeoutOrErr(ctx, err)
	}

	unreliable := meta.Capabilities().NativeReliability == model.ReliabilityUnreliablePacket
	var res *contract.HandshakeResult
	if unreliable {
		res, err = p.initiateUnreliable(ctx, raw, meta, hs, hsID, target.identity, sendInit, logger)
	} else {
		res, err = p.initiateReliable(ctx, raw, meta, hs, hsID, target.identity, logger)
	}
	if err != nil {
		if logger != nil {
			logger.Debug("noise initiator handshake failed",
				"peer", target.identity.NodeID,
				"link_id", meta.LinkID(),
				"remote", meta.EffectiveRemote().String(),
				"err", err)
		}
		return nil, err
	}
	if logger != nil {
		logger.Debug("noise initiator handshake succeeded",
			"peer", target.identity.NodeID,
			"peer_name", target.identity.DisplayName,
			"link_id", meta.LinkID(),
			"remote", meta.EffectiveRemote().String())
	}
	return res, nil
}

func (p *Plugin) initiateReliable(
	ctx context.Context,
	raw contract.FrameCarrier,
	meta *model.LinkMeta,
	hs *noise.HandshakeState,
	hsID uint32,
	peerIdent model.PeerIdentity,
	logger *slog.Logger,
) (*contract.HandshakeResult, error) {
	for {
		buf, err := raw.RecvFrame(ctx)
		if err != nil {
			return nil, mapTimeoutOrErr(ctx, err)
		}
		res, done, err := p.processInitResponse(buf, meta, hs, hsID, raw, peerIdent, model.ReliabilityOrderedStream, logger)
		if err != nil {
			return nil, err
		}
		if done {
			return res, nil
		}
	}
}

func (p *Plugin) initiateUnreliable(
	ctx context.Context,
	raw contract.FrameCarrier,
	meta *model.LinkMeta,
	hs *noise.HandshakeState,
	hsID uint32,
	peerIdent model.PeerIdentity,
	sendInit func() error,
	logger *slog.Logger,
) (*contract.HandshakeResult, error) {
	type recvResult struct {
		buf *model.Buffer
		err error
	}
	recvCh := make(chan recvResult, 1)
	recvCtx, cancelRecv := context.WithCancel(ctx)
	defer cancelRecv()

	go func() {
		for {
			buf, err := raw.RecvFrame(recvCtx)
			select {
			case recvCh <- recvResult{buf: buf, err: err}:
			case <-recvCtx.Done():
				if buf != nil {
					buf.Release()
				}
				return
			}
			if err != nil {
				return
			}
		}
	}()

	backoff := retransmitInitial
	timer := time.NewTimer(backoff)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, mapTimeoutOrErr(ctx, ctx.Err())

		case <-timer.C:
			if logger != nil {
				logger.Debug("retransmitting noise HS_INIT",
					"peer", peerIdent.NodeID,
					"link_id", meta.LinkID(),
					"remote", meta.EffectiveRemote().String(),
					"backoff_ms", backoff.Milliseconds())
			}
			if err := sendInit(); err != nil {
				return nil, mapTimeoutOrErr(ctx, err)
			}
			backoff *= 2
			if backoff > retransmitMax {
				backoff = retransmitMax
			}
			timer.Reset(backoff)

		case r := <-recvCh:
			if r.err != nil {
				return nil, mapTimeoutOrErr(ctx, r.err)
			}
			res, done, err := p.processInitResponse(r.buf, meta, hs, hsID, raw, peerIdent, model.ReliabilityUnreliablePacket, logger)
			if err != nil {
				return nil, err
			}
			if done {
				return res, nil
			}
		}
	}
}

func (p *Plugin) processInitResponse(
	buf *model.Buffer,
	meta *model.LinkMeta,
	hs *noise.HandshakeState,
	hsID uint32,
	raw contract.FrameCarrier,
	peerIdent model.PeerIdentity,
	rel model.ReliabilityKind,
	logger *slog.Logger,
) (*contract.HandshakeResult, bool, error) {
	defer buf.Release()
	data := buf.Bytes()
	if len(data) < 5 {
		if rel == model.ReliabilityOrderedStream {
			return nil, false, contract.NewAuthError("protocol_error", "auth.noise: truncated handshake frame")
		}
		return nil, false, nil
	}
	gotID := binary.BigEndian.Uint32(data[1:5])
	if gotID != hsID {
		return nil, false, nil
	}

	switch data[0] {
	case frameTypeHSReject:
		if len(data) < 6 {
			return nil, false, contract.NewAuthError("protocol_error", "auth.noise: truncated HS_REJECT")
		}
		codeLen := int(data[5])
		if len(data) < 6+codeLen {
			return nil, false, contract.NewAuthError("protocol_error", "auth.noise: truncated HS_REJECT code")
		}
		code := string(data[6 : 6+codeLen])
		if logger != nil {
			logger.Warn("noise initiator handshake rejected by peer",
				"peer", peerIdent.NodeID,
				"link_id", meta.LinkID(),
				"remote", meta.EffectiveRemote().String(),
				"code", code)
		}
		if code == "unauthorized" {
			return nil, false, contract.ErrUnauthorized
		}
		return nil, false, contract.NewAuthError(code, fmt.Sprintf("auth.noise: rejected by peer (%s)", code))

	case frameTypeHSResp:
		peerPayload, sendCS, recvCS, err := hs.ReadMessage(nil, data[5:])
		if err != nil {
			return nil, false, contract.WrapAuthError("protocol_error", fmt.Errorf("auth.noise: invalid HS_RESP: %w", err))
		}
		if origin := buf.Origin(); origin != nil {
			if rc, ok := raw.(contract.RoamingCarrier); ok {
				rc.CommitOrigin(origin)
			}
		}
		sec := newSecureCarrier(raw, sendCS, recvCS, rel, nil, logger, peerIdent.NodeID)
		return &contract.HandshakeResult{
			Peer:        cloneIdentity(peerIdent),
			PeerPayload: peerPayload,
			Secured:     sec,
		}, true, nil

	default:
		return nil, false, nil
	}
}

// Respond performs the Noise_IK responder handshake over raw.
func (p *Plugin) Respond(ctx context.Context, raw contract.FrameCarrier, meta *model.LinkMeta, policy contract.ResponderPolicy) (*contract.HandshakeResult, error) {
	if raw == nil || meta == nil {
		return nil, errors.New("auth.noise: nil carrier or metadata")
	}

	p.mu.RLock()
	if !p.provisioned {
		p.mu.RUnlock()
		return nil, contract.NewAuthError("bad_credentials", "auth.noise: plugin not provisioned")
	}
	priv := p.localPriv
	pub := p.localPub
	timeout := p.cfg.HandshakeTimeout.AsDuration()
	logger := p.logger
	p.mu.RUnlock()

	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	rel := meta.Capabilities().NativeReliability
	for {
		buf, err := raw.RecvFrame(ctx)
		if err != nil {
			return nil, mapTimeoutOrErr(ctx, err)
		}
		data := buf.Bytes()
		if len(data) < 5+32 || data[0] != frameTypeHSInit {
			buf.Release()
			if rel == model.ReliabilityOrderedStream {
				return nil, contract.NewAuthError("protocol_error", "auth.noise: expected HS_INIT")
			}
			continue
		}

		hsID := binary.BigEndian.Uint32(data[1:5])
		var ephemPub [32]byte
		copy(ephemPub[:], data[5:37])

		if cachedResp, drop := p.replay.check(hsID, ephemPub); drop {
			buf.Release()
			if logger != nil {
				logger.Debug("dropped replayed HS_INIT ephemeral key",
					"link_id", meta.LinkID(),
					"remote", meta.EffectiveRemote().String())
			}
			if rel == model.ReliabilityOrderedStream {
				return nil, contract.NewAuthError("protocol_error", "auth.noise: replayed HS_INIT ephemeral key")
			}
			continue
		} else if len(cachedResp) > 0 {
			// Resend cached HS_RESP without re-running handshake (04 §2.2).
			if logger != nil {
				logger.Debug("resending cached HS_RESP for retransmitted HS_INIT",
					"link_id", meta.LinkID(),
					"remote", meta.EffectiveRemote().String())
			}
			respBuf := model.AcquireBuffer(len(cachedResp))
			copy(respBuf.Bytes(), cachedResp)
			_ = raw.SendFrame(ctx, respBuf)
			buf.Release()
			continue
		}

		hs, err := noise.NewHandshakeState(noise.Config{
			CipherSuite:   cipherSuite,
			Random:        rand.Reader,
			Pattern:       noise.HandshakeIK,
			Initiator:     false,
			Prologue:      noisePrologue,
			StaticKeypair: noise.DHKey{Private: priv[:], Public: pub[:]},
		})
		if err != nil {
			buf.Release()
			return nil, contract.WrapAuthError("protocol_error", err)
		}

		initPayload, _, _, err := hs.ReadMessage(nil, data[5:])
		if err != nil {
			buf.Release()
			if rel == model.ReliabilityOrderedStream {
				return nil, contract.WrapAuthError("protocol_error", fmt.Errorf("auth.noise: invalid HS_INIT: %w", err))
			}
			continue
		}

		peerStaticSlice := hs.PeerStatic()
		if len(peerStaticSlice) != 32 {
			buf.Release()
			return nil, contract.NewAuthError("protocol_error", "auth.noise: missing peer static key")
		}
		var peerStatic [32]byte
		copy(peerStatic[:], peerStaticSlice)
		peerNodeID := DeriveNodeID(peerStatic)

		rec, authorized := p.checkResponderPeer(peerNodeID)
		if !authorized || rec.pubKey != peerStatic {
			if logger != nil {
				logger.Warn("rejected unauthorized peer handshake",
					"peer", peerNodeID,
					"public_key", EncodeKey(peerStatic),
					"link_id", meta.LinkID(),
					"remote", meta.EffectiveRemote().String(),
					"code", "unauthorized")
			}
			p.sendReject(ctx, raw, hsID, "unauthorized")
			buf.Release()
			return nil, contract.ErrUnauthorized
		}

		var respPayload []byte
		if policy.Respond != nil {
			respPayload, err = policy.Respond(cloneIdentity(rec.identity), initPayload)
			if err != nil {
				buf.Release()
				return nil, err
			}
		}

		msg2, recvCS, sendCS, err := hs.WriteMessage(nil, respPayload)
		if err != nil {
			buf.Release()
			return nil, contract.WrapAuthError("protocol_error", err)
		}

		hsRespBytes := make([]byte, 5+len(msg2))
		hsRespBytes[0] = frameTypeHSResp
		binary.BigEndian.PutUint32(hsRespBytes[1:5], hsID)
		copy(hsRespBytes[5:], msg2)

		p.replay.record(hsID, ephemPub, hsRespBytes)

		respBuf := model.AcquireBuffer(len(hsRespBytes))
		copy(respBuf.Bytes(), hsRespBytes)
		if err := raw.SendFrame(ctx, respBuf); err != nil {
			buf.Release()
			return nil, mapTimeoutOrErr(ctx, err)
		}

		if origin := buf.Origin(); origin != nil {
			if rc, ok := raw.(contract.RoamingCarrier); ok {
				rc.CommitOrigin(origin)
			}
		}
		buf.Release()

		onHSInit := func(rCtx context.Context, pkt []byte) {
			if len(pkt) < 5+32 || pkt[0] != frameTypeHSInit {
				return
			}
			gotID := binary.BigEndian.Uint32(pkt[1:5])
			var gotEphem [32]byte
			copy(gotEphem[:], pkt[5:37])
			if cached, _ := p.replay.check(gotID, gotEphem); len(cached) > 0 {
				rb := model.AcquireBuffer(len(cached))
				copy(rb.Bytes(), cached)
				_ = raw.SendFrame(rCtx, rb)
			}
		}

		sec := newSecureCarrier(raw, sendCS, recvCS, rel, onHSInit, logger, rec.identity.NodeID)
		if logger != nil {
			logger.Debug("noise responder handshake succeeded",
				"peer", rec.identity.NodeID,
				"peer_name", rec.identity.DisplayName,
				"link_id", meta.LinkID(),
				"remote", meta.EffectiveRemote().String())
		}
		return &contract.HandshakeResult{
			Peer:        cloneIdentity(rec.identity),
			PeerPayload: initPayload,
			Secured:     sec,
		}, nil
	}
}

func (p *Plugin) sendReject(ctx context.Context, raw contract.FrameCarrier, hsID uint32, code string) {
	if len(code) > 255 {
		code = code[:255]
	}
	b := model.AcquireBuffer(6 + len(code))
	out := b.Bytes()
	out[0] = frameTypeHSReject
	binary.BigEndian.PutUint32(out[1:5], hsID)
	out[5] = byte(len(code))
	copy(out[6:], code)
	_ = raw.SendFrame(ctx, b)
}

func mapTimeoutOrErr(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return contract.WrapAuthError("handshake_timeout", err)
	}
	var ae contract.AuthError
	if errors.As(err, &ae) {
		return err
	}
	return err
}

// Start registers the roster signal handler and subscribes to session events when NetworkHost is bound.
func (p *Plugin) Start(ctx context.Context) error {
	p.runMu.Lock()
	defer p.runMu.Unlock()
	if p.started {
		return nil
	}

	p.mu.RLock()
	h := p.host
	cfg := p.cfg
	hasAuthPeers := len(p.authPeerList) > 0
	p.mu.RUnlock()

	if h == nil {
		p.started = true
		return nil
	}

	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	p.runCtx = runCtx
	p.cancelFunc = cancel

	if cfg.AcceptRoster {
		p.unregSig = h.RegisterSignalHandler(RosterNamespace, p.handleRosterSignal)
	}

	if cfg.ShareRoster && hasAuthPeers {
		p.startShareRosterLoopLocked(h)
	}

	p.started = true
	return nil
}

func (p *Plugin) startShareRosterLoopLocked(h contract.NetworkHost) {
	if p.unsubEv != nil || h == nil || p.runCtx == nil {
		return
	}
	evCh, unsub := h.SubscribeEvents(contract.EventSessionUp)
	p.unsubEv = unsub
	runCtx := p.runCtx
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			select {
			case <-runCtx.Done():
				return
			case ev, ok := <-evCh:
				if !ok {
					return
				}
				if ev.Peer != "" {
					p.sendRosterToPeer(runCtx, h, ev.Peer)
				}
			}
		}
	}()
}

// Stop gracefully stops roster background tasks and unregisters handlers.
func (p *Plugin) Stop(_ context.Context) error {
	p.runMu.Lock()
	if !p.started {
		p.runMu.Unlock()
		return nil
	}
	p.started = false
	cancel := p.cancelFunc
	unreg := p.unregSig
	unsub := p.unsubEv
	p.runCtx = nil
	p.cancelFunc = nil
	p.unregSig = nil
	p.unsubEv = nil
	p.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if unreg != nil {
		unreg()
	}
	if unsub != nil {
		unsub()
	}
	p.wg.Wait()
	return nil
}

func (p *Plugin) sendRosterToPeer(ctx context.Context, h contract.NetworkHost, target model.NodeID) bool {
	p.mu.RLock()
	rec, ok := p.staticPeers[target]
	if !ok || rec.disabled || rec.identity.Grants.IsAnchor || !p.cfg.ShareRoster {
		p.mu.RUnlock()
		return false
	}
	msg := rosterMessage{
		Version: p.localRosterV,
		Peers:   make([]rosterEntry, 0, len(p.authPeerList)),
	}
	for _, ap := range p.authPeerList {
		if ap.disabled {
			continue
		}
		msg.Peers = append(msg.Peers, rosterEntry{
			Name:            ap.identity.DisplayName,
			PublicKey:       EncodeKey(ap.pubKey),
			PublishServices: slices.Clone(ap.identity.Grants.PublishServices),
			AllowRelay:      ap.identity.Grants.AllowRelay,
		})
	}
	logger := p.logger
	p.mu.RUnlock()

	payload, err := json.Marshal(msg)
	if err != nil {
		return false
	}
	if err := h.SendSignal(ctx, target, RosterNamespace, payload); err != nil {
		if logger != nil {
			logger.Debug("failed to send roster to peer", "peer", target, "roster_version", msg.Version, "err", err)
		}
		return false
	}
	if logger != nil {
		logger.Debug("sent roster to peer", "peer", target, "roster_version", msg.Version, "entries", len(msg.Peers))
	}
	return true
}

func (p *Plugin) handleRosterSignal(_ context.Context, msg contract.SignalMessage) {
	var rm rosterMessage
	if err := json.Unmarshal(msg.Payload, &rm); err != nil {
		p.mu.RLock()
		logger := p.logger
		p.mu.RUnlock()
		if logger != nil {
			logger.Warn("rejected malformed roster signal", "peer", msg.From, "err", err)
		}
		return
	}

	p.mu.Lock()
	logger := p.logger
	if !p.cfg.AcceptRoster {
		p.mu.Unlock()
		return
	}
	sender, ok := p.staticPeers[msg.From]
	if !ok || sender.disabled || !sender.identity.Grants.IsAnchor {
		p.mu.Unlock()
		if logger != nil {
			logger.Warn("rejected roster signal from non-anchor or disabled peer", "peer", msg.From)
		}
		return
	}
	curVer := p.rosterVer[msg.From]
	if rm.Version <= curVer {
		p.mu.Unlock()
		if logger != nil {
			logger.Debug("ignored stale roster update", "peer", msg.From, "version", rm.Version, "current_version", curVer)
		}
		return
	}
	p.rosterVer[msg.From] = rm.Version

	nextRoster := make(map[model.NodeID]peerRecord, len(rm.Peers))
	for _, entry := range rm.Peers {
		pub, err := DecodeKey(entry.PublicKey)
		if err != nil {
			continue
		}
		if pub == p.localPub {
			continue
		}
		nid := DeriveNodeID(pub)
		if _, isStatic := p.staticPeers[nid]; isStatic {
			continue
		}
		nextRoster[nid] = peerRecord{
			identity: model.PeerIdentity{
				NodeID:      nid,
				DisplayName: entry.Name,
				Grants: model.PeerGrants{
					PublishServices: slices.Clone(entry.PublishServices),
					AllowRelay:      entry.AllowRelay,
					IsAnchor:        false,
				},
			},
			pubKey: pub,
		}
	}
	if p.rosterByAnchor == nil {
		p.rosterByAnchor = make(map[model.NodeID]map[model.NodeID]peerRecord)
	}
	p.rosterByAnchor[msg.From] = nextRoster
	p.rebuildRosterPeersLocked()
	p.mu.Unlock()

	if logger != nil {
		logger.Info("adopted roster from anchor",
			"peer", msg.From,
			"roster_version", rm.Version,
			"entries", len(nextRoster))
	}
}

func (p *Plugin) rebuildRosterPeersLocked() {
	merged := make(map[model.NodeID]peerRecord)
	for _, anchor := range p.trustedList {
		if anchor.disabled {
			continue
		}
		for nid, rec := range p.rosterByAnchor[anchor.identity.NodeID] {
			if nid == p.localIdent.NodeID {
				continue
			}
			if _, isStatic := p.staticPeers[nid]; isStatic {
				continue
			}
			merged[nid] = rec
		}
	}
	p.rosterPeers = merged
}

// replayGuard maintains the 10s (HandshakeID, ephemPub) HS_RESP cache and
// 120s ephemPub anti-replay LRU cache.
type replayGuard struct {
	mu       sync.Mutex
	nowFunc  func() time.Time
	resp     map[respKey]respEntry
	lruList  *list.List
	lruIndex map[[32]byte]*list.Element
}

type respKey struct {
	hsID     uint32
	ephemPub [32]byte
}

type respEntry struct {
	frame     []byte
	expiresAt time.Time
}

type lruEntry struct {
	ephemPub  [32]byte
	hsID      uint32
	expiresAt time.Time
}

func newReplayGuard(nowFunc func() time.Time) *replayGuard {
	return &replayGuard{
		nowFunc:  nowFunc,
		resp:     make(map[respKey]respEntry),
		lruList:  list.New(),
		lruIndex: make(map[[32]byte]*list.Element),
	}
}

func (g *replayGuard) evictLocked(now time.Time) {
	for k, v := range g.resp {
		if !now.Before(v.expiresAt) {
			delete(g.resp, k)
		}
	}
	for {
		back := g.lruList.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*lruEntry)
		if now.Before(ent.expiresAt) && g.lruList.Len() <= ephemLRUMaxEntries {
			break
		}
		g.lruList.Remove(back)
		delete(g.lruIndex, ent.ephemPub)
	}
}

func (g *replayGuard) check(hsID uint32, ephemPub [32]byte) (cachedResp []byte, drop bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFunc()
	g.evictLocked(now)

	if re, ok := g.resp[respKey{hsID: hsID, ephemPub: ephemPub}]; ok && now.Before(re.expiresAt) {
		return slices.Clone(re.frame), false
	}
	if elem, ok := g.lruIndex[ephemPub]; ok {
		ent := elem.Value.(*lruEntry)
		if now.Before(ent.expiresAt) {
			// Either mismatched HandshakeID or expired 10s response cache within 120s window.
			return nil, true
		}
	}
	return nil, false
}

func (g *replayGuard) record(hsID uint32, ephemPub [32]byte, respFrame []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFunc()
	g.evictLocked(now)

	g.resp[respKey{hsID: hsID, ephemPub: ephemPub}] = respEntry{
		frame:     slices.Clone(respFrame),
		expiresAt: now.Add(respCacheTTL),
	}

	if elem, ok := g.lruIndex[ephemPub]; ok {
		ent := elem.Value.(*lruEntry)
		ent.hsID = hsID
		ent.expiresAt = now.Add(ephemLRUTTL)
		g.lruList.MoveToFront(elem)
		return
	}
	elem := g.lruList.PushFront(&lruEntry{
		ephemPub:  ephemPub,
		hsID:      hsID,
		expiresAt: now.Add(ephemLRUTTL),
	})
	g.lruIndex[ephemPub] = elem
	g.evictLocked(now)
}
