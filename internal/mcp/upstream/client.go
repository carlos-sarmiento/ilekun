// Package upstream is Ilekun's MCP client toward upstream servers: era
// probing, legacy sessions and streams, modern listen streams, and the HTTP
// and stdio transports.
package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// Era is an upstream's protocol generation.
type Era int

const (
	EraUnknown Era = iota
	EraLegacy
	EraModern
)

func (e Era) String() string {
	switch e {
	case EraLegacy:
		return "legacy"
	case EraModern:
		return "modern"
	}
	return "unknown"
}

// SignFunc adds per-request authentication headers to an outgoing HTTP
// request whose body is body. It returns ErrNoSigner when it can't sign.
type SignFunc func(ctx context.Context, req *http.Request, body []byte) error

// RequestFunc answers a server-to-client request.
type RequestFunc func(ctx context.Context, msg *wire.Message) (json.RawMessage, *wire.Error)

// ErrNoSigner means a background request was skipped because no fresh
// inbound attestation was available to sign it.
var ErrNoSigner = errors.New("no fresh inbound to sign upstream request")

// connectTimeout bounds probing, discovery and a legacy initialize. It
// covers a stdio restart's backoff wait (at most 60 s) too.
const connectTimeout = 90 * time.Second

// ErrClosed means the client was closed.
var ErrClosed = errors.New("upstream client closed")

// errSessionExpired means a legacy HTTP upstream answered 404 for our session.
var errSessionExpired = errors.New("upstream session expired")

// Config configures a Client.
type Config struct {
	// Name labels log lines (the server alias).
	Name string
	// Transport is "http" or "stdio".
	Transport string
	// URL is the HTTP endpoint.
	URL string
	// Header holds static headers (credentials) added to every HTTP request.
	Header     http.Header
	HTTPClient *http.Client
	// Command, Env and Dir run a stdio server. Env is the complete
	// environment.
	Command []string
	Env     []string
	Dir     string
	// Generation is "auto", "2026-07-28" or "legacy".
	Generation string
	// ClientInfo is Ilekun's Implementation object.
	ClientInfo json.RawMessage
	// Capabilities are the client capabilities used for a legacy initialize
	// and as the default modern clientCapabilities.
	Capabilities json.RawMessage
	// Sign signs background requests (initialize, streams, relists). Nil
	// means no signing.
	Sign SignFunc
	// Discovery makes the client a one-shot lister for Ilekun's discovery
	// identity: it opens no notification stream, sends no logging level or
	// subscriptions after a legacy initialize, and doesn't end a legacy
	// session on Close (the session expires upstream).
	Discovery bool
	// OnNotification receives notifications that don't belong to a call.
	OnNotification func(msg *wire.Message)
	// OnRequest answers server-to-client requests that don't belong to a
	// call. Nil answers with method not found.
	OnRequest RequestFunc
	// OnReconnect is called (in its own goroutine) after a connection or
	// stream is established again, so the owner can relist.
	OnReconnect func()
	Logger      *slog.Logger
	// MaxMessage bounds one upstream message (default 100 MiB).
	MaxMessage int
	// ProbeTimeout bounds the stdio server/discover probe (default 5 s).
	ProbeTimeout time.Duration
	// IdleTimeout stops an unused stdio child (default 30 min).
	IdleTimeout time.Duration
	// StderrLimit bounds the kept stderr tail (default 64 KiB).
	StderrLimit int
	// RestartMin and RestartMax bound stdio restart backoff (1 s, 60 s).
	RestartMin, RestartMax time.Duration
}

// CallOptions configures one Call.
type CallOptions struct {
	// Sign signs this call's HTTP requests; nil uses Config.Sign.
	Sign SignFunc
	// Header adds headers (Idempotency-Key, Mcp-Param-*) to HTTP requests.
	Header http.Header
	// ClientCapabilities, ClientInfo and LogLevel fill the modern _meta.
	ClientCapabilities json.RawMessage
	ClientInfo         json.RawMessage
	LogLevel           string
	// OnNotify receives notifications/progress (with the caller's token
	// restored) and notifications/message that belong to this call.
	OnNotify func(msg *wire.Message)
	// OnRequest answers server-to-client requests that belong to this call.
	OnRequest RequestFunc
	// Background marks Ilekun's own traffic (relists), which doesn't count
	// as use for the stdio idle timeout.
	Background bool
}

// Status is a snapshot for health reporting.
type Status struct {
	Era        Era
	Version    string
	Connected  bool
	LastError  string
	LastErrAt  time.Time
	StderrTail string
}

type transport interface {
	roundTrip(ctx context.Context, msg *wire.Message, so sendOpts, p *pending) (*wire.Message, error)
	send(ctx context.Context, msg *wire.Message, so sendOpts) error
	close()
}

type sendOpts struct {
	sign   SignFunc
	header http.Header
}

// Client is one connection to one upstream.
type Client struct {
	cfg    Config
	log    *slog.Logger
	t      transport
	http   *httpTransport
	stdio  *stdioTransport
	nextID atomic.Int64

	initMu sync.Mutex // serializes ensure

	mu           sync.Mutex
	closed       bool
	ready        bool
	everReady    bool
	era          Era
	version      string
	caps         wire.Object
	serverInfo   json.RawMessage
	instructions string
	lastErr      string
	lastErrAt    time.Time
	inflight     map[string]*pending
	progress     map[string]*pending
	subs         map[string]bool
	tasks        map[string]bool
	streamKick   chan struct{}
	streamCancel context.CancelFunc
	streamGen    int
	lastUse      time.Time

	ctx    context.Context
	cancel context.CancelFunc
}

// New creates a client. Nothing connects until the first Call.
func New(cfg Config) *Client {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.MaxMessage <= 0 {
		cfg.MaxMessage = 100 << 20
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 5 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 30 * time.Minute
	}
	if cfg.StderrLimit <= 0 {
		cfg.StderrLimit = 64 << 10
	}
	if cfg.RestartMin <= 0 {
		cfg.RestartMin = time.Second
	}
	if cfg.RestartMax <= 0 {
		cfg.RestartMax = 60 * time.Second
	}
	if cfg.ClientInfo == nil {
		cfg.ClientInfo = json.RawMessage(`{"name":"ilekun","version":"dev"}`)
	}
	if cfg.Capabilities == nil {
		cfg.Capabilities = json.RawMessage(`{}`)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		cfg:        cfg,
		log:        cfg.Logger.With("upstream", cfg.Name),
		inflight:   map[string]*pending{},
		progress:   map[string]*pending{},
		subs:       map[string]bool{},
		tasks:      map[string]bool{},
		streamKick: make(chan struct{}, 1),
		ctx:        ctx,
		cancel:     cancel,
		lastUse:    time.Now(),
	}
	if cfg.Transport == "stdio" {
		c.stdio = newStdioTransport(c)
		c.t = c.stdio
	} else {
		c.http = newHTTPTransport(c)
		c.t = c.http
	}
	return c
}

// Close stops streams, ends a legacy session and stops a stdio child.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	legacyHTTP := c.ready && c.era == EraLegacy && c.http != nil && !c.cfg.Discovery
	c.mu.Unlock()
	if legacyHTTP {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c.http.deleteSession(ctx, c.cfg.Sign)
		cancel()
	}
	c.cancel()
	c.t.close()
}

// Status reports the connection state.
func (c *Client) Status() Status {
	c.mu.Lock()
	s := Status{Era: c.era, Version: c.version, Connected: c.ready && !c.closed, LastError: c.lastErr, LastErrAt: c.lastErrAt}
	c.mu.Unlock()
	if c.stdio != nil {
		s.StderrTail = c.stdio.stderrTail()
	}
	return s
}

// LastUse is when a caller (not background traffic) last used the client.
func (c *Client) LastUse() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastUse
}

// Info returns the upstream's era, negotiated version and capabilities, as
// known after the first successful connection.
func (c *Client) Info() (Era, string, wire.Object) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.era, c.version, c.caps
}

// Instructions returns the upstream's instructions.
func (c *Client) Instructions() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.instructions
}

// Connect makes sure the client is connected, probing the era if needed.
func (c *Client) Connect(ctx context.Context, sign SignFunc) error {
	return c.ensure(ctx, sign)
}

func (c *Client) setErr(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	c.lastErr = err.Error()
	c.lastErrAt = time.Now()
	c.mu.Unlock()
}

func (c *Client) newID() json.RawMessage {
	return json.RawMessage(strconv.FormatInt(c.nextID.Add(1), 10))
}

// markBroken forgets the connection so the next call reconnects (and, for
// auto generation, probes again).
func (c *Client) markBroken(err error) {
	c.setErr(err)
	c.mu.Lock()
	c.ready = false
	if c.cfg.Generation == "" || c.cfg.Generation == "auto" {
		c.era = EraUnknown
	}
	c.mu.Unlock()
}

func (c *Client) touch() {
	c.mu.Lock()
	c.lastUse = time.Now()
	c.mu.Unlock()
}

func (c *Client) signer(s SignFunc) SignFunc {
	if s != nil {
		return s
	}
	return c.cfg.Sign
}

// ensure connects: starts a stdio child, probes the era, and runs a legacy
// initialize.
func (c *Client) ensure(ctx context.Context, sign SignFunc) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if c.ready {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	c.initMu.Lock()
	defer c.initMu.Unlock()
	c.mu.Lock()
	if c.ready {
		c.mu.Unlock()
		return nil
	}
	era := c.era
	c.mu.Unlock()

	sign = c.signer(sign)
	// A hung upstream must not hold every caller waiting on initMu.
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	if c.stdio != nil {
		if err := c.stdio.start(ctx); err != nil {
			c.setErr(err)
			return err
		}
	}
	if era == EraUnknown {
		switch c.cfg.Generation {
		case wire.VersionModern:
			era = EraModern
		case "legacy":
			era = EraLegacy
		default:
			e, err := c.probe(ctx, sign)
			if err != nil {
				c.setErr(err)
				return err
			}
			era = e
		}
	}
	if era == EraModern {
		if err := c.discover(ctx, sign); err != nil {
			c.setErr(err)
			return err
		}
	} else {
		if err := c.initialize(ctx, sign); err != nil {
			c.setErr(err)
			return err
		}
	}
	c.mu.Lock()
	c.ready = true
	again := c.everReady
	c.everReady = true
	c.era = era
	c.mu.Unlock()
	c.log.Debug("upstream connected", "era", era.String())
	c.restartStreams()
	if again && c.cfg.OnReconnect != nil {
		go c.cfg.OnReconnect()
	}
	return nil
}

// probe sends server/discover and classifies the answer.
func (c *Client) probe(ctx context.Context, sign SignFunc) (Era, error) {
	pctx := ctx
	var cancel context.CancelFunc
	if c.stdio != nil {
		pctx, cancel = context.WithTimeout(ctx, c.cfg.ProbeTimeout)
		defer cancel()
	}
	resp, err := c.rawDiscover(pctx, sign)
	if err != nil {
		var he *HTTPError
		if errors.As(err, &he) && he.Status >= 400 && he.Status < 500 {
			return EraLegacy, nil
		}
		if c.stdio != nil && ctx.Err() == nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(pctx.Err(), context.DeadlineExceeded)) {
			return EraLegacy, nil
		}
		return EraUnknown, err
	}
	if resp.Error != nil {
		if modernError(resp.Error) {
			return EraModern, nil
		}
		return EraLegacy, nil
	}
	res := wire.MustObject(resp.Result)
	var versions []string
	_ = json.Unmarshal(res["supportedVersions"], &versions)
	// A 2026-07-28 server/discover result must list its supported versions.
	// A reply without them (some legacy servers answer server/discover with
	// their own payload) is not a modern answer: use the legacy handshake,
	// which reports the server's real capabilities.
	if slices.Contains(versions, wire.VersionModern) {
		c.applyDiscover(res)
		return EraModern, nil
	}
	return EraLegacy, nil
}

// modernError reports whether e identifies a modern server that supports
// the version Ilekun speaks.
func modernError(e *wire.Error) bool {
	switch e.Code {
	case wire.CodeUnsupportedVersion:
		var d struct {
			Supported []string `json:"supported"`
		}
		_ = json.Unmarshal(e.Data, &d)
		return slices.Contains(d.Supported, wire.VersionModern)
	case wire.CodeHeaderMismatch, wire.CodeMissingCapability:
		return true
	}
	return false
}

func (c *Client) rawDiscover(ctx context.Context, sign SignFunc) (*wire.Message, error) {
	params := c.modernMeta(nil, nil)
	msg := wire.NewRequest(c.newID(), "server/discover", params)
	p := c.newPending(ctx, msg.ID, nil, sign)
	defer c.dropPending(p)
	return c.t.roundTrip(ctx, msg, sendOpts{sign: sign}, p)
}

func (c *Client) discover(ctx context.Context, sign SignFunc) error {
	c.mu.Lock()
	have := c.caps != nil && c.version == wire.VersionModern
	c.mu.Unlock()
	if have {
		return nil
	}
	resp, err := c.rawDiscover(ctx, sign)
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return resp.Error
	}
	c.applyDiscover(wire.MustObject(resp.Result))
	return nil
}

func (c *Client) applyDiscover(res wire.Object) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.version = wire.VersionModern
	c.caps = res.Obj("capabilities")
	c.instructions = res.String("instructions")
	c.serverInfo = res.Obj("_meta")[wire.MetaServerInfo]
	if c.http != nil {
		c.http.setSession("", wire.VersionModern, true)
	}
}

var legacyVersions = []string{wire.Version20251125, wire.Version20250618, wire.Version20250326, "2024-11-05"}

func (c *Client) initialize(ctx context.Context, sign SignFunc) error {
	if c.http != nil {
		c.http.setSession("", "", false)
	}
	params := wire.Object{}
	params.Set("protocolVersion", wire.Version20251125)
	params.Set("capabilities", c.cfg.Capabilities)
	params.Set("clientInfo", c.cfg.ClientInfo)
	msg := wire.NewRequest(c.newID(), "initialize", params.Raw())
	p := c.newPending(ctx, msg.ID, nil, sign)
	resp, err := c.t.roundTrip(ctx, msg, sendOpts{sign: sign}, p)
	c.dropPending(p)
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return resp.Error
	}
	res := wire.MustObject(resp.Result)
	version := res.String("protocolVersion")
	if !slices.Contains(legacyVersions, version) {
		return fmt.Errorf("upstream negotiated unsupported version %q", version)
	}
	c.mu.Lock()
	c.version = version
	c.caps = res.Obj("capabilities")
	c.instructions = res.String("instructions")
	c.serverInfo = res["serverInfo"]
	caps := c.caps
	subs := keys(c.subs)
	c.mu.Unlock()
	if c.http != nil {
		c.http.setVersion(version)
	}
	if err := c.t.send(ctx, wire.NewNotification("notifications/initialized", nil), sendOpts{sign: sign}); err != nil {
		return err
	}
	if c.cfg.Discovery {
		return nil
	}
	if caps.Has("logging") {
		// Ilekun filters log messages per client, so it asks for all of them.
		lp := wire.Object{}
		lp.Set("level", "debug")
		_, _ = c.rawCall(ctx, "logging/setLevel", lp.Raw(), sendOpts{sign: sign}, nil)
	}
	if caps.Obj("resources").Bool("subscribe") {
		for _, uri := range subs {
			sp := wire.Object{}
			sp.Set("uri", uri)
			_, _ = c.rawCall(ctx, "resources/subscribe", sp.Raw(), sendOpts{sign: sign}, nil)
		}
	}
	return nil
}

// rawCall sends a request on an established connection without the era
// rewriting Call does.
func (c *Client) rawCall(ctx context.Context, method string, params json.RawMessage, so sendOpts, p *pending) (*wire.Message, error) {
	msg := wire.NewRequest(c.newID(), method, params)
	if p == nil {
		p = c.newPending(ctx, msg.ID, nil, so.sign)
	} else {
		p.key = wire.IDKey(msg.ID)
		p.id = msg.ID
	}
	c.addPending(p)
	defer c.dropPending(p)
	return c.t.roundTrip(ctx, msg, so, p)
}

// Call sends one request upstream and returns its result. A JSON-RPC error
// from the upstream is returned as *wire.Error.
func (c *Client) Call(ctx context.Context, method string, params json.RawMessage, o *CallOptions) (json.RawMessage, error) {
	if o == nil {
		o = &CallOptions{}
	}
	if !o.Background {
		c.touch()
	}
	for attempt := 0; ; attempt++ {
		if err := c.ensure(ctx, o.Sign); err != nil {
			return nil, err
		}
		resp, err := c.callOnce(ctx, method, params, o)
		if errors.Is(err, errSessionExpired) && attempt == 0 {
			c.markBroken(err)
			continue
		}
		if err != nil {
			var he *HTTPError
			if ctx.Err() == nil && !errors.As(err, &he) {
				c.markBroken(err)
			} else {
				c.setErr(err)
			}
			return nil, err
		}
		c.kickStreams()
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	}
}

func (c *Client) callOnce(ctx context.Context, method string, params json.RawMessage, o *CallOptions) (*wire.Message, error) {
	c.mu.Lock()
	era := c.era
	c.mu.Unlock()
	msg := wire.NewRequest(c.newID(), method, nil)
	p := c.newPending(ctx, msg.ID, o, c.signer(o.Sign))
	if era == EraModern {
		params = c.modernMeta(params, o)
	} else {
		params = stripModernMeta(params)
	}
	msg.Params = p.swapProgress(params)
	c.addPending(p)
	defer c.dropPending(p)
	so := sendOpts{sign: c.signer(o.Sign), header: o.Header}
	resp, err := c.t.roundTrip(ctx, msg, so, p)
	if ctx.Err() != nil && (era == EraLegacy || c.stdio != nil) {
		// Legacy peers, and every stdio peer, learn of cancellation by
		// notification; modern HTTP peers see the stream close.
		cp := wire.Object{}
		cp.Set("requestId", msg.ID)
		cp.Set("reason", "cancelled by client")
		nctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = c.t.send(nctx, wire.NewNotification("notifications/cancelled", cp.Raw()), so)
		cancel()
	}
	return resp, err
}

// modernMeta adds the per-request _meta fields of a modern request.
func (c *Client) modernMeta(params json.RawMessage, o *CallOptions) json.RawMessage {
	obj := wire.MustObject(params)
	meta := obj.Obj("_meta")
	meta.Set(wire.MetaProtocolVersion, wire.VersionModern)
	caps := c.cfg.Capabilities
	info := c.cfg.ClientInfo
	if o != nil {
		if o.ClientCapabilities != nil {
			caps = o.ClientCapabilities
		}
		if o.ClientInfo != nil {
			info = o.ClientInfo
		}
		if o.LogLevel != "" {
			meta.Set(wire.MetaLogLevel, o.LogLevel)
		}
	}
	meta.Set(wire.MetaClientCapabilities, caps)
	meta.Set(wire.MetaClientInfo, info)
	obj.Set("_meta", meta)
	return obj.Raw()
}

func stripModernMeta(params json.RawMessage) json.RawMessage {
	if len(params) == 0 {
		return params
	}
	obj, err := wire.ParseObject(params)
	if err != nil || !obj.Has("_meta") {
		return params
	}
	meta := obj.Obj("_meta")
	for _, k := range []string{wire.MetaProtocolVersion, wire.MetaClientCapabilities, wire.MetaClientInfo, wire.MetaLogLevel} {
		delete(meta, k)
	}
	if len(meta) == 0 {
		delete(obj, "_meta")
	} else {
		obj.Set("_meta", meta)
	}
	return obj.Raw()
}

// Notify sends a notification upstream.
func (c *Client) Notify(ctx context.Context, method string, params json.RawMessage, sign SignFunc) error {
	if err := c.ensure(ctx, sign); err != nil {
		return err
	}
	return c.t.send(ctx, wire.NewNotification(method, params), sendOpts{sign: c.signer(sign)})
}

// Subscribe adds a resource subscription (upstream URI): resources/subscribe
// for legacy upstreams, the listen filter for modern ones.
func (c *Client) Subscribe(ctx context.Context, uri string, sign SignFunc) error {
	c.mu.Lock()
	if c.subs[uri] {
		c.mu.Unlock()
		return nil
	}
	c.subs[uri] = true
	c.mu.Unlock()
	if err := c.ensure(ctx, sign); err != nil {
		return err
	}
	c.mu.Lock()
	era, caps := c.era, c.caps
	c.mu.Unlock()
	if era == EraLegacy {
		if !caps.Obj("resources").Bool("subscribe") {
			return nil
		}
		p := wire.Object{}
		p.Set("uri", uri)
		_, err := c.Call(ctx, "resources/subscribe", p.Raw(), &CallOptions{Sign: sign})
		return err
	}
	c.restartStreams()
	return nil
}

// Unsubscribe removes a resource subscription.
func (c *Client) Unsubscribe(ctx context.Context, uri string, sign SignFunc) error {
	c.mu.Lock()
	if !c.subs[uri] {
		c.mu.Unlock()
		return nil
	}
	delete(c.subs, uri)
	era, ready, caps := c.era, c.ready, c.caps
	c.mu.Unlock()
	if !ready {
		return nil
	}
	if era == EraLegacy {
		if !caps.Obj("resources").Bool("subscribe") {
			return nil
		}
		p := wire.Object{}
		p.Set("uri", uri)
		_, err := c.Call(ctx, "resources/unsubscribe", p.Raw(), &CallOptions{Sign: sign})
		return err
	}
	c.restartStreams()
	return nil
}

// WatchTasks sets the upstream task IDs the modern listen stream asks
// notifications/tasks for.
func (c *Client) WatchTasks(ids []string) {
	c.mu.Lock()
	next := map[string]bool{}
	for _, id := range ids {
		next[id] = true
	}
	same := len(next) == len(c.tasks)
	for id := range next {
		if !c.tasks[id] {
			same = false
		}
	}
	c.tasks = next
	era := c.era
	c.mu.Unlock()
	if !same && era == EraModern {
		c.restartStreams()
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// pending is one in-flight request toward the upstream.
type pending struct {
	c         *Client
	ctx       context.Context
	id        json.RawMessage
	key       string
	onNotify  func(*wire.Message)
	onRequest RequestFunc
	sign      SignFunc
	origToken json.RawMessage
	ourToken  string
	// hook sees every delivered message first; true consumes it.
	hook func(*wire.Message) bool
}

func (c *Client) newPending(ctx context.Context, id json.RawMessage, o *CallOptions, sign SignFunc) *pending {
	p := &pending{c: c, ctx: ctx, id: id, key: wire.IDKey(id), sign: sign}
	if o != nil {
		p.onNotify = o.OnNotify
		p.onRequest = o.OnRequest
	}
	return p
}

func (c *Client) addPending(p *pending) {
	c.mu.Lock()
	c.inflight[p.key] = p
	if p.ourToken != "" {
		c.progress[p.ourToken] = p
	}
	c.mu.Unlock()
}

func (c *Client) dropPending(p *pending) {
	c.mu.Lock()
	if c.inflight[p.key] == p {
		delete(c.inflight, p.key)
	}
	if p.ourToken != "" {
		delete(c.progress, p.ourToken)
	}
	c.mu.Unlock()
}

// swapProgress replaces the caller's progress token with one unique on
// this connection.
func (p *pending) swapProgress(params json.RawMessage) json.RawMessage {
	obj, err := wire.ParseObject(params)
	if err != nil || !obj.Has("_meta") {
		return params
	}
	meta := obj.Obj("_meta")
	tok, ok := meta[wire.MetaProgressToken]
	if !ok {
		return params
	}
	p.origToken = tok
	p.ourToken = "ilk-" + p.key
	meta.Set(wire.MetaProgressToken, p.ourToken)
	obj.Set("_meta", meta)
	return obj.Raw()
}

// deliver handles a message that arrived on this request's stream.
func (p *pending) deliver(m *wire.Message) {
	c := p.c
	if p.hook != nil && p.hook(m) {
		return
	}
	switch {
	case m.IsRequest():
		go c.answer(p, m)
	case m.IsNotification():
		switch m.Method {
		case "notifications/progress":
			if p.onNotify != nil && p.origToken != nil {
				obj := wire.MustObject(m.Params)
				obj.Set("progressToken", p.origToken)
				p.onNotify(wire.NewNotification(m.Method, obj.Raw()))
			}
		case "notifications/message":
			if p.onNotify != nil {
				p.onNotify(m)
			} else if c.cfg.OnNotification != nil {
				c.cfg.OnNotification(m)
			}
		default:
			if c.cfg.OnNotification != nil {
				c.cfg.OnNotification(m)
			}
		}
	}
}

// answer replies to a server-to-client request.
func (c *Client) answer(p *pending, m *wire.Message) {
	var result json.RawMessage
	var rerr *wire.Error
	ctx := c.ctx
	sign := c.cfg.Sign
	fn := c.cfg.OnRequest
	if p != nil {
		ctx = p.ctx
		sign = p.sign
		if p.onRequest != nil {
			fn = p.onRequest
		}
	}
	switch {
	case m.Method == "ping":
		result = json.RawMessage(`{}`)
	case fn != nil:
		result, rerr = fn(ctx, m)
	default:
		rerr = wire.Errorf(wire.CodeMethodNotFound, "method %q not supported by the gateway", m.Method)
	}
	var resp *wire.Message
	if rerr != nil {
		resp = wire.NewError(m.ID, rerr)
	} else {
		resp = wire.NewResult(m.ID, result)
	}
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.t.send(sctx, resp, sendOpts{sign: sign}); err != nil {
		c.log.Debug("answering upstream request failed", "method", m.Method, "err", err)
	}
}

// dispatch routes a message that didn't arrive on a request's own stream
// (stdio, or the legacy GET stream).
func (c *Client) dispatch(m *wire.Message) {
	switch {
	case m.IsRequest():
		c.mu.Lock()
		var only *pending
		n := 0
		for _, p := range c.inflight {
			if p.onRequest != nil {
				only = p
				n++
			}
		}
		c.mu.Unlock()
		if n == 1 {
			// A transport without per-request streams can't say which call a
			// request belongs to; with exactly one candidate it is unambiguous.
			go c.answer(only, m)
			return
		}
		go c.answer(nil, m)
	case m.IsNotification():
		params := wire.MustObject(m.Params)
		if m.Method == "notifications/progress" {
			tok := params.String("progressToken")
			c.mu.Lock()
			p := c.progress[tok]
			c.mu.Unlock()
			if p != nil {
				p.deliver(m)
			}
			return
		}
		if m.Method == "notifications/message" {
			// As with requests: without per-request streams, a log message
			// belongs to the call only when exactly one is in flight.
			c.mu.Lock()
			var only *pending
			n := 0
			for _, p := range c.inflight {
				if p.onNotify != nil {
					only = p
					n++
				}
			}
			c.mu.Unlock()
			if n == 1 {
				only.onNotify(m)
				return
			}
		}
		if sid, ok := params.Obj("_meta")[wire.MetaSubscriptionID]; ok {
			c.mu.Lock()
			p := c.inflight[wire.IDKey(sid)]
			c.mu.Unlock()
			if p != nil {
				p.deliver(m)
				return
			}
		}
		if c.cfg.OnNotification != nil {
			c.cfg.OnNotification(m)
		}
	}
}

// kickStreams wakes a stream loop waiting for a signer.
func (c *Client) kickStreams() {
	select {
	case c.streamKick <- struct{}{}:
	default:
	}
}

// restartStreams (re)starts the background stream: the legacy GET stream
// or the modern listen stream.
func (c *Client) restartStreams() {
	c.mu.Lock()
	if c.closed || !c.ready || c.cfg.Discovery {
		c.mu.Unlock()
		return
	}
	if c.streamCancel != nil {
		c.streamCancel()
	}
	ctx, cancel := context.WithCancel(c.ctx)
	c.streamCancel = cancel
	c.streamGen++
	gen := c.streamGen
	era := c.era
	c.mu.Unlock()
	if era == EraLegacy {
		if c.http != nil {
			go c.legacyStreamLoop(ctx, gen)
		}
		return
	}
	go c.listenLoop(ctx, gen)
}

func (c *Client) current(gen int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streamGen == gen && !c.closed
}

// waitRetry sleeps for d, or until kicked, or until ctx ends.
func (c *Client) waitRetry(ctx context.Context, d time.Duration, kickable bool) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	var kick chan struct{}
	if kickable {
		kick = c.streamKick
	}
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	case <-kick:
	}
	return true
}

func nextBackoff(d, maxD time.Duration) time.Duration {
	d *= 2
	if d > maxD {
		d = maxD
	}
	return d
}

func (c *Client) legacyStreamLoop(ctx context.Context, gen int) {
	backoff := time.Second
	first := true
	for ctx.Err() == nil && c.current(gen) {
		start := time.Now()
		err := c.http.getStream(ctx, c.cfg.Sign, func(m *wire.Message) { c.dispatch(m) }, func() {
			if !first && c.cfg.OnReconnect != nil {
				go c.cfg.OnReconnect()
			}
			first = false
		})
		if ctx.Err() != nil {
			return
		}
		switch {
		case errors.Is(err, errStreamUnsupported):
			return
		case errors.Is(err, ErrNoSigner):
			if !c.waitRetry(ctx, 30*time.Second, true) {
				return
			}
			continue
		case errors.Is(err, errSessionExpired):
			c.markBroken(err)
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		if !c.waitRetry(ctx, backoff, false) {
			return
		}
		backoff = nextBackoff(backoff, c.cfg.RestartMax)
	}
}

// listenFilter builds the modern listen filter from the upstream's
// capabilities and the current subscriptions.
func (c *Client) listenFilter() (wire.Object, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f := wire.Object{}
	any := false
	for _, k := range []struct{ cap, field string }{
		{"tools", "toolsListChanged"},
		{"prompts", "promptsListChanged"},
		{"resources", "resourcesListChanged"},
	} {
		if c.caps.Obj(k.cap).Bool("listChanged") {
			f.Set(k.field, true)
			any = true
		}
	}
	if len(c.subs) > 0 && c.caps.Has("resources") {
		f.Set("resourceSubscriptions", keys(c.subs))
		any = true
	}
	if len(c.tasks) > 0 && c.caps.Obj("extensions").Has(wire.ExtTasks) {
		f.Set("taskIds", keys(c.tasks))
		any = true
	}
	return f, any
}

func (c *Client) listenLoop(ctx context.Context, gen int) {
	backoff := time.Second
	first := true
	for ctx.Err() == nil && c.current(gen) {
		filter, ok := c.listenFilter()
		if !ok {
			return
		}
		params := wire.Object{}
		params.Set("notifications", filter)
		start := time.Now()
		p := c.newPending(ctx, nil, nil, c.cfg.Sign)
		acked := false
		p.hook = func(m *wire.Message) bool {
			if m.Method != "notifications/subscriptions/acknowledged" {
				return false
			}
			acked = true
			if !first && c.cfg.OnReconnect != nil {
				go c.cfg.OnReconnect()
			}
			first = false
			return true
		}
		resp, err := c.rawCall(ctx, "subscriptions/listen", c.modernMeta(params.Raw(), nil), sendOpts{sign: c.cfg.Sign}, p)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, ErrNoSigner) {
			if !c.waitRetry(ctx, 30*time.Second, true) {
				return
			}
			continue
		}
		if err == nil && resp != nil && resp.Error != nil {
			c.setErr(resp.Error)
		} else if err != nil {
			c.setErr(err)
			if c.stdio != nil {
				// The child died; the supervisor restarts it.
				return
			}
		}
		if acked && time.Since(start) > time.Minute {
			backoff = time.Second
		}
		if !c.waitRetry(ctx, backoff, false) {
			return
		}
		backoff = nextBackoff(backoff, c.cfg.RestartMax)
	}
}
