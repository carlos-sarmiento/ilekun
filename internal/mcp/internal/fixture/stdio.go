package fixture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// stdioScope keys in-flight requests and pending asks of the stdio peer.
const stdioScope = "stdio"

// ServeStdio serves one peer over newline-delimited JSON until r ends.
// The crash tool exits the process in this mode.
func (s *Server) ServeStdio(r io.Reader, w io.Writer) error {
	s.mu.Lock()
	s.stdioMode = true
	s.mu.Unlock()
	var wmu sync.Mutex
	write := func(m *wire.Message) error {
		b := wire.Compact(m.Encode())
		b = append(b, '\n')
		wmu.Lock()
		defer wmu.Unlock()
		_, err := w.Write(b)
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sess *session
	var legacySink *sink
	defer func() {
		if legacySink != nil {
			s.dropSink(legacySink)
		}
	}()
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if m, derr := wire.Decode(line); derr == nil {
				switch {
				case m.IsResponse():
					s.deliverAnswer(stdioScope, m)
				case m.IsNotification():
					if m.Method == "notifications/cancelled" {
						s.cancelInflight(stdioScope, wire.MustObject(m.Params)["requestId"])
					}
				case m.IsRequest():
					if !s.modern() && m.Method == "initialize" {
						p := wire.MustObject(m.Params)
						res, version := s.initializeResult(p)
						sess = s.newSession(p.Obj("capabilities"), version)
						if legacySink == nil {
							legacySink = &sink{send: write, sess: sess}
							s.addSink(legacySink)
						}
						_ = write(ok(m.ID, res))
						continue
					}
					if !s.modern() && sess == nil {
						_ = write(fail(m.ID, wire.CodeMethodNotFound, "method not found: %s (not initialized)", m.Method))
						continue
					}
					go s.stdioRequest(ctx, sess, m, write)
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (s *Server) stdioRequest(parent context.Context, sess *session, m *wire.Message, write func(*wire.Message) error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	key := stdioScope + "|" + wire.IDKey(m.ID)
	s.mu.Lock()
	s.inflight[key] = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.inflight, key)
		s.mu.Unlock()
	}()
	meta := wire.MustObject(m.Params).Obj("_meta")
	e := &env{meta: meta, sess: sess, notify: func(n *wire.Message) { _ = write(n) }}
	if s.modern() {
		if m.Method == "initialize" {
			_ = write(fail(m.ID, wire.CodeMethodNotFound, "initialize is not supported; this server speaks %s", wire.VersionModern))
			return
		}
		if v := meta.String(wire.MetaProtocolVersion); v != wire.VersionModern {
			_ = write(wire.NewError(m.ID, wire.Errorf(wire.CodeUnsupportedVersion, "Unsupported protocol version").
				WithData(map[string]any{"supported": []string{wire.VersionModern}, "requested": v})))
			return
		}
		if !meta.Has(wire.MetaClientCapabilities) {
			_ = write(fail(m.ID, wire.CodeInvalidParams, "missing required _meta fields"))
			return
		}
		e.caps = meta.Obj(wire.MetaClientCapabilities)
		if m.Method == "subscriptions/listen" {
			k, honored, rerr := s.listenSink(m, e.caps, write)
			if rerr != nil {
				_ = write(wire.NewError(m.ID, rerr))
				return
			}
			ended := make(chan struct{})
			var once sync.Once
			k.end = func() {
				once.Do(func() {
					_ = write(listenDone(m.ID))
					close(ended)
				})
			}
			s.addSink(k)
			defer s.dropSink(k)
			k.open(ack(m.ID, honored))
			select {
			case <-ctx.Done():
			case <-ended:
			}
			return
		}
	} else {
		e.caps = sess.caps
		e.ask = func(ctx context.Context, method string, params json.RawMessage) (*wire.Message, error) {
			return s.askOver(ctx, stdioScope, write, method, params)
		}
	}
	resp := s.handle(ctx, e, m)
	if ctx.Err() != nil && parent.Err() == nil {
		// Cancelled requests get no response.
		return
	}
	_ = write(resp)
}
