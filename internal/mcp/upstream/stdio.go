package upstream

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// errProcessExited means the stdio child exited while a request was open.
var errProcessExited = errors.New("stdio server exited")

// stdioTransport supervises one child process speaking NDJSON on its
// standard streams.
type stdioTransport struct {
	c *Client

	mu        sync.Mutex
	proc      *process
	waiting   map[string]chan *wire.Message
	backoff   time.Duration
	nextStart time.Time
	stopped   bool
	idleTimer *time.Timer

	tailMu sync.Mutex
	tail   []byte
}

type process struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	wmu   sync.Mutex
	done  chan struct{}
	start time.Time
	// stopping marks a deliberate stop, so waitLoop doesn't count a crash.
	stopping atomic.Bool
}

func newStdioTransport(c *Client) *stdioTransport {
	return &stdioTransport{c: c, waiting: map[string]chan *wire.Message{}, backoff: c.cfg.RestartMin}
}

func (t *stdioTransport) alive() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.proc != nil
}

// start launches the child unless it is running. After a crash it waits
// out the restart backoff first.
func (t *stdioTransport) start(ctx context.Context) error {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return ErrClosed
	}
	if t.proc != nil {
		t.mu.Unlock()
		return nil
	}
	wait := time.Until(t.nextStart)
	t.mu.Unlock()
	if wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	cfg := t.c.cfg
	if len(cfg.Command) == 0 {
		return errors.New("stdio server has no command")
	}
	if cfg.Dir != "" {
		if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
			return fmt.Errorf("creating working directory: %w", err)
		}
	}
	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	cmd.Env = cfg.Env
	cmd.Dir = cfg.Dir
	setProcessGroup(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		t.c.setErr(err)
		t.mu.Lock()
		t.nextStart = time.Now().Add(t.backoff)
		t.backoff = nextBackoff(t.backoff, cfg.RestartMax)
		t.mu.Unlock()
		return fmt.Errorf("starting stdio server: %w", err)
	}
	p := &process{cmd: cmd, stdin: stdin, done: make(chan struct{}), start: time.Now()}
	t.mu.Lock()
	t.proc = p
	t.mu.Unlock()
	go t.readStderr(stderr)
	go t.readLoop(p, stdout)
	go t.waitLoop(p)
	t.armIdle()
	return nil
}

func (t *stdioTransport) readStderr(r io.Reader) {
	buf := make([]byte, 4096)
	limit := t.c.cfg.StderrLimit
	for {
		n, err := r.Read(buf)
		if n > 0 {
			t.tailMu.Lock()
			t.tail = append(t.tail, buf[:n]...)
			if len(t.tail) > limit {
				t.tail = append([]byte(nil), t.tail[len(t.tail)-limit:]...)
			}
			t.tailMu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (t *stdioTransport) stderrTail() string {
	t.tailMu.Lock()
	defer t.tailMu.Unlock()
	return string(t.tail)
}

func (t *stdioTransport) readLoop(p *process, stdout io.Reader) {
	r := bufio.NewReaderSize(stdout, 64<<10)
	limit := t.c.cfg.MaxMessage
	for {
		line, err := readLine(r, limit)
		if err != nil {
			if errors.Is(err, wire.ErrTooLarge) {
				t.c.log.Warn("stdio server sent an oversized message; restarting it")
				killProcess(p.cmd)
			}
			return
		}
		if len(line) == 0 {
			continue
		}
		m, err := wire.Decode(line)
		if err != nil {
			continue
		}
		if m.IsResponse() {
			t.mu.Lock()
			ch := t.waiting[wire.IDKey(m.ID)]
			t.mu.Unlock()
			if ch != nil {
				select {
				case ch <- m:
				default:
				}
			}
			continue
		}
		t.c.dispatch(m)
	}
}

func readLine(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		buf = append(buf, chunk...)
		if len(buf) > limit {
			return nil, wire.ErrTooLarge
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

func (t *stdioTransport) waitLoop(p *process) {
	err := p.cmd.Wait()
	close(p.done)
	t.mu.Lock()
	if t.proc == p {
		t.proc = nil
	}
	stopped := t.stopped
	crashed := !stopped && !p.cleanStop()
	if crashed {
		if time.Since(p.start) > time.Minute {
			t.backoff = t.c.cfg.RestartMin
		}
		t.nextStart = time.Now().Add(t.backoff)
		t.backoff = nextBackoff(t.backoff, t.c.cfg.RestartMax)
	}
	for k, ch := range t.waiting {
		close(ch)
		delete(t.waiting, k)
	}
	t.mu.Unlock()
	if !crashed {
		return
	}
	if err == nil {
		err = errProcessExited
	}
	t.c.log.Warn("stdio server exited", "err", err)
	t.c.markBroken(fmt.Errorf("stdio server exited: %v", err))
	// Restart in the background when the server was in use, so streams and
	// subscriptions come back without waiting for the next call.
	t.c.mu.Lock()
	recent := time.Since(t.c.lastUse) < t.c.cfg.IdleTimeout && !t.c.closed
	t.c.mu.Unlock()
	if recent {
		go func() {
			ctx, cancel := context.WithTimeout(t.c.ctx, 2*time.Minute)
			defer cancel()
			if err := t.c.ensure(ctx, nil); err != nil {
				t.c.log.Debug("stdio restart failed", "err", err)
			}
		}()
	}
}

func (p *process) cleanStop() bool { return p.stopping.Load() }

func (p *process) markStopping() { p.stopping.Store(true) }

// stopProcess closes stdin, waits briefly, then kills the process group.
func (t *stdioTransport) stopProcess(p *process) {
	p.markStopping()
	_ = p.stdin.Close()
	select {
	case <-p.done:
		return
	case <-time.After(3 * time.Second):
	}
	terminateProcess(p.cmd)
	select {
	case <-p.done:
		return
	case <-time.After(3 * time.Second):
	}
	killProcess(p.cmd)
}

// armIdle (re)starts the idle timer.
func (t *stdioTransport) armIdle() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.idleTimer != nil {
		t.idleTimer.Stop()
	}
	t.idleTimer = time.AfterFunc(t.c.cfg.IdleTimeout, t.idleCheck)
}

func (t *stdioTransport) idleCheck() {
	c := t.c
	c.mu.Lock()
	idle := time.Since(c.lastUse)
	busy := false
	for _, p := range c.inflight {
		if p.hook == nil { // listen streams don't count as use
			busy = true
		}
	}
	c.mu.Unlock()
	if busy || idle < c.cfg.IdleTimeout {
		t.mu.Lock()
		if t.idleTimer != nil && !t.stopped {
			wait := c.cfg.IdleTimeout - idle
			if wait < time.Second {
				wait = time.Second
			}
			t.idleTimer.Reset(wait)
		}
		t.mu.Unlock()
		return
	}
	t.mu.Lock()
	p := t.proc
	t.mu.Unlock()
	if p == nil {
		return
	}
	c.log.Info("stopping idle stdio server")
	c.mu.Lock()
	c.ready = false
	if c.streamCancel != nil {
		c.streamCancel()
	}
	c.mu.Unlock()
	t.stopProcess(p)
}

func (t *stdioTransport) write(m *wire.Message) error {
	t.mu.Lock()
	p := t.proc
	t.mu.Unlock()
	if p == nil {
		return errProcessExited
	}
	b := wire.Compact(m.Encode())
	b = append(b, '\n')
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if _, err := p.stdin.Write(b); err != nil {
		return fmt.Errorf("writing to stdio server: %w", err)
	}
	return nil
}

func (t *stdioTransport) roundTrip(ctx context.Context, msg *wire.Message, so sendOpts, p *pending) (*wire.Message, error) {
	key := wire.IDKey(msg.ID)
	ch := make(chan *wire.Message, 1)
	t.mu.Lock()
	t.waiting[key] = ch
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		if t.waiting[key] == ch {
			delete(t.waiting, key)
		}
		t.mu.Unlock()
	}()
	if p != nil && p.key == "" {
		p.key = key
	}
	if err := t.write(msg); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case m, ok := <-ch:
		if !ok {
			return nil, errProcessExited
		}
		return m, nil
	}
}

func (t *stdioTransport) send(ctx context.Context, msg *wire.Message, so sendOpts) error {
	return t.write(msg)
}

func (t *stdioTransport) close() {
	t.mu.Lock()
	t.stopped = true
	p := t.proc
	if t.idleTimer != nil {
		t.idleTimer.Stop()
	}
	t.mu.Unlock()
	if p != nil {
		t.stopProcess(p)
	}
}
