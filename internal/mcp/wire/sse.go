package wire

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
)

// Event is one server-sent event.
type Event struct {
	Name string
	ID   string
	Data []byte
}

// ErrTooLarge means a message exceeded the configured size limit.
var ErrTooLarge = errors.New("message too large")

// SSEReader reads events from a text/event-stream body.
type SSEReader struct {
	r     *bufio.Reader
	limit int
}

// NewSSEReader returns a reader that rejects events larger than limit bytes.
func NewSSEReader(r io.Reader, limit int) *SSEReader {
	return &SSEReader{r: bufio.NewReaderSize(r, 64<<10), limit: limit}
}

// Next returns the next event with data. Comments and empty events are
// skipped.
func (s *SSEReader) Next() (*Event, error) {
	var ev Event
	var data bytes.Buffer
	hasData := false
	for {
		line, err := readLine(s.r, s.limit)
		if err != nil {
			if errors.Is(err, io.EOF) && hasData {
				ev.Data = data.Bytes()
				return &ev, nil
			}
			return nil, err
		}
		if line == "" {
			if hasData {
				ev.Data = data.Bytes()
				return &ev, nil
			}
			ev = Event{}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			ev.Name = value
		case "id":
			ev.ID = value
		case "data":
			if hasData {
				data.WriteByte('\n')
			}
			data.WriteString(value)
			hasData = true
			if data.Len() > s.limit {
				return nil, ErrTooLarge
			}
		}
	}
}

func readLine(r *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		buf = append(buf, chunk...)
		if len(buf) > limit {
			return "", ErrTooLarge
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

// SSEWriter writes events to an http.ResponseWriter, flushing each one.
// It is safe for concurrent use.
type SSEWriter struct {
	mu      sync.Mutex
	w       http.ResponseWriter
	flusher http.Flusher
	closed  bool
}

// NewSSEWriter writes the event-stream headers with the given status and
// returns a writer.
func NewSSEWriter(w http.ResponseWriter, status int) *SSEWriter {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(status)
	f, _ := w.(http.Flusher)
	if f != nil {
		f.Flush()
	}
	return &SSEWriter{w: w, flusher: f}
}

// Send writes one message event.
func (s *SSEWriter) Send(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return io.ErrClosedPipe
	}
	var b bytes.Buffer
	b.WriteString("event: message\ndata: ")
	b.Write(Compact(data))
	b.WriteString("\n\n")
	if _, err := s.w.Write(b.Bytes()); err != nil {
		s.closed = true
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

// Comment writes an SSE comment line as a keep-alive.
func (s *SSEWriter) Comment() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return io.ErrClosedPipe
	}
	if _, err := io.WriteString(s.w, ": keepalive\n\n"); err != nil {
		s.closed = true
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

// Close marks the writer closed; later sends fail.
func (s *SSEWriter) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}
