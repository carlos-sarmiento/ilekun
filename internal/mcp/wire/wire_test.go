package wire

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHeaderSentinel(t *testing.T) {
	cases := map[string]bool{
		"us-west1":             false,
		"Hello, 世界":            true,
		" padded ":             true,
		"line1\nline2":         true,
		"=?base64?literal?=":   true,
		"skill://a/b/SKILL.md": false,
		"":                     false,
	}
	for in, encoded := range cases {
		out := EncodeHeaderValue(in)
		if got := strings.HasPrefix(out, "=?base64?"); got != encoded {
			t.Errorf("EncodeHeaderValue(%q) = %q, encoded %v want %v", in, out, got, encoded)
		}
		back, ok := DecodeHeaderValue(out)
		if !ok || back != in {
			t.Errorf("round trip of %q gave %q, %v", in, back, ok)
		}
	}
	if v, ok := DecodeHeaderValue("=?base64?SGVsbG8sIOS4lueVjA==?="); !ok || v != "Hello, 世界" {
		t.Errorf("spec example decoded to %q", v)
	}
	if _, ok := DecodeHeaderValue("=?base64?!!!?="); ok {
		t.Errorf("malformed sentinel accepted")
	}
	if _, ok := DecodeHeaderValue("bad\x01value"); ok {
		t.Errorf("control character accepted")
	}
}

func TestObjectKeepsUnknownFields(t *testing.T) {
	o, err := ParseObject([]byte(`{"name":"x","extra":{"deep":[1,2]},"_meta":{"k":"v"}}`))
	if err != nil {
		t.Fatal(err)
	}
	o.Set("name", "y")
	out := string(o.Raw())
	if !strings.Contains(out, `"extra":{"deep":[1,2]}`) || !strings.Contains(out, `"name":"y"`) || !strings.Contains(out, `"k":"v"`) {
		t.Fatalf("lost fields: %s", out)
	}
	if o.Obj("missing") == nil || len(o.Obj("missing")) != 0 {
		t.Fatalf("missing object should be empty")
	}
	if n, ok := MustObject([]byte(`{"ttlMs":1500}`)).Int("ttlMs"); !ok || n != 1500 {
		t.Fatalf("Int = %d %v", n, ok)
	}
}

func TestMessageKinds(t *testing.T) {
	for raw, kind := range map[string]string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`:                  "request",
		`{"jsonrpc":"2.0","method":"notifications/x"}`:              "notification",
		`{"jsonrpc":"2.0","id":"a","result":{}}`:                    "response",
		`{"jsonrpc":"2.0","id":2,"error":{"code":1,"message":"m"}}`: "response",
		`{"jsonrpc":"2.0","id":null,"method":"x"}`:                  "notification",
	} {
		m, err := Decode([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		got := map[bool]string{true: ""}[false]
		switch {
		case m.IsRequest():
			got = "request"
		case m.IsNotification():
			got = "notification"
		case m.IsResponse():
			got = "response"
		}
		if got != kind {
			t.Errorf("%s: %s, want %s", raw, got, kind)
		}
	}
	if _, err := Decode([]byte(`[{"jsonrpc":"2.0"}]`)); err == nil {
		t.Errorf("batch accepted")
	}
	if IDKey([]byte(`1`)) == IDKey([]byte(`"1"`)) {
		t.Errorf("numeric and string ids collide")
	}
	if IDKey([]byte(`1`)) != IDKey([]byte(`1.0`)) {
		t.Errorf("equal numeric ids differ")
	}
}

func TestSSE(t *testing.T) {
	rec := httptest.NewRecorder()
	w := NewSSEWriter(rec, 200)
	if err := w.Send([]byte("{\n \"a\": 1\n}")); err != nil {
		t.Fatal(err)
	}
	_ = w.Comment()
	_ = w.Send([]byte(`{"b":2}`))
	w.Close()
	if w.Send([]byte(`{}`)) == nil {
		t.Fatalf("send after close succeeded")
	}
	r := NewSSEReader(strings.NewReader(rec.Body.String()+"data: {\"c\":\ndata: 3}\n\n"), 1<<20)
	var got []string
	for {
		ev, err := r.Next()
		if err != nil {
			break
		}
		got = append(got, string(ev.Data))
	}
	want := []string{`{"a":1}`, `{"b":2}`, "{\"c\":\n3}"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("events %q, want %q", got, want)
	}
	big := NewSSEReader(strings.NewReader("data: "+strings.Repeat("x", 100)+"\n\n"), 10)
	if _, err := big.Next(); err != ErrTooLarge {
		t.Fatalf("oversized event: %v", err)
	}
}
