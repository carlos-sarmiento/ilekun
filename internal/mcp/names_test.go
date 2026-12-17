package mcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNames(t *testing.T) {
	n := newNames()
	if got := n.expose("gh", "search"); got != "gh__search" {
		t.Fatalf("expose = %q", got)
	}
	long := strings.Repeat("x", 130)
	s := n.expose("gh", long)
	if len(s) != 128 || !looksShortened(s) || !strings.HasPrefix(s, "gh__xxx") {
		t.Fatalf("shortened = %q", s)
	}
	if a, name, ok := n.split(s); !ok || a != "gh" || name != long {
		t.Fatalf("split shortened = %q %q %v", a, name, ok)
	}
	// A shortened name this process never handed out resolves its alias only.
	other := newNames()
	if a, name, ok := other.split(s); ok || a != "gh" || name != "" {
		t.Fatalf("unknown shortened split = %q %q %v", a, name, ok)
	}
	if a, name, ok := n.split("gh__a__b"); !ok || a != "gh" || name != "a__b" {
		t.Fatalf("split keeps later separators: %q %q", a, name)
	}
	for _, bad := range []string{"noalias", "Bad__x", "__x", "toolongaliasname17__x"} {
		if _, _, ok := n.split(bad); ok {
			t.Errorf("split(%q) accepted", bad)
		}
	}
}

func TestURIs(t *testing.T) {
	cases := []struct{ alias, up, exposed string }{
		{"gh", "x://a/b", "gh+x://a/b"},
		{"gh", "svn+ssh://h/p", "gh+svn+ssh://h/p"},
		{"gh", "skill://p/s/SKILL.md", "skill://gh/p/s/SKILL.md"},
		{"gh", "skill://s", "skill://gh/s"},
		{"gh", "x://{id}", "gh+x://{id}"},
	}
	for _, c := range cases {
		if got := exposeURI(c.alias, c.up); got != c.exposed {
			t.Errorf("exposeURI(%q) = %q, want %q", c.up, got, c.exposed)
		}
		a, u, ok := splitURI(c.exposed)
		if !ok || a != c.alias || u != c.up {
			t.Errorf("splitURI(%q) = %q %q %v", c.exposed, a, u, ok)
		}
	}
	for _, bad := range []string{"x://a", "skill://BAD/x", "+x://a", "gh+"} {
		if _, _, ok := splitURI(bad); ok {
			t.Errorf("splitURI(%q) accepted", bad)
		}
	}
}

func TestRewriteSkillKeepsDigests(t *testing.T) {
	in := `{"uri":"skill://acme/hello/SKILL.md","frontmatter":{"name":"hello","x":1},"resources":[{"uri":"skill://acme/hello/SKILL.md","digest":"sha256:ab","size":3}],"_meta":{"k":true}}`
	out := rewriteSkill("up", json.RawMessage(in))
	var s struct {
		URI         string           `json:"uri"`
		Frontmatter map[string]any   `json:"frontmatter"`
		Resources   []map[string]any `json:"resources"`
		Meta        map[string]bool  `json:"_meta"`
	}
	if err := json.Unmarshal(out, &s); err != nil {
		t.Fatal(err)
	}
	if s.URI != "skill://up/acme/hello/SKILL.md" || s.Resources[0]["uri"] != s.URI || s.Resources[0]["digest"] != "sha256:ab" || !s.Meta["k"] || s.Frontmatter["x"] != float64(1) {
		t.Fatalf("rewritten skill: %s", out)
	}
	dyn := rewriteSkill("up", json.RawMessage(`{"uri":"skill://d/SKILL.md","resources":"dynamic"}`))
	if !strings.Contains(string(dyn), `"resources":"dynamic"`) {
		t.Fatalf("dynamic resources changed: %s", dyn)
	}
}

func TestRewriteContent(t *testing.T) {
	res := rewriteToolResult("gh", json.RawMessage(`{"content":[{"type":"text","text":"x://a stays"},{"type":"resource_link","uri":"x://a","name":"a"},{"type":"resource","resource":{"uri":"x://b","text":"B"}}],"structuredContent":{"uri":"x://c"}}`))
	s := string(res)
	if !strings.Contains(s, `"gh+x://a"`) || !strings.Contains(s, `"gh+x://b"`) || !strings.Contains(s, `"text":"x://a stays"`) || !strings.Contains(s, `{"uri":"x://c"}`) {
		t.Fatalf("rewritten content: %s", s)
	}
	pr := rewritePromptResult("gh", json.RawMessage(`{"messages":[{"role":"user","content":{"type":"resource","resource":{"uri":"x://p"}}}]}`))
	if !strings.Contains(string(pr), "gh+x://p") {
		t.Fatalf("prompt content: %s", pr)
	}
}

func TestSeal(t *testing.T) {
	key := make([]byte, 32)
	s, err := newSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	st := requestState{Alias: "gh", Principal: "agent-b", Method: "tools/call", Name: "gh__x", Upstream: "u", HasUpstream: true, Expires: time.Now().Add(time.Minute).Unix()}
	v := s.seal(st)
	if strings.Contains(v, "agent-b") {
		t.Fatalf("state not encrypted")
	}
	got, err := s.open(v)
	if err != nil || got != st {
		t.Fatalf("open = %+v %v", got, err)
	}
	if _, err := s.open(v[:len(v)-3] + "AAA"); err == nil {
		t.Fatalf("tampered state opened")
	}
	other, _ := newSealer(append([]byte{1}, key[1:]...))
	if _, err := other.open(v); err == nil {
		t.Fatalf("state opened under another key")
	}
	st.Expires = time.Now().Add(-time.Second).Unix()
	if _, err := s.open(s.seal(st)); err == nil {
		t.Fatalf("expired state opened")
	}
	if _, err := newSealer(make([]byte, 16)); err == nil {
		t.Fatalf("short key accepted")
	}
}

func TestParamHeaders(t *testing.T) {
	tool := map[string]any{"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
		"region": map[string]any{"type": "string", "x-mcp-header": "Region"},
		"n":      map[string]any{"type": "integer", "x-mcp-header": "N"},
		"flag":   map[string]any{"type": "boolean", "x-mcp-header": "Flag"},
		"nested": map[string]any{"type": "object", "properties": map[string]any{
			"id": map[string]any{"type": "string", "x-mcp-header": "Id"},
		}},
		"absent": map[string]any{"type": "string", "x-mcp-header": "Absent"},
	}}}
	tb, _ := json.Marshal(tool)
	args := `{"region":"Ünï","n":42,"flag":true,"nested":{"id":"a1"}}`
	h := paramHeaders(mustObj(tb), mustObj([]byte(args)))
	if h["Region"] != "=?base64?w5xuw68=?=" || h["N"] != "42" || h["Flag"] != "true" || h["Id"] != "a1" {
		t.Fatalf("headers %v", h)
	}
	if _, ok := h["Absent"]; ok {
		t.Fatalf("absent argument produced a header")
	}
}

func mustObj(b []byte) map[string]json.RawMessage {
	var o map[string]json.RawMessage
	_ = json.Unmarshal(b, &o)
	return o
}

func TestLevels(t *testing.T) {
	if !levelAtLeast("error", "info") || levelAtLeast("debug", "info") || !levelAtLeast("info", "info") {
		t.Fatal("levelAtLeast")
	}
}
