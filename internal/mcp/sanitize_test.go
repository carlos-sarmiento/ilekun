package mcp

import (
	"encoding/json"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// toolJSON is one tool definition as an upstream would send it.
func toolJSON(s string) json.RawMessage { return json.RawMessage(s) }

// TestSanitizeToolsServesValidToolsUnchanged is the lossless half of the
// rule: a definition the specification accepts is served back byte for byte.
func TestSanitizeToolsServesValidToolsUnchanged(t *testing.T) {
	valid := []string{
		`{"name":"a","description":"D","inputSchema":{"type":"object","properties":{"x":{"type":"string"}},"required":["x"]}}`,
		`{"name":"b","inputSchema":{"type":"object"}}`,
		`{"name":"c","inputSchema":{"type":"object"},"outputSchema":{"type":"object","properties":{"y":{"type":"integer"}},"required":["y"]}}`,
		`{"name":"d","inputSchema":{"type":"object","required":[]},"title":"T","annotations":{"readOnlyHint":true},"_meta":{"x":1}}`,
	}
	items := make([]json.RawMessage, 0, len(valid))
	for _, v := range valid {
		items = append(items, toolJSON(v))
	}
	kept, excluded := sanitizeTools(items)
	if len(excluded) != 0 {
		t.Fatalf("excluded %v, want nothing", excluded)
	}
	if len(kept) != len(valid) {
		t.Fatalf("kept %d tools, want %d", len(kept), len(valid))
	}
	for i := range valid {
		if string(kept[i]) != valid[i] {
			t.Errorf("tool %d changed, want it byte for byte: got %s want %s", i, kept[i], valid[i])
		}
	}
}

// TestSanitizeToolsDropsNullRequired covers a null required. A required that
// is null says the same thing as no required at all, and the strict client
// rejects only the first, so the gateway drops the key and serves the tool.
func TestSanitizeToolsDropsNullRequired(t *testing.T) {
	kept, excluded := sanitizeTools([]json.RawMessage{toolJSON(
		`{"name":"q","description":"D","inputSchema":{"type":"object","properties":{"q":{"type":"string"}},"required":null}}`)})
	if len(excluded) != 0 || len(kept) != 1 {
		t.Fatalf("kept %d, excluded %v; want the tool served", len(kept), excluded)
	}
	tool := wire.MustObject(kept[0])
	if tool.String("name") != "q" || tool.String("description") != "D" {
		t.Fatalf("other fields lost: %s", kept[0])
	}
	schema := tool.Obj("inputSchema")
	if _, present := schema["required"]; present {
		t.Fatalf("the null required was served: %s", kept[0])
	}
	if !schema.Obj("properties").Has("q") {
		t.Fatalf("properties lost: %s", kept[0])
	}
}

// TestSanitizeToolsDropsNullOptionalKeys applies the same rule to the other
// optional keys of the Tool schema and of its two schemas.
func TestSanitizeToolsDropsNullOptionalKeys(t *testing.T) {
	kept, excluded := sanitizeTools([]json.RawMessage{toolJSON(
		`{"name":"q","title":null,"description":null,"annotations":null,"_meta":null,` +
			`"inputSchema":{"type":"object","properties":null,"required":null},"outputSchema":null}`)})
	if len(excluded) != 0 || len(kept) != 1 {
		t.Fatalf("kept %d, excluded %v; want the tool served", len(kept), excluded)
	}
	tool := wire.MustObject(kept[0])
	for _, key := range []string{"title", "description", "annotations", "_meta", "outputSchema"} {
		if _, present := tool[key]; present {
			t.Errorf("%s survived: %s", key, kept[0])
		}
	}
	schema := tool.Obj("inputSchema")
	for _, key := range []string{"properties", "required"} {
		if _, present := schema[key]; present {
			t.Errorf("inputSchema.%s survived: %s", key, kept[0])
		}
	}
	if schema.String("type") != "object" {
		t.Errorf("inputSchema.type lost: %s", kept[0])
	}
}

// TestSanitizeToolsKeepsOrderAndSiblings: one bad tool takes nothing else
// with it, and the tools that stay keep the upstream order.
func TestSanitizeToolsKeepsOrderAndSiblings(t *testing.T) {
	items := []json.RawMessage{
		toolJSON(`{"name":"first","inputSchema":{"type":"object"}}`),
		toolJSON(`{"name":"bad","inputSchema":{"type":"object","required":"x"}}`),
		toolJSON(`{"name":"second","inputSchema":{"type":"object"}}`),
	}
	kept, excluded := sanitizeTools(items)
	if len(kept) != 2 || len(excluded) != 1 {
		t.Fatalf("kept %d, excluded %v; want two kept and one excluded", len(kept), excluded)
	}
	if wire.MustObject(kept[0]).String("name") != "first" || wire.MustObject(kept[1]).String("name") != "second" {
		t.Fatalf("order changed: %s and %s", kept[0], kept[1])
	}
	if excluded[0].Name != "bad" {
		t.Fatalf("the exclusion names %q, want bad", excluded[0].Name)
	}
}

// TestSanitizeToolsExcludesInvalidTools covers the strict Tool schema every
// MCP client validates the aggregated list against.
func TestSanitizeToolsExcludesInvalidTools(t *testing.T) {
	for _, c := range []struct{ what, tool, reason string }{
		{"a string instead of a tool", `"tool"`, "the tool is not a JSON object"},
		{"an array", `[1,2]`, "the tool is not a JSON object"},
		{"a null tool", `null`, "the tool is not a JSON object"},
		{"no name", `{"inputSchema":{"type":"object"}}`, "name is missing"},
		{"an empty name", `{"name":"","inputSchema":{"type":"object"}}`, "name is empty"},
		{"a name that is not a string", `{"name":5,"inputSchema":{"type":"object"}}`, "name is not a string"},
		{"a null name", `{"name":null,"inputSchema":{"type":"object"}}`, "name is null"},
		{"no inputSchema", `{"name":"a"}`, "inputSchema is missing"},
		{"a null inputSchema", `{"name":"a","inputSchema":null}`, "inputSchema is not a JSON object"},
		{"inputSchema as a string", `{"name":"a","inputSchema":"object"}`, "inputSchema is not a JSON object"},
		{"inputSchema as an array", `{"name":"a","inputSchema":[]}`, "inputSchema is not a JSON object"},
		{"inputSchema with no type", `{"name":"a","inputSchema":{}}`, `inputSchema.type must be "object"`},
		{"inputSchema of another type", `{"name":"a","inputSchema":{"type":"string"}}`, `inputSchema.type must be "object"`},
		{"required as a string", `{"name":"a","inputSchema":{"type":"object","required":"q"}}`, "inputSchema.required is not an array of strings"},
		{"required holding a number", `{"name":"a","inputSchema":{"type":"object","required":["ok",1]}}`, "inputSchema.required is not an array of strings"},
		{"required as an object", `{"name":"a","inputSchema":{"type":"object","required":{"a":true}}}`, "inputSchema.required is not an array of strings"},
		{"properties as a string", `{"name":"a","inputSchema":{"type":"object","properties":"q"}}`, "inputSchema.properties is not a JSON object"},
		{"properties as an array", `{"name":"a","inputSchema":{"type":"object","properties":[]}}`, "inputSchema.properties is not a JSON object"},
		{"required holding a null", `{"name":"a","inputSchema":{"type":"object","required":["q",null]}}`, "inputSchema.required is not an array of strings"},
		{"required that is only a null", `{"name":"a","inputSchema":{"type":"object","required":[null]}}`, "inputSchema.required is not an array of strings"},
		{"title as a number", `{"name":"a","title":5,"inputSchema":{"type":"object"}}`, "title is not a string"},
		{"description as an object", `{"name":"a","description":{"x":1},"inputSchema":{"type":"object"}}`, "description is not a string"},
		{"annotations as a string", `{"name":"a","annotations":"ro","inputSchema":{"type":"object"}}`, "annotations is not a JSON object"},
		{"_meta as an array", `{"name":"a","_meta":[],"inputSchema":{"type":"object"}}`, "_meta is not a JSON object"},
	} {
		kept, excluded := sanitizeTools([]json.RawMessage{toolJSON(c.tool)})
		if len(kept) != 0 {
			t.Errorf("%s: served %s, want it excluded", c.what, kept[0])
			continue
		}
		if len(excluded) != 1 {
			t.Errorf("%s: %v excluded, want exactly one", c.what, excluded)
			continue
		}
		if excluded[0].Reason != c.reason {
			t.Errorf("%s: reason %q, want %q", c.what, excluded[0].Reason, c.reason)
		}
	}
}

// TestExcludedToolString covers the one-line form the UI and the log show.
func TestExcludedToolString(t *testing.T) {
	if got := (excludedTool{Name: "a", Reason: "why"}).String(); got != "a: why" {
		t.Errorf("named exclusion: %q", got)
	}
	if got := (excludedTool{Reason: "the tool is not a JSON object"}).String(); got != "the tool is not a JSON object" {
		t.Errorf("unnamed exclusion: %q", got)
	}
}

// TestNoteToolExclusionsLogsOnceAndShowsInHealth covers the operator half of
// the rule: the server stays healthy, the exclusion shows in its health, and
// a repeated outcome does not fill the log.
func TestNoteToolExclusionsLogsOnceAndShowsInHealth(t *testing.T) {
	e := newEnv(t)
	logs := &logLines{}
	e.logger = slog.New(slog.NewJSONHandler(logs, nil))
	e.restart()
	e.httpFixture("shaky", "modern", core.KindOpen)
	eng := e.engine()
	if _, err := eng.CheckHealth(ctxT(t), "shaky"); err != nil {
		t.Fatal(err)
	}
	bad := []excludedTool{{Name: "broken", Reason: "inputSchema is missing"}}
	eng.noteToolExclusions("shaky", bad)
	eng.noteToolExclusions("shaky", bad)
	h := healthFor(t, eng, "shaky")
	if h.State != core.HealthHealthy {
		t.Fatalf("state %s, want healthy: %+v", h.State, h)
	}
	if len(h.ExcludedTools) != 1 || h.ExcludedTools[0] != "broken: inputSchema is missing" {
		t.Fatalf("the health does not show the exclusion: %+v", h)
	}
	warns := logs.matching(t, "excluded invalid tools from the listing")
	if len(warns) != 1 {
		t.Fatalf("%d warnings for two identical recordings, want 1: %v", len(warns), warns)
	}
	if w := warns[0]; w["level"] != "WARN" || w["alias"] != "shaky" {
		t.Fatalf("warning %v", w)
	}

	// Once the upstream is fixed the warning goes away, and says so once.
	eng.noteToolExclusions("shaky", nil)
	eng.noteToolExclusions("shaky", nil)
	if h := healthFor(t, eng, "shaky"); len(h.ExcludedTools) != 0 {
		t.Fatalf("the warning was not cleared: %+v", h)
	}
	if n := len(logs.matching(t, "excluded tools are valid again")); n != 1 {
		t.Fatalf("%d recovery lines, want 1", n)
	}
}

// TestInvalidUpstreamToolsAreExcludedFromTheAggregatedList drives the real
// listing path. One upstream advertises a null required next to three
// definitions no strict client accepts; the gateway serves everything that
// holds up, hides the rest, and says so on the server. The other server and
// the other tools of the broken one are untouched.
func TestInvalidUpstreamToolsAreExcludedFromTheAggregatedList(t *testing.T) {
	e := newEnv(t)
	logs := &logLines{}
	e.logger = slog.New(slog.NewJSONHandler(logs, nil))
	e.restart()
	shaky := e.httpFixture("shaky", "modern", core.KindOpen)
	shaky.AddRawTool(toolJSON(`{"name":"null_required","description":"A null required","inputSchema":{"type":"object","properties":{"q":{"type":"string"}},"required":null}}`))
	shaky.AddRawTool(toolJSON(`{"name":"string_required","inputSchema":{"type":"object","required":"q"}}`))
	shaky.AddRawTool(toolJSON(`{"name":"no_schema","description":"No inputSchema at all"}`))
	shaky.AddRawTool(toolJSON(`{"name":"schema_is_string","inputSchema":"object"}`))
	e.httpFixture("steady", "modern", core.KindOpen)
	tok, p := e.principal("alice")
	e.cat.Assign(p.ID, "shaky")
	e.cat.Assign(p.ID, "steady")
	eng := e.engine()

	h, body := modern(1, "tools/list", nil, nil)
	r := e.post(tok, h, body)
	if r.status != 200 || r.last().Error != nil {
		t.Fatalf("tools/list: %d %s", r.status, r.body)
	}
	served := map[string]wire.Object{}
	for _, raw := range wire.MustObject(r.last().Result).Array("tools") {
		o := wire.MustObject(raw)
		served[o.String("name")] = o
	}

	// The tool the upstream sent with a null required is served, with the
	// key gone: a strict client sees no required at all.
	got, ok := served["shaky__null_required"]
	if !ok {
		t.Fatalf("the normalized tool was not served; %d tools were", len(served))
	}
	if _, present := got.Obj("inputSchema")["required"]; present {
		t.Fatalf("the null required reached the client: %s", got.Raw())
	}

	// Its siblings, and another server, are all still there.
	for _, want := range []string{"shaky__echo", "shaky__readonly", "steady__echo", "steady__readonly"} {
		if _, ok := served[want]; !ok {
			t.Errorf("%s is missing from the aggregated list", want)
		}
	}
	// What no strict client would accept is served by nobody.
	for _, bad := range []string{"shaky__string_required", "shaky__no_schema", "shaky__schema_is_string"} {
		if _, ok := served[bad]; ok {
			t.Errorf("%s was served, and would have hidden every other tool", bad)
		}
	}

	// A real MCP client gets a list it accepts.
	cs := e.connect(tok, "", nil)
	if tools, err := cs.ListTools(ctxT(t), nil); err != nil || len(tools.Tools) == 0 {
		t.Fatalf("client ListTools: %v, %d tools", err, len(tools.Tools))
	}

	// The exclusion is an operator-visible warning on a healthy server. The
	// fixture advertises 10 standard tools, so 11 of the 14 are served.
	h2 := healthFor(t, eng, "shaky")
	if h2.State != core.HealthHealthy {
		t.Fatalf("state %s, want healthy: %+v", h2.State, h2)
	}
	if !h2.ToolsKnown || h2.ToolCount != 11 {
		t.Fatalf("tool count %d (known %v), want 11", h2.ToolCount, h2.ToolsKnown)
	}
	joined := strings.Join(h2.ExcludedTools, "|")
	for _, want := range []string{
		"string_required: inputSchema.required is not an array of strings",
		"no_schema: inputSchema is missing",
		"schema_is_string: inputSchema is not a JSON object",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("the health does not report %q: %v", want, h2.ExcludedTools)
		}
	}
	if strings.Contains(joined, "null_required") {
		t.Errorf("the normalized tool is reported as excluded: %v", h2.ExcludedTools)
	}
	if hs := healthFor(t, eng, "steady"); len(hs.ExcludedTools) != 0 {
		t.Errorf("the sound server carries a warning: %v", hs.ExcludedTools)
	}

	// The stored listing is what was served, not what the upstream sent.
	if l, ok := eng.ToolListing("shaky"); !ok || len(l.Tools) != 11 {
		t.Fatalf("stored listing: %v %+v", ok, l)
	}

	// The operator sees the warning once, not once per listing.
	warns := logs.matching(t, "excluded invalid tools from the listing")
	if len(warns) != 1 {
		t.Fatalf("%d warnings, want 1: %v", len(warns), warns)
	}
	if w := warns[0]; w["level"] != "WARN" || w["alias"] != "shaky" {
		t.Fatalf("warning %v", w)
	}
	if _, err := eng.CheckHealth(ctxT(t), "shaky"); err != nil {
		t.Fatal(err)
	}
	if n := len(logs.matching(t, "excluded invalid tools from the listing")); n != 1 {
		t.Fatalf("%d warnings after a forced relist, want 1", n)
	}
}

// An output schema a strict client would reject is dropped and the tool
// served: the schema is optional, and the tool's result still arrives as
// content. GitHub's server sends types such as ["null","array"].
func TestSanitizeToolsDropsUnusableOutputSchema(t *testing.T) {
	for _, schema := range []string{
		`"x"`, `{}`, `{"type":"array","items":{"type":"object"}}`, `{"type":["null","array"]}`,
		`{"type":"object","required":5}`, `{"type":"object","properties":7}`, `{"type":"object","required":[null]}`,
	} {
		kept, excluded := sanitizeTools([]json.RawMessage{toolJSON(
			`{"name":"a","description":"D","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}},"outputSchema":` + schema + `}`)})
		if len(excluded) != 0 || len(kept) != 1 {
			t.Errorf("%s: kept %d, excluded %v; want the tool served", schema, len(kept), excluded)
			continue
		}
		tool := wire.MustObject(kept[0])
		if tool.Has("outputSchema") {
			t.Errorf("%s: outputSchema survived: %s", schema, kept[0])
		}
		if tool.String("description") != "D" || !tool.Obj("inputSchema").Obj("properties").Has("q") {
			t.Errorf("%s: the rest of the tool changed: %s", schema, kept[0])
		}
	}
	// An inputSchema of another type still excludes the tool.
	if _, excluded := sanitizeTools([]json.RawMessage{toolJSON(`{"name":"a","inputSchema":{"type":"array"}}`)}); len(excluded) != 1 {
		t.Errorf("an array inputSchema was served")
	}
}

// A structuredContent that isn't an object is dropped from a tool result;
// with no content to carry it, its JSON becomes a text block.
func TestRewriteToolResultDropsNonObjectStructuredContent(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"content":[{"type":"text","text":"two"}],"structuredContent":[1,2]}`, `{"content":[{"type":"text","text":"two"}]}`},
		{`{"structuredContent":[1,2]}`, `{"content":[{"type":"text","text":"[1,2]"}]}`},
		{`{"content":[],"structuredContent":null}`, `{"content":[]}`},
		{`{"content":[],"structuredContent":{"a":1}}`, `{"content":[],"structuredContent":{"a":1}}`},
	} {
		got := rewriteToolResult("gh", json.RawMessage(c.in))
		if !jsonEqual(t, got, c.want) {
			t.Errorf("%s: got %s, want %s", c.in, got, c.want)
		}
	}
}

func jsonEqual(t *testing.T, a json.RawMessage, b string) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(b), &y); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}
