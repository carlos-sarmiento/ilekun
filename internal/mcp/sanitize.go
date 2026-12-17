package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// Excluded tools.
//
// A strict MCP client validates the whole aggregated tools/list as one
// document, so one upstream tool whose definition breaks the schema hides
// every tool of every server: a single tool carrying a required that is null
// is enough to take the tool list away from such a client. Ilekun therefore
// validates the tools it takes from an upstream and serves only the ones
// that hold up.
const maxListedExclusions = 20

// excludedTool is one upstream tool Ilekun left out of a tools/list, with
// the reason an operator sees.
type excludedTool struct {
	Name   string
	Reason string
}

// String is the exclusion as one line, name and reason, or the bare reason
// when the definition carries no usable name.
func (x excludedTool) String() string {
	if x.Name == "" {
		return x.Reason
	}
	return x.Name + ": " + x.Reason
}

// optionalToolKeys and optionalSchemaKeys are the fields the MCP Tool schema,
// and the strict schema clients validate with, declare optional. A null in
// one of them says the same thing as the key being absent, and a strict
// client accepts the second where it rejects the first, so sanitizeTool drops
// the null rather than losing the tool. Every other field is kept exactly as
// the upstream sent it.
var (
	optionalToolKeys   = []string{"title", "description", "outputSchema", "annotations", "_meta"}
	optionalSchemaKeys = []string{"properties", "required"}
)

// sanitizeTools validates the tools of one upstream tools/list and returns
// the ones that may be served, in the upstream's order, with the tools it
// excluded and why.
//
// A tool is served when its name is a non-empty string; its inputSchema is a
// JSON object of type object; its outputSchema, when present, is a JSON
// object of type object; in either schema, properties is an object and
// required an array of strings when present; and title and description are
// strings, annotations and _meta objects. The only repair is dropping a
// null that stands in for an absent optional key, which cannot change what
// the definition says. Nothing else is guessed at: a tool that is still
// invalid is excluded, because serving it would let one broken upstream hide
// everything Ilekun serves. Fields the validator does not touch are kept byte
// for byte.
func sanitizeTools(items []json.RawMessage) (kept []json.RawMessage, excluded []excludedTool) {
	for _, raw := range items {
		keep, name, reason := sanitizeTool(raw)
		if reason != "" {
			excluded = append(excluded, excludedTool{Name: name, Reason: reason})
			continue
		}
		kept = append(kept, keep)
	}
	return kept, excluded
}

// sanitizeTool checks one tool definition. It returns the definition to
// serve, the name to blame in the operator message, and the reason to exclude
// it, which is empty when the tool may be served.
func sanitizeTool(raw json.RawMessage) (kept json.RawMessage, name, reason string) {
	if !isJSONObject(raw) {
		return nil, "", "the tool is not a JSON object"
	}
	tool, err := wire.ParseObject(raw)
	if err != nil {
		return nil, "", "the tool is not a JSON object"
	}
	// The name is read before the nulls are dropped, so a null name is
	// reported as what it is rather than as a missing one.
	name, reason = toolName(tool)
	if reason != "" {
		return nil, "", reason
	}
	changed := dropNulls(tool, optionalToolKeys)
	if reason := checkToolFields(tool); reason != "" {
		return nil, name, reason
	}
	for _, key := range []string{"inputSchema", "outputSchema"} {
		schema, present := tool[key]
		if !present {
			// outputSchema is optional and a null one was dropped above;
			// inputSchema is required.
			if key == "inputSchema" {
				return nil, name, "inputSchema is missing"
			}
			continue
		}
		obj, reason := usableSchema(schema, key)
		if reason != "" {
			if key == "outputSchema" {
				// The output schema is optional and only describes
				// structuredContent: a tool without one still works, its
				// result read from content. Newer servers (GitHub's, on
				// protocol 2026-07-28) describe list and nullable results
				// with a type other than object, which older strict clients
				// reject, so the schema goes and the tool stays.
				delete(tool, key)
				changed = true
				continue
			}
			return nil, name, reason
		}
		if dropNulls(obj, optionalSchemaKeys) {
			tool.Set(key, obj)
			changed = true
		}
		if reason := checkSchema(obj, key); reason != "" {
			if key == "outputSchema" {
				delete(tool, key)
				changed = true
				continue
			}
			return nil, name, reason
		}
	}
	if !changed {
		return raw, name, ""
	}
	return tool.Raw(), name, ""
}

// usableSchema parses a tool schema that must be a JSON object of type
// object, or returns why it isn't.
func usableSchema(schema json.RawMessage, key string) (wire.Object, string) {
	if !isJSONObject(schema) {
		return nil, key + " is not a JSON object"
	}
	obj, err := wire.ParseObject(schema)
	if err != nil {
		return nil, key + " is not a JSON object"
	}
	if t := obj.String("type"); t != "object" {
		return nil, fmt.Sprintf("%s.type must be %q", key, "object")
	}
	return obj, ""
}

// checkSchema validates the two fields the strict Tool schema types inside a
// tool's JSON Schema, after the caller dropped the nulls and checked the
// object itself and its type. The reason is empty when it is usable.
func checkSchema(obj wire.Object, key string) string {
	if v, present := obj["properties"]; present {
		if _, err := wire.ParseObject(v); err != nil || !isJSONObject(v) {
			return key + ".properties is not a JSON object"
		}
	}
	if v, present := obj["required"]; present {
		// Decoded element by element: Go decodes a null into a string as "",
		// so []string would let ["q", null] through.
		var required []json.RawMessage
		if err := json.Unmarshal(v, &required); err != nil || required == nil {
			return key + ".required is not an array of strings"
		}
		for _, item := range required {
			if !isJSONString(item) {
				return key + ".required is not an array of strings"
			}
		}
	}
	return ""
}

// checkToolFields validates the optional tool fields the strict Tool schema
// types, after the caller dropped the nulls: title and description are
// strings, annotations and _meta objects. The reason is empty when they are
// usable.
func checkToolFields(tool wire.Object) string {
	for _, key := range []string{"title", "description"} {
		if v, present := tool[key]; present && !isJSONString(v) {
			return key + " is not a string"
		}
	}
	for _, key := range []string{"annotations", "_meta"} {
		if v, present := tool[key]; present && !isJSONObject(v) {
			return key + " is not a JSON object"
		}
	}
	return ""
}

// toolName returns a tool's name and, when it has no usable one, the reason:
// the specification wants a non-empty string.
func toolName(tool wire.Object) (string, string) {
	v, present := tool["name"]
	if !present {
		return "", "name is missing"
	}
	if isJSONNull(v) {
		return "", "name is null"
	}
	var name string
	if err := json.Unmarshal(v, &name); err != nil {
		return "", "name is not a string"
	}
	if name == "" {
		return "", "name is empty"
	}
	return name, ""
}

// dropNulls drops each of keys that obj holds as a JSON null and reports
// whether it changed anything.
func dropNulls(obj wire.Object, keys []string) bool {
	changed := false
	for _, k := range keys {
		if v, present := obj[k]; present && isJSONNull(v) {
			delete(obj, k)
			changed = true
		}
	}
	return changed
}

// isJSONObject reports whether raw is a JSON object, as opposed to null, an
// array, a number, a string or a boolean.
func isJSONObject(raw []byte) bool {
	s := bytes.TrimSpace(raw)
	return len(s) > 0 && s[0] == '{'
}

// isJSONString reports whether raw is a JSON string.
func isJSONString(raw []byte) bool {
	s := bytes.TrimSpace(raw)
	if len(s) == 0 || s[0] != '"' {
		return false
	}
	var v string
	return json.Unmarshal(s, &v) == nil
}

// isJSONNull reports whether raw is a JSON null.
func isJSONNull(raw []byte) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// noteToolExclusions records the tools excluded from the latest listing of
// alias, so the operator UI and the management tools can show them, and logs
// the line once when the set changes, the way a change of check outcome is
// logged. The upstream answered and listed its other tools, so this
// is a warning about its definitions, not a failed health check: the server
// stays healthy.
func (e *Engine) noteToolExclusions(alias string, excluded []excludedTool) {
	warnings := make([]string, 0, len(excluded))
	for i, x := range excluded {
		if i == maxListedExclusions {
			warnings = append(warnings, fmt.Sprintf("and %d more", len(excluded)-maxListedExclusions))
			break
		}
		warnings = append(warnings, x.String())
	}
	if len(warnings) == 0 {
		warnings = nil
	}
	e.mu.Lock()
	changed := !slices.Equal(e.excludedTools[alias], warnings)
	if changed {
		if warnings == nil {
			delete(e.excludedTools, alias)
		} else {
			e.excludedTools[alias] = warnings
		}
	}
	e.mu.Unlock()
	if !changed {
		return
	}
	if warnings == nil {
		e.log.Info("excluded tools are valid again", "alias", alias)
		return
	}
	e.log.Warn("excluded invalid tools from the listing", "alias", alias, "count", len(excluded), "tools", warnings)
}
