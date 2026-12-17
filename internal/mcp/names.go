package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"sync"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// Naming: tools and prompts are "<alias>__<name>", resources
// "<alias>+<uri>", skill:// URIs "skill://<alias>/<path>".

const (
	nameSep     = "__"
	maxNameLen  = 128
	shortPrefix = 115
	skillScheme = "skill://"
)

var aliasRE = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)

// names keeps the mapping from shortened names to full exposed names.
type names struct {
	mu    sync.RWMutex
	short map[string]string
}

func newNames() *names { return &names{short: map[string]string{}} }

// expose returns the exposed name of an upstream tool or prompt name,
// shortening it past 128 characters.
func (n *names) expose(alias, name string) string {
	full := alias + nameSep + name
	if len(full) <= maxNameLen {
		return full
	}
	s := shorten(full)
	n.mu.Lock()
	n.short[s] = full
	n.mu.Unlock()
	return s
}

func shorten(full string) string {
	sum := sha256.Sum256([]byte(full))
	return full[:shortPrefix] + "_" + hex.EncodeToString(sum[:])[:12]
}

// split maps an exposed tool or prompt name back to (alias, upstream name).
// A shortened name unknown to this process resolves its alias only;
// known is false then.
func (n *names) split(exposed string) (alias, name string, known bool) {
	full := exposed
	n.mu.RLock()
	if f, ok := n.short[exposed]; ok {
		full = f
	}
	n.mu.RUnlock()
	a, rest, ok := strings.Cut(full, nameSep)
	if !ok || !aliasRE.MatchString(a) {
		return "", "", false
	}
	if full == exposed && len(exposed) == maxNameLen && looksShortened(exposed) {
		return a, "", false
	}
	return a, rest, true
}

func looksShortened(s string) bool {
	if len(s) != shortPrefix+13 || s[shortPrefix] != '_' {
		return false
	}
	_, err := hex.DecodeString(s[shortPrefix+1:])
	return err == nil
}

// exposeURI maps an upstream resource URI (or template) to its exposed
// form.
func exposeURI(alias, uri string) string {
	if strings.HasPrefix(uri, skillScheme) {
		return skillScheme + alias + "/" + strings.TrimPrefix(uri, skillScheme)
	}
	return alias + "+" + uri
}

// splitURI maps an exposed URI back to (alias, upstream URI).
func splitURI(exposed string) (alias, uri string, ok bool) {
	if rest, found := strings.CutPrefix(exposed, skillScheme); found {
		a, path, _ := strings.Cut(rest, "/")
		if !aliasRE.MatchString(a) {
			return "", "", false
		}
		return a, skillScheme + path, true
	}
	a, u, found := strings.Cut(exposed, "+")
	if !found || !aliasRE.MatchString(a) || u == "" {
		return "", "", false
	}
	return a, u, true
}

// rewriteContent rewrites resource URIs in content items (resource links
// and embedded resources) to their exposed form.
func rewriteContent(alias string, items []json.RawMessage) []json.RawMessage {
	out := make([]json.RawMessage, len(items))
	for i, raw := range items {
		obj, err := wire.ParseObject(raw)
		if err != nil {
			out[i] = raw
			continue
		}
		switch obj.String("type") {
		case "resource_link":
			if u := obj.String("uri"); u != "" {
				obj.Set("uri", exposeURI(alias, u))
			}
		case "resource":
			res := obj.Obj("resource")
			if u := res.String("uri"); u != "" {
				res.Set("uri", exposeURI(alias, u))
				obj.Set("resource", res)
			}
		}
		out[i] = obj.Raw()
	}
	return out
}

// rewriteToolResult rewrites URIs inside a CallToolResult.
//
// A structuredContent that isn't a JSON object, such as the list a tool
// whose outputSchema Ilekun dropped returns, is one strict clients reject.
// It is dropped; when the result has no content to carry it, its JSON
// becomes a text block, so the caller still gets the result.
func rewriteToolResult(alias string, result json.RawMessage) json.RawMessage {
	obj, err := wire.ParseObject(result)
	if err != nil {
		return result
	}
	if sc, present := obj["structuredContent"]; present && !isJSONObject(sc) {
		delete(obj, "structuredContent")
		if !isJSONNull(sc) && len(obj.Array("content")) == 0 {
			text, _ := json.Marshal(map[string]string{"type": "text", "text": string(sc)})
			obj.Set("content", wire.RawArray([]json.RawMessage{text}))
		}
	}
	if !obj.Has("content") {
		return obj.Raw()
	}
	obj.Set("content", wire.RawArray(rewriteContent(alias, obj.Array("content"))))
	return obj.Raw()
}

// rewritePromptResult rewrites URIs inside a GetPromptResult.
func rewritePromptResult(alias string, result json.RawMessage) json.RawMessage {
	obj, err := wire.ParseObject(result)
	if err != nil || !obj.Has("messages") {
		return result
	}
	msgs := obj.Array("messages")
	for i, m := range msgs {
		mo, err := wire.ParseObject(m)
		if err != nil {
			continue
		}
		c := mo["content"]
		if len(c) > 0 && c[0] == '[' {
			var arr []json.RawMessage
			_ = json.Unmarshal(c, &arr)
			mo.Set("content", wire.RawArray(rewriteContent(alias, arr)))
		} else if len(c) > 0 {
			mo.Set("content", rewriteContent(alias, []json.RawMessage{c})[0])
		}
		msgs[i] = mo.Raw()
	}
	obj.Set("messages", wire.RawArray(msgs))
	return obj.Raw()
}

// rewriteReadResult rewrites contents[].uri of a ReadResourceResult.
func rewriteReadResult(alias string, result json.RawMessage) json.RawMessage {
	obj, err := wire.ParseObject(result)
	if err != nil || !obj.Has("contents") {
		return result
	}
	contents := obj.Array("contents")
	for i, c := range contents {
		co, err := wire.ParseObject(c)
		if err != nil {
			continue
		}
		if u := co.String("uri"); u != "" {
			co.Set("uri", exposeURI(alias, u))
		}
		contents[i] = co.Raw()
	}
	obj.Set("contents", wire.RawArray(contents))
	return obj.Raw()
}

// rewriteSkill rewrites a Skill entry's uri and resources[].uri.
func rewriteSkill(alias string, raw json.RawMessage) json.RawMessage {
	obj, err := wire.ParseObject(raw)
	if err != nil {
		return raw
	}
	if u := obj.String("uri"); u != "" {
		obj.Set("uri", exposeURI(alias, u))
	}
	if r := obj["resources"]; len(r) > 0 && r[0] == '[' {
		items := obj.Array("resources")
		for i, it := range items {
			io, err := wire.ParseObject(it)
			if err != nil {
				continue
			}
			if u := io.String("uri"); u != "" {
				io.Set("uri", exposeURI(alias, u))
			}
			items[i] = io.Raw()
		}
		obj.Set("resources", wire.RawArray(items))
	}
	return obj.Raw()
}
