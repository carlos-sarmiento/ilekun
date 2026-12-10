package mcp

import (
	"encoding/json"
	"math"
	"strconv"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// paramHeaders computes the Mcp-Param-* headers a modern upstream expects
// for a tools/call, from x-mcp-header annotations in the tool's inputSchema
// (keys are the header name suffixes).
func paramHeaders(tool wire.Object, args wire.Object) map[string]string {
	out := map[string]string{}
	schema := tool.Obj("inputSchema")
	walkHeaderProps(schema.Obj("properties"), args, out)
	return out
}

func walkHeaderProps(props wire.Object, args wire.Object, out map[string]string) {
	for name, raw := range props {
		prop := wire.MustObject(raw)
		val, present := args[name]
		if h := prop.String("x-mcp-header"); h != "" && present {
			if s, ok := headerValue(val); ok {
				out[h] = wire.EncodeHeaderValue(s)
			}
		}
		if prop.Has("properties") && present {
			walkHeaderProps(prop.Obj("properties"), wire.MustObject(val), out)
		}
	}
}

// headerValue converts a primitive argument to its header string form.
func headerValue(raw json.RawMessage) (string, bool) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1<<53 {
			return strconv.FormatInt(int64(x), 10), true
		}
	}
	return "", false
}
