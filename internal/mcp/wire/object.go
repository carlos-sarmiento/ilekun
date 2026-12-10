package wire

import (
	"bytes"
	"encoding/json"
)

// Object is a JSON object with raw values, so rewriting one field keeps every
// other field byte for byte.
type Object map[string]json.RawMessage

// ParseObject decodes a JSON object. Empty or null input yields an empty
// object.
func ParseObject(raw []byte) (Object, error) {
	o := Object{}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return o, nil
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, err
	}
	if o == nil {
		o = Object{}
	}
	return o, nil
}

// MustObject is ParseObject that returns an empty object on error.
func MustObject(raw []byte) Object {
	o, err := ParseObject(raw)
	if err != nil {
		return Object{}
	}
	return o
}

// Raw encodes the object.
func (o Object) Raw() json.RawMessage {
	if o == nil {
		return json.RawMessage(`{}`)
	}
	b, err := json.Marshal(map[string]json.RawMessage(o))
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

// Has reports whether key is present and not null.
func (o Object) Has(key string) bool {
	v, ok := o[key]
	return ok && !bytes.Equal(bytes.TrimSpace(v), []byte("null"))
}

// String returns a string field, or "".
func (o Object) String(key string) string {
	var s string
	if v, ok := o[key]; ok {
		_ = json.Unmarshal(v, &s)
	}
	return s
}

// Bool returns a boolean field, or false.
func (o Object) Bool(key string) bool {
	var b bool
	if v, ok := o[key]; ok {
		_ = json.Unmarshal(v, &b)
	}
	return b
}

// Int returns a numeric field, and whether it was a number.
func (o Object) Int(key string) (int64, bool) {
	var f float64
	v, ok := o[key]
	if !ok {
		return 0, false
	}
	if err := json.Unmarshal(v, &f); err != nil {
		return 0, false
	}
	return int64(f), true
}

// Obj returns a nested object field; missing or invalid yields an empty
// object.
func (o Object) Obj(key string) Object {
	return MustObject(o[key])
}

// Array returns an array field's raw elements.
func (o Object) Array(key string) []json.RawMessage {
	var a []json.RawMessage
	if v, ok := o[key]; ok {
		_ = json.Unmarshal(v, &a)
	}
	return a
}

// Set stores v (marshaled) under key. A json.RawMessage is stored as is.
func (o Object) Set(key string, v any) {
	switch x := v.(type) {
	case json.RawMessage:
		o[key] = x
	case Object:
		o[key] = x.Raw()
	default:
		b, err := json.Marshal(v)
		if err == nil {
			o[key] = b
		}
	}
}

// Clone returns a shallow copy.
func (o Object) Clone() Object {
	c := make(Object, len(o))
	for k, v := range o {
		c[k] = v
	}
	return c
}

// RawArray encodes raw elements as a JSON array.
func RawArray(items []json.RawMessage) json.RawMessage {
	if items == nil {
		return json.RawMessage(`[]`)
	}
	b, err := json.Marshal(items)
	if err != nil {
		return json.RawMessage(`[]`)
	}
	return b
}

// Marshal encodes v, returning null on failure.
func Marshal(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`null`)
	}
	return b
}
