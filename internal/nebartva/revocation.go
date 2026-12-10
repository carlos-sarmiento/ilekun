package nebartva

import (
	"net/http"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

// RevocationHandler serves POST /.well-known/nebartva/revocations through
// the shared resource package: the validation callback's bearer token, at
// most 16 KiB, and a lenient notice. Ilekun keeps no grant state of its own:
// every granted call asks Nebartva, so a revoked grant already stops working
// and a well-formed notice is acknowledged with 204 and otherwise ignored.
// Without callback credentials it answers 503.
func (c *Client) RevocationHandler() http.Handler {
	if c.resourceConfig == nil {
		return callbackNotConfigured()
	}
	return nebartvaresource.RevocationHandler(c.resourceConfig, nil)
}

func callbackNotConfigured() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeCallbackError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		writeCallbackError(w, http.StatusServiceUnavailable, "callback_not_configured")
	})
}
