package main

import (
	"github.com/carlos-sarmiento/ilekun/internal/builtin/nebartvaproxy"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva"
)

func init() { newNebartva = buildNebartva }

// buildNebartva builds the Nebartva integration. One
// client is the attester and the authority proxy.
func buildNebartva(d NebartvaDeps) (NebartvaComponents, error) {
	client, err := nebartva.New(nebartva.Config{
		URL:             d.Config.AuthorityURL,
		ServiceID:       d.Config.ServiceID,
		ServiceToken:    d.Config.ServiceToken.Value(),
		ValidationToken: d.Config.ValidationToken.Value(),
		IssuerID:        d.Config.IssuerID,
		SignerID:        d.Config.SignerID,
		RelayID:         d.Config.RelayID,
		AgentIDPrefix:   d.Config.AgentIDPrefix,
		CAFile:          d.Config.CAFile,
	}, d.SigningKey)
	if err != nil {
		return NebartvaComponents{}, err
	}
	return NebartvaComponents{
		Authenticator:     nebartva.NewAuthenticator(client, d.Tokens),
		Attester:          client,
		AuthorityProxy:    client,
		ValidateHandler:   client.ValidationHandler(d.Catalog),
		RevocationHandler: client.RevocationHandler(),
		// The built-in tools reach the authority with the same trust as the
		// resource client, so nebartva.ca_file covers them too.
		Builtin: nebartvaproxy.New(client, client.AuthorityHTTPClient()),
		// The same client answers which agents Nebartva registers,
		// so Ilekun never holds an agent list Nebartva has not confirmed.
		Directory: client,
		Gateway:   client.GatewayPrincipal(),
	}, nil
}
