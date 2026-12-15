package caddy_oidc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/relvacode/caddy-oidc/authenticator"
	"github.com/relvacode/caddy-oidc/internal/deferred"
	"github.com/relvacode/caddy-oidc/internal/option"
	"github.com/relvacode/caddy-oidc/template"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
)

func init() {
	caddy.RegisterModule(new(OIDCProviderModule))
}

const (
	// DefaultUsernameClaim is the default username claim to use for the BearerAuthenticator if none is specified.
	DefaultUsernameClaim = "sub"
)

var _ caddy.Module = (*OIDCProviderModule)(nil)
var _ caddy.Provisioner = (*OIDCProviderModule)(nil)
var _ caddy.Validator = (*OIDCProviderModule)(nil)
var _ caddyfile.Unmarshaler = (*OIDCProviderModule)(nil)

// OIDCProviderModule holds the configuration for an OIDC provider.
type OIDCProviderModule struct {
	Issuer                    string                                  `json:"issuer"`
	ClientID                  string                                  `json:"client_id"`
	ClientSecret              string                                  `json:"client_secret,omitempty"`
	Scope                     []string                                `json:"scope,omitempty"`
	Username                  string                                  `json:"username,omitempty"`
	Authenticators            *authenticator.Set                      `json:"authenticators,omitempty"`
	TLSInsecureSkipVerify     option.Optional[bool]                   `json:"tls_insecure_skip_verify,omitzero"`
	Http                      *HttpClientConfiguration                `json:"http,omitempty"`
	ProtectedResourceMetadata *ProtectedResourceMetadataConfiguration `json:"protected_resource_metadata,omitempty"`

	// TokenParams is an arbitrary map of additional key-values to set as URL parameters
	// when performing a code exchange. Values support Caddy placeholders such as
	// {file./path/to/secret} and {env.VAR} which are resolved at exchange time.
	TokenParams map[string]string `json:"token_params,omitempty"`
}

func (*OIDCProviderModule) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  moduleID + ".provider",
		New: func() caddy.Module { return new(OIDCProviderModule) },
	}
}

func (m *OIDCProviderModule) UnmarshalCaddyfileToken(d *caddyfile.Dispenser) (bool, error) {
	switch d.Val() {
	case "issuer":
		if !d.Args(&m.Issuer) {
			return false, d.ArgErr()
		}
	case "client_id":
		if !d.Args(&m.ClientID) {
			return false, d.ArgErr()
		}
	case "client_secret":
		if !d.Args(&m.ClientSecret) {
			return false, d.ArgErr()
		}

	case "username":
		if !d.Args(&m.Username) {
			return false, d.ArgErr()
		}
	case "authenticate":
		if m.Authenticators == nil {
			m.Authenticators = new(authenticator.Set)
		}

		err := m.Authenticators.UnmarshalCaddyfile(d)
		if err != nil {
			return false, err
		}

	case "tls_insecure_skip_verify":
		err := option.Flag(&m.TLSInsecureSkipVerify, d)
		if err != nil {
			return false, err
		}

	case "http":
		if m.Http == nil {
			m.Http = new(HttpClientConfiguration)
		}

		d.Prev()

		err := m.Http.UnmarshalCaddyfile(d)
		if err != nil {
			return false, err
		}

	case "protected_resource_metadata":
		m.ProtectedResourceMetadata = new(ProtectedResourceMetadataConfiguration)

		d.Prev()

		err := m.ProtectedResourceMetadata.UnmarshalCaddyfile(d)
		if err != nil {
			return false, err
		}
	case "token_params":
		m.TokenParams = make(map[string]string)

		for nesting := d.Nesting(); d.NextBlock(nesting); {
			key := d.Val()

			var value string
			if !d.Args(&value) {
				return false, d.ArgErr()
			}

			m.TokenParams[key] = value
		}
	case "scope":
		m.Scope = append(m.Scope, d.RemainingArgs()...)
	default:
		return false, nil
	}

	return true, nil
}

// UnmarshalCaddyfile sets up the OIDCProviderModule instance from Caddyfile tokens.
/*
	{
		issuer <issuer>
		client_id <client_id>
		authenticate <authenticator>
		scope [<scope>...]
		http <http>
		protected_resource <protected_resource>
	}
*/
func (m *OIDCProviderModule) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		ok, err := m.UnmarshalCaddyfileToken(d)
		if err != nil {
			return err
		}

		if !ok {
			return d.SyntaxErr("unrecognized subdirective")
		}
	}

	return nil
}

func (m *OIDCProviderModule) Provision(ctx caddy.Context) error {
	if m.ProtectedResourceMetadata == nil {
		m.ProtectedResourceMetadata = new(ProtectedResourceMetadataConfiguration)
	}

	if m.Authenticators == nil {
		m.Authenticators = new(authenticator.Set)
	}

	err := m.Authenticators.Provision(ctx)
	if err != nil {
		return err
	}

	if m.Scope == nil {
		m.Scope = []string{oidc.ScopeOpenID}
	}

	if m.Username == "" {
		m.Username = DefaultUsernameClaim
	}

	if m.Http == nil {
		m.Http = new(HttpClientConfiguration)
	}

	if m.TLSInsecureSkipVerify.IsSet {
		ctx.Logger(m).Warn("tls_insecure_skip_verify is deprecated, use http.tls_insecure_skip_verify instead")

		if !m.Http.TLSInsecureSkipVerify.IsSet {
			m.Http.TLSInsecureSkipVerify.SetTo(m.TLSInsecureSkipVerify.Value)
		}
	}

	err = m.Http.Provision(ctx)
	if err != nil {
		return err
	}

	return nil
}

func (m *OIDCProviderModule) Validate() error {
	if m.Issuer == "" {
		return errors.New("issuer cannot be empty")
	}

	if m.ClientID == "" {
		return errors.New("client_id cannot be empty")
	}

	err := m.Authenticators.Validate()
	if err != nil {
		return err
	}

	return nil
}

// Create creates a Provider instance from this provider module configuration.
func (m *OIDCProviderModule) Create(ctx caddy.Context) (*Provider, error) {
	var (
		log        = ctx.Logger(m)
		authorizer = &Provider{
			Log:               log,
			Authenticators:    *m.Authenticators,
			Clock:             time.Now,
			ProtectedResource: m.ProtectedResourceMetadata,
			Issuer:            m.Issuer,
			UsernameClaim:     m.Username,
			Discovery: deferred.Defer[*discoveryConfiguration](func() (*discoveryConfiguration, error) {
				providerCtx := context.WithValue(ctx, oauth2.HTTPClient, m.Http.httpClient)

				provider, err := oidc.NewProvider(providerCtx, m.Issuer)
				if err != nil {
					return nil, fmt.Errorf("oidc discovery failed: %w", err)
				}

				log.Debug("OIDC provider discovery successful", zap.Any("discovery", provider.Endpoint()))

				oauthConfigTemplate := &template.OAuth2ConfigTemplate{
					TemplateClientID:     m.ClientID,
					TemplateClientSecret: m.ClientSecret,
					Endpoint:             provider.Endpoint(),
					Scopes:               m.Scope,
				}

				return &discoveryConfiguration{
					HTTPClient:  m.Http.httpClient,
					Provider:    provider,
					Verifier:    template.NewReplacerTokenVerifierFromProvider(m.ClientID, provider),
					OAuth2:      oauthConfigTemplate,
					TokenParams: m.TokenParams,
				}, nil
			}),
		}
	)

	return authorizer, nil
}
