package caddy_oidc

import (
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOIDCProvider_UnmarshalCaddyfile(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		shouldErr bool
		expect    string
	}{
		{
			name: "full configuration",
			input: `{
				issuer http://openid/example
				client_id xyz
				scope openid email profile
				username email
				authenticate bearer
				authenticate cookie {
					name session_id
					same_site strict
					insecure
					secret gdkCwfGeY7yYMkQcvB8jUqgV1YwgBjAb
					claim email role
					redirect_url http://localhost/oauth/callback
				}
				protected_resource_metadata {
					audience
				}
			}`,
			shouldErr: false,
			expect: `{
  "issuer": "http://openid/example",
  "client_id": "xyz",
  "scope": [
    "openid",
    "email",
    "profile"
  ],
  "username": "email",
  "authenticators": {
    "authenticators": [
      {
        "authenticator": "bearer"
      },
      {
        "name": "session_id",
        "same_site": "strict",
        "insecure": true,
        "secret": "gdkCwfGeY7yYMkQcvB8jUqgV1YwgBjAb",
        "claims": [
          "email",
          "role"
        ],
		"redirect_url": "http://localhost/oauth/callback",
        "authenticator": "cookie"
      }
    ]
  },
  "protected_resource_metadata": {
    "disable": false,
    "audience": true
  }
}`,
		},
		{
			name: "missing issuer_url argument",
			input: `{
				issuer_url
			}`,
			shouldErr: true,
		},
		{
			name: "invalid cookie same_site",
			input: `{
				cookie {
					same_site invalid
				}
			}`,
			shouldErr: true,
		},
		{
			name: "unknown directive",
			input: `{
				unknown_directive foo
			}`,
			shouldErr: true,
		},
		{
			name: "with defaults",
			input: `{
			}`,
			expect: `{"client_id":"", "issuer":""}`,
		},
		{
			name: "token_params configuration",
			input: `{
				issuer http://openid/example
				client_id xyz
				token_params {
					client_assertion_type urn:ietf:params:oauth:client-assertion-type:jwt-bearer
					client_assertion {file./var/run/secrets/token}
				}
			}`,
			shouldErr: false,
			expect: `{
  "issuer": "http://openid/example",
  "client_id": "xyz",
  "token_params": {
    "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    "client_assertion": "{file./var/run/secrets/token}"
  }
}`,
		},
		{
			name: "token_params missing value",
			input: `{
				issuer http://openid/example
				client_id xyz
				token_params {
					client_assertion_type
				}
			}`,
			shouldErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COOKIE_SECRET", "VTQOz22ZZiyYNciwtDyckU1aJWQSCXnm")

			module := new(OIDCProviderModule)
			d := caddyfile.NewTestDispenser(tt.input)

			err := module.UnmarshalCaddyfile(d)

			if tt.shouldErr {
				assert.Error(t, err)

				return
			}

			require.NoError(t, err)

			jsonBytes, err := json.Marshal(module)
			require.NoError(t, err)
			assert.JSONEq(t, tt.expect, string(jsonBytes))

			ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
			defer cancel()

			err = module.Provision(ctx)
			require.NoError(t, err)
		})
	}
}
