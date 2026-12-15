package caddy_oidc

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/relvacode/caddy-oidc/internal/option"
	"go.uber.org/zap/exp/zapslog"
)

const (
	HttpClientDefaultMaxRetries                 = 5
	HttpClientDefaultRetryWaitMin               = caddy.Duration(1 * time.Second)
	HttpClientDefaultRetryWaitMax               = caddy.Duration(30 * time.Second)
	HttpClientDefaultConnectTimeout             = caddy.Duration(30 * time.Second) // Default from std
	HttpClientDefaultBackoff        HttpBackoff = HttpBackoffExponential
)

type HttpBackoff string

const (
	HttpBackoffExponential  HttpBackoff = "exponential"
	HttpBackoffLinearJitter HttpBackoff = "linear_jitter"
)

func (b HttpBackoff) Backoff() (retryablehttp.Backoff, error) {
	switch b {
	case HttpBackoffExponential:
		return retryablehttp.DefaultBackoff, nil
	case HttpBackoffLinearJitter:
		return retryablehttp.RateLimitLinearJitterBackoff, nil
	default:
		return nil, fmt.Errorf("unknown backoff type: %s", b)
	}
}

// HttpClientConfiguration configures the HTTP client used to communicate with the OIDC provider.
type HttpClientConfiguration struct {
	TLSInsecureSkipVerify option.Optional[bool]           `json:"tls_insecure_skip_verify,omitzero"`
	ConnectTimeout        option.Optional[caddy.Duration] `json:"connect_timeout,omitzero"`
	Timeout               option.Optional[caddy.Duration] `json:"timeout,omitzero"`
	MaxRetries            option.Optional[int]            `json:"max_retries,omitzero"`
	RetryWaitMin          option.Optional[caddy.Duration] `json:"retry_wait_min,omitzero"`
	RetryWaitMax          option.Optional[caddy.Duration] `json:"retry_wait_max,omitzero"`
	Backoff               HttpBackoff                     `json:"backoff,omitempty"`

	httpClient *http.Client
}

func (c *HttpClientConfiguration) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.SyntaxErr("http directive requires arguments")
	}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "tls_insecure_skip_verify":
			err := option.Flag(&c.TLSInsecureSkipVerify, d)
			if err != nil {
				return err
			}
		case "max_retries":
			var val string
			if !d.AllArgs(&val) {
				return d.ArgErr()
			}

			maxRetries, err := strconv.Atoi(val)
			if err != nil {
				return d.Errf("max_retries must be an integer: %v", err)
			}

			c.MaxRetries.SetTo(maxRetries)

		case "timeout":
			var val string
			if !d.AllArgs(&val) {
				return d.ArgErr()
			}

			timeout, err := caddy.ParseDuration(val)
			if err != nil {
				return d.Errf("timeout must be a valid duration: %v", err)
			}

			c.Timeout.SetTo(caddy.Duration(timeout))

		case "connect_timeout":
			var val string
			if !d.AllArgs(&val) {
				return d.ArgErr()
			}

			connectTimeout, err := caddy.ParseDuration(val)
			if err != nil {
				return d.Errf("connect_timeout must be a valid duration: %v", err)
			}

			c.ConnectTimeout.SetTo(caddy.Duration(connectTimeout))

		case "retry_wait_min":
			var val string
			if !d.AllArgs(&val) {
				return d.ArgErr()
			}

			retryWaitMin, err := caddy.ParseDuration(val)
			if err != nil {
				return d.Errf("retry_wait_min must be a valid duration: %v", err)
			}

			c.RetryWaitMin.SetTo(caddy.Duration(retryWaitMin))

		case "retry_wait_max":
			var val string
			if !d.AllArgs(&val) {
				return d.ArgErr()
			}

			retryWaitMax, err := caddy.ParseDuration(val)
			if err != nil {
				return d.Errf("retry_wait_max must be a valid duration: %v", err)
			}

			c.RetryWaitMax.SetTo(caddy.Duration(retryWaitMax))

		case "backoff":
			var val string
			if !d.AllArgs(&val) {
				return d.ArgErr()
			}

			c.Backoff = HttpBackoff(val)

		default:
			return d.Errf("unrecognized http subdirective '%s'", d.Val())
		}
	}

	return nil
}

func (c *HttpClientConfiguration) Provision(ctx caddy.Context) error {
	if c.Backoff == "" {
		c.Backoff = HttpClientDefaultBackoff
	}

	backoff, err := c.Backoff.Backoff()
	if err != nil {
		return err
	}

	log := ctx.Logger()

	retryClient := retryablehttp.NewClient()
	retryClient.Logger = slog.New(zapslog.NewHandler(log.Core(), zapslog.WithName(log.Name()), zapslog.WithCaller(false)))
	retryClient.RetryMax = c.MaxRetries.OrElse(HttpClientDefaultMaxRetries)
	retryClient.RetryWaitMin = time.Duration(c.RetryWaitMin.OrElse(HttpClientDefaultRetryWaitMin))
	retryClient.RetryWaitMax = time.Duration(c.RetryWaitMax.OrElse(HttpClientDefaultRetryWaitMax))
	retryClient.Backoff = backoff

	// Copy the default settings from HTTP DefaultTransport
	//nolint:forcetypeassert
	transport := http.DefaultTransport.(*http.Transport).Clone()

	transport.DialContext = (&net.Dialer{
		Timeout:   time.Duration(c.ConnectTimeout.OrElse(HttpClientDefaultConnectTimeout)),
		KeepAlive: 30 * time.Second, //nolint:mnd
	}).DialContext

	if c.TLSInsecureSkipVerify.OrElse(false) {
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = new(tls.Config)
		}

		transport.TLSClientConfig.InsecureSkipVerify = true
	}

	retryClient.HTTPClient = &http.Client{
		Transport: transport,
		Timeout:   time.Duration(c.Timeout.OrElse(0)),
	}

	c.httpClient = retryClient.StandardClient()

	return nil
}
