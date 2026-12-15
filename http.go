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
	httpClientDefaultMaxRetries                 = 5
	httpClientDefaultRetryWaitMin               = caddy.Duration(1 * time.Second)
	httpClientDefaultRetryWaitMax               = caddy.Duration(30 * time.Second)
	httpClientDefaultConnectTimeout             = caddy.Duration(30 * time.Second) // Default from std
	httpClientDefaultRequestTimeout             = caddy.Duration(60 * time.Second)
	httpClientDefaultBackoff        HTTPBackoff = HTTPBackoffExponential
)

// HTTPBackoff is the enumeration of the possible backoff configuration types, represented as a string.
type HTTPBackoff string

const (
	// HTTPBackoffExponential maps to retryablehttp.DefaultBackoff.
	HTTPBackoffExponential HTTPBackoff = "exponential"
	// HTTPBackoffLinearJitter maps to retryablehttp.RateLimitLinearJitterBackoff.
	HTTPBackoffLinearJitter HTTPBackoff = "linear_jitter"
)

func (b HTTPBackoff) Backoff() (retryablehttp.Backoff, error) {
	switch b {
	case HTTPBackoffExponential:
		return retryablehttp.DefaultBackoff, nil
	case HTTPBackoffLinearJitter:
		return retryablehttp.RateLimitLinearJitterBackoff, nil
	default:
		return nil, fmt.Errorf("unknown backoff type: %s", b)
	}
}

// HTTPClientConfiguration configures the HTTP client used to communicate with the OIDC provider.
type HTTPClientConfiguration struct {
	TLSInsecureSkipVerify option.Optional[bool]           `json:"tls_insecure_skip_verify,omitzero"`
	ConnectTimeout        option.Optional[caddy.Duration] `json:"connect_timeout,omitzero"`
	Timeout               option.Optional[caddy.Duration] `json:"timeout,omitzero"`
	RequestTimeout        option.Optional[caddy.Duration] `json:"request_timeout,omitzero"`
	MaxRetries            option.Optional[int]            `json:"max_retries,omitzero"`
	RetryWaitMin          option.Optional[caddy.Duration] `json:"retry_wait_min,omitzero"`
	RetryWaitMax          option.Optional[caddy.Duration] `json:"retry_wait_max,omitzero"`
	Backoff               HTTPBackoff                     `json:"backoff,omitempty"`

	httpClient *http.Client
}

//nolint:gocognit
func (c *HTTPClientConfiguration) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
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

		case "request_timeout":
			var val string
			if !d.AllArgs(&val) {
				return d.ArgErr()
			}

			timeout, err := caddy.ParseDuration(val)
			if err != nil {
				return d.Errf("request_timeout must be a valid duration: %v", err)
			}

			c.RequestTimeout.SetTo(caddy.Duration(timeout))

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

			c.Backoff = HTTPBackoff(val)

		default:
			return d.Errf("unrecognized http subdirective '%s'", d.Val())
		}
	}

	return nil
}

func (c *HTTPClientConfiguration) Provision(ctx caddy.Context) error {
	if c.Backoff == "" {
		c.Backoff = httpClientDefaultBackoff
	}

	backoff, err := c.Backoff.Backoff()
	if err != nil {
		return err
	}

	log := ctx.Logger()

	retryClient := retryablehttp.NewClient()
	retryClient.Logger = slog.New(zapslog.NewHandler(log.Core(), zapslog.WithName(log.Name()), zapslog.WithCaller(false)))
	retryClient.RetryMax = c.MaxRetries.OrElse(httpClientDefaultMaxRetries)
	retryClient.RetryWaitMin = time.Duration(c.RetryWaitMin.OrElse(httpClientDefaultRetryWaitMin))
	retryClient.RetryWaitMax = time.Duration(c.RetryWaitMax.OrElse(httpClientDefaultRetryWaitMax))
	retryClient.Backoff = backoff

	// Copy the default settings from HTTP DefaultTransport
	//nolint:forcetypeassert
	transport := http.DefaultTransport.(*http.Transport).Clone()

	transport.DialContext = (&net.Dialer{
		Timeout:   time.Duration(c.ConnectTimeout.OrElse(httpClientDefaultConnectTimeout)),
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
		Timeout:   time.Duration(c.RequestTimeout.OrElse(httpClientDefaultRequestTimeout)),
	}

	c.httpClient = retryClient.StandardClient()
	c.httpClient.Timeout = time.Duration(c.Timeout.OrElse(0))

	return nil
}
