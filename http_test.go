package caddy_oidc

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/relvacode/caddy-oidc/internal/option"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPClientConfiguration_UnmarshalCaddyfile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     string
		expect    *HTTPClientConfiguration
		shouldErr bool
	}{
		{
			name:   "no block",
			input:  `http`,
			expect: &HTTPClientConfiguration{},
		},
		{
			name:   "empty block",
			input:  `http { }`,
			expect: &HTTPClientConfiguration{},
		},
		{
			name: "full configuration",
			input: `http {
				tls_insecure_skip_verify
				timeout 10s
				request_timeout 15s
				connect_timeout 5s
				max_retries 3
				retry_wait_min 2s
				retry_wait_max 20s
				backoff linear_jitter
			}`,
			expect: &HTTPClientConfiguration{
				TLSInsecureSkipVerify: option.Optional[bool]{IsSet: true, Value: true},
				Timeout:               option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(10 * time.Second)},
				RequestTimeout:        option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(15 * time.Second)},
				ConnectTimeout:        option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(5 * time.Second)},
				MaxRetries:            option.Optional[int]{IsSet: true, Value: 3},
				RetryWaitMin:          option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(2 * time.Second)},
				RetryWaitMax:          option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(20 * time.Second)},
				Backoff:               HTTPBackoffLinearJitter,
			},
		},
		{
			name: "zero values are set",
			input: `http {
				timeout 0
				request_timeout 0
				connect_timeout 0
				max_retries 0
				retry_wait_min 0
				retry_wait_max 0
			}`,
			expect: &HTTPClientConfiguration{
				Timeout:        option.Optional[caddy.Duration]{IsSet: true},
				RequestTimeout: option.Optional[caddy.Duration]{IsSet: true},
				ConnectTimeout: option.Optional[caddy.Duration]{IsSet: true},
				MaxRetries:     option.Optional[int]{IsSet: true},
				RetryWaitMin:   option.Optional[caddy.Duration]{IsSet: true},
				RetryWaitMax:   option.Optional[caddy.Duration]{IsSet: true},
			},
		},
		{
			name: "tls_insecure_skip_verify on",
			input: `http {
				tls_insecure_skip_verify on
			}`,
			expect: &HTTPClientConfiguration{
				TLSInsecureSkipVerify: option.Optional[bool]{IsSet: true, Value: true},
			},
		},
		{
			name: "tls_insecure_skip_verify off",
			input: `http {
				tls_insecure_skip_verify off
			}`,
			expect: &HTTPClientConfiguration{
				TLSInsecureSkipVerify: option.Optional[bool]{IsSet: true, Value: false},
			},
		},
		{
			name: "retry_wait_max does not set retry_wait_min",
			input: `http {
				retry_wait_max 15s
			}`,
			expect: &HTTPClientConfiguration{
				RetryWaitMax: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(15 * time.Second)},
			},
		},
		{
			name: "day duration",
			input: `http {
				timeout 1d
			}`,
			expect: &HTTPClientConfiguration{
				Timeout: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(24 * time.Hour)},
			},
		},
		{
			name: "request_timeout does not set timeout",
			input: `http {
				request_timeout 30s
			}`,
			expect: &HTTPClientConfiguration{
				RequestTimeout: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(30 * time.Second)},
			},
		},
		{
			name: "invalid tls_insecure_skip_verify argument",
			input: `http {
				tls_insecure_skip_verify yes
			}`,
			shouldErr: true,
		},
		{
			name: "max_retries not an integer",
			input: `http {
				max_retries abc
			}`,
			shouldErr: true,
		},
		{
			name: "max_retries missing argument",
			input: `http {
				max_retries
			}`,
			shouldErr: true,
		},
		{
			name: "max_retries extra argument",
			input: `http {
				max_retries 1 2
			}`,
			shouldErr: true,
		},
		{
			name: "invalid timeout",
			input: `http {
				timeout abc
			}`,
			shouldErr: true,
		},
		{
			name: "invalid request_timeout",
			input: `http {
				request_timeout abc
			}`,
			shouldErr: true,
		},
		{
			name: "request_timeout missing argument",
			input: `http {
				request_timeout
			}`,
			shouldErr: true,
		},
		{
			name: "invalid connect_timeout",
			input: `http {
				connect_timeout abc
			}`,
			shouldErr: true,
		},
		{
			name: "invalid retry_wait_min",
			input: `http {
				retry_wait_min abc
			}`,
			shouldErr: true,
		},
		{
			name: "invalid retry_wait_max",
			input: `http {
				retry_wait_max abc
			}`,
			shouldErr: true,
		},
		{
			name: "duration extra argument",
			input: `http {
				timeout 1s 2s
			}`,
			shouldErr: true,
		},
		{
			name: "backoff missing argument",
			input: `http {
				backoff
			}`,
			shouldErr: true,
		},
		{
			name: "unknown subdirective",
			input: `http {
				unknown
			}`,
			shouldErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := new(HTTPClientConfiguration)
			d := caddyfile.NewTestDispenser(tt.input)

			err := cfg.UnmarshalCaddyfile(d)
			if tt.shouldErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.expect, cfg)
		})
	}
}

func TestHTTPBackoff_Backoff(t *testing.T) {
	t.Parallel()

	tests := []struct {
		backoff   HTTPBackoff
		expect    retryablehttp.Backoff
		shouldErr bool
	}{
		{backoff: HTTPBackoffExponential, expect: retryablehttp.DefaultBackoff},
		{backoff: HTTPBackoffLinearJitter, expect: retryablehttp.RateLimitLinearJitterBackoff},
		{backoff: "", shouldErr: true},
		{backoff: "invalid", shouldErr: true},
	}

	for _, tt := range tests {
		t.Run(string(tt.backoff), func(t *testing.T) {
			t.Parallel()

			backoff, err := tt.backoff.Backoff()
			if tt.shouldErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assertSameFunc(t, tt.expect, backoff)
		})
	}
}

// assertSameFunc asserts that two function values refer to the same function.
func assertSameFunc(t *testing.T, expect, actual any) {
	t.Helper()

	assert.Equal(t, reflect.ValueOf(expect).Pointer(), reflect.ValueOf(actual).Pointer())
}

// provisionHTTPClient provisions cfg and returns the underlying retryable client.
func provisionHTTPClient(t *testing.T, cfg *HTTPClientConfiguration) *retryablehttp.Client {
	t.Helper()

	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(cancel)

	require.NoError(t, cfg.Provision(ctx))
	require.NotNil(t, cfg.httpClient)

	rt, ok := cfg.httpClient.Transport.(*retryablehttp.RoundTripper)
	require.True(t, ok, "expected transport to be *retryablehttp.RoundTripper, got %T", cfg.httpClient.Transport)
	require.NotNil(t, rt.Client)

	return rt.Client
}

func TestHTTPClientConfiguration_Provision_Defaults(t *testing.T) {
	t.Parallel()

	cfg := new(HTTPClientConfiguration)
	client := provisionHTTPClient(t, cfg)

	assert.Equal(t, httpClientDefaultBackoff, cfg.Backoff)
	assert.Equal(t, httpClientDefaultMaxRetries, client.RetryMax)
	assert.Equal(t, time.Duration(httpClientDefaultRetryWaitMin), client.RetryWaitMin)
	assert.Equal(t, time.Duration(httpClientDefaultRetryWaitMax), client.RetryWaitMax)
	assertSameFunc(t, retryablehttp.DefaultBackoff, client.Backoff)

	require.NotNil(t, client.HTTPClient)
	assert.Equal(t, time.Duration(httpClientDefaultRequestTimeout), client.HTTPClient.Timeout)
	assert.Equal(t, time.Duration(0), cfg.httpClient.Timeout)

	transport, ok := client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)

	if transport.TLSClientConfig != nil {
		assert.False(t, transport.TLSClientConfig.InsecureSkipVerify)
	}

	// Must not modify the shared default transport
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	assert.NotSame(t, defaultTransport, transport)
}

func TestHTTPClientConfiguration_Provision_Configured(t *testing.T) {
	t.Parallel()

	cfg := &HTTPClientConfiguration{
		TLSInsecureSkipVerify: option.Optional[bool]{IsSet: true, Value: true},
		Timeout:               option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(10 * time.Second)},
		RequestTimeout:        option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(15 * time.Second)},
		ConnectTimeout:        option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(5 * time.Second)},
		MaxRetries:            option.Optional[int]{IsSet: true, Value: 3},
		RetryWaitMin:          option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(2 * time.Second)},
		RetryWaitMax:          option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(20 * time.Second)},
		Backoff:               HTTPBackoffLinearJitter,
	}

	client := provisionHTTPClient(t, cfg)

	assert.Equal(t, 3, client.RetryMax)
	assert.Equal(t, 2*time.Second, client.RetryWaitMin)
	assert.Equal(t, 20*time.Second, client.RetryWaitMax)
	assertSameFunc(t, retryablehttp.RateLimitLinearJitterBackoff, client.Backoff)
	assert.Equal(t, 15*time.Second, client.HTTPClient.Timeout)
	assert.Equal(t, 10*time.Second, cfg.httpClient.Timeout)

	transport, ok := client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.TLSClientConfig)
	assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)

	// The shared default transport must not be affected
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)

	if defaultTransport.TLSClientConfig != nil {
		assert.False(t, defaultTransport.TLSClientConfig.InsecureSkipVerify)
	}
}

func TestHTTPClientConfiguration_Provision_ExplicitZero(t *testing.T) {
	t.Parallel()

	cfg := &HTTPClientConfiguration{
		Timeout:        option.Optional[caddy.Duration]{IsSet: true},
		RequestTimeout: option.Optional[caddy.Duration]{IsSet: true},
		MaxRetries:     option.Optional[int]{IsSet: true},
		RetryWaitMin:   option.Optional[caddy.Duration]{IsSet: true},
		RetryWaitMax:   option.Optional[caddy.Duration]{IsSet: true},
	}

	client := provisionHTTPClient(t, cfg)

	assert.Equal(t, 0, client.RetryMax)
	assert.Equal(t, time.Duration(0), client.RetryWaitMin)
	assert.Equal(t, time.Duration(0), client.RetryWaitMax)
	assert.Equal(t, time.Duration(0), client.HTTPClient.Timeout)
	assert.Equal(t, time.Duration(0), cfg.httpClient.Timeout)
}

func TestHTTPClientConfiguration_Provision_TLSInsecureSkipVerifyOff(t *testing.T) {
	t.Parallel()

	cfg := &HTTPClientConfiguration{
		TLSInsecureSkipVerify: option.Optional[bool]{IsSet: true, Value: false},
	}

	client := provisionHTTPClient(t, cfg)

	transport, ok := client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)

	if transport.TLSClientConfig != nil {
		assert.False(t, transport.TLSClientConfig.InsecureSkipVerify)
	}
}

func TestHTTPClientConfiguration_Provision_InvalidBackoff(t *testing.T) {
	t.Parallel()

	cfg := &HTTPClientConfiguration{
		Backoff: "invalid",
	}

	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	defer cancel()

	require.Error(t, cfg.Provision(ctx))
}

func TestHTTPClientConfiguration_Retries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		maxRetries option.Optional[int]
		expectHits int32
	}{
		{name: "no retries", maxRetries: option.Optional[int]{IsSet: true, Value: 0}, expectHits: 1},
		{name: "two retries", maxRetries: option.Optional[int]{IsSet: true, Value: 2}, expectHits: 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var hits atomic.Int32

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(srv.Close)

			cfg := &HTTPClientConfiguration{
				MaxRetries:   tt.maxRetries,
				RetryWaitMin: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
				RetryWaitMax: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
			}

			provisionHTTPClient(t, cfg)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
			require.NoError(t, err)

			resp, err := cfg.httpClient.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}

			require.Error(t, err)
			assert.Equal(t, tt.expectHits, hits.Load())
		})
	}
}

func TestHTTPClientConfiguration_RetriesThenSucceeds(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}

		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	cfg := &HTTPClientConfiguration{
		MaxRetries:   option.Optional[int]{IsSet: true, Value: 5},
		RetryWaitMin: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
		RetryWaitMax: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
	}

	provisionHTTPClient(t, cfg)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)

	resp, err := cfg.httpClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, int32(3), hits.Load())
}

// newHangingServer returns a test server whose handler blocks until the client goes away,
// along with a counter of the requests it has received.
func newHangingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32

	release := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)

		select {
		case <-release:
		case <-r.Context().Done():
		}

		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	return srv, &hits
}

// TestHTTPClientConfiguration_RequestTimeout checks that request_timeout applies to each
// individual attempt, so a timed-out attempt is retried.
func TestHTTPClientConfiguration_RequestTimeout(t *testing.T) {
	t.Parallel()

	srv, hits := newHangingServer(t)

	cfg := &HTTPClientConfiguration{
		RequestTimeout: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(50 * time.Millisecond)},
		MaxRetries:     option.Optional[int]{IsSet: true, Value: 2},
		RetryWaitMin:   option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
		RetryWaitMax:   option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
	}

	provisionHTTPClient(t, cfg)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)

	start := time.Now()

	resp, err := cfg.httpClient.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Equal(t, int32(3), hits.Load())
}

// TestHTTPClientConfiguration_Timeout checks that timeout bounds the whole request,
// including retries, cutting it short even when the per-attempt timeout has not elapsed.
func TestHTTPClientConfiguration_Timeout(t *testing.T) {
	t.Parallel()

	srv, hits := newHangingServer(t)

	cfg := &HTTPClientConfiguration{
		Timeout:      option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(50 * time.Millisecond)},
		MaxRetries:   option.Optional[int]{IsSet: true, Value: 5},
		RetryWaitMin: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
		RetryWaitMax: option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
	}

	provisionHTTPClient(t, cfg)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)

	start := time.Now()

	resp, err := cfg.httpClient.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
	assert.Equal(t, int32(1), hits.Load())
}

func TestHTTPClientConfiguration_TLSInsecureSkipVerify(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		skip      option.Optional[bool]
		shouldErr bool
	}{
		{name: "default verifies", shouldErr: true},
		{name: "explicitly off verifies", skip: option.Optional[bool]{IsSet: true, Value: false}, shouldErr: true},
		{name: "on skips verification", skip: option.Optional[bool]{IsSet: true, Value: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var hits atomic.Int32

			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(srv.Close)

			cfg := &HTTPClientConfiguration{
				TLSInsecureSkipVerify: tt.skip,
				RetryWaitMin:          option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
				RetryWaitMax:          option.Optional[caddy.Duration]{IsSet: true, Value: caddy.Duration(time.Millisecond)},
			}

			provisionHTTPClient(t, cfg)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
			require.NoError(t, err)

			resp, err := cfg.httpClient.Do(req)
			if resp != nil {
				t.Cleanup(func() { _ = resp.Body.Close() })
			}

			if tt.shouldErr {
				require.Error(t, err)
				assert.Equal(t, int32(0), hits.Load())

				return
			}

			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, resp.StatusCode)
		})
	}
}
