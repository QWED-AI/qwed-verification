package qwed

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// at joins userinfo to a host; in one literal it reads as a leaked password.
const at = "@"

// recorder is a Transport that answers every request and keeps it.
type recorder struct {
	requests []*http.Request
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.requests = append(r.requests, req)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(`{}`)),
		Request:    req,
	}, nil
}

func recorded(baseURL string, opts ...ClientOption) (*Client, *recorder) {
	sent := &recorder{}
	opts = append([]ClientOption{WithBaseURL(baseURL), WithHTTPClient(&http.Client{Transport: sent})}, opts...)
	return NewClient("the-key", opts...), sent
}

// everyRequest is every method of the client that sends the API key.
var everyRequest = map[string]func(context.Context, Verifier) error{
	"Health": func(ctx context.Context, v Verifier) error { _, err := v.Health(ctx); return err },
	"Verify": func(ctx context.Context, v Verifier) error { _, err := v.Verify(ctx, "q"); return err },
	"VerifyWithOptions": func(ctx context.Context, v Verifier) error {
		_, err := v.VerifyWithOptions(ctx, "q", &RequestOptions{})
		return err
	},
	"VerifyMath":  func(ctx context.Context, v Verifier) error { _, err := v.VerifyMath(ctx, "1"); return err },
	"VerifyLogic": func(ctx context.Context, v Verifier) error { _, err := v.VerifyLogic(ctx, "q"); return err },
	"VerifyCode":  func(ctx context.Context, v Verifier) error { _, err := v.VerifyCode(ctx, "c", "python"); return err },
	"VerifyFact":  func(ctx context.Context, v Verifier) error { _, err := v.VerifyFact(ctx, "c", "d"); return err },
	"VerifySQL":   func(ctx context.Context, v Verifier) error { _, err := v.VerifySQL(ctx, "q", "s", "d"); return err },
	"VerifyBatch": func(ctx context.Context, v Verifier) error { _, err := v.VerifyBatch(ctx, nil, nil); return err },
}

// Plain http to another machine: refused, and sent with WithAllowInsecureHTTP.
var plainHTTPElsewhere = []string{
	"http://qwed.example.com", "HTTP://QWED.EXAMPLE.COM", "http://qwed:8000", "http://10.0.0.5:8000",
	"http://192.168.1.10", "http://0.0.0" + ".0:8000", "http://[fe80::1]:8000", "http://[::]:8000",
	"http://[::ffff:10.0.0.5]:8000", "http://[::1%25eth0]:8000",
	// Names and userinfo that only look like this machine.
	"http://localhost.evil.example", "http://evil-localhost", "http://localhosts", "http://localhost.:8000",
	"http://127.0.0.1.evil.example", "http://localhost" + at + "evil.example", "http://localhost:8000" + at + "evil.example",
	"http://evil.example/localhost", "http://evil.example#localhost", "http://evil.example?next=http://localhost",
	// Look-alike letters and zero-width characters.
	"http://l\u043ecalhost:8000", "http://localho\u017ft:8000", "http://\uff4cocalhost:8000", "http://localhost\u200b:8000",
	"http://\uff11\uff12\uff17.0.0.1",
	// Forms of 127.0.0.1 that Go does not read as an address.
	"http://127.1:8000", "http://2130706433", "http://0x7f.0.0.1", "http://0x7f000001", "http://0177.0.0.1", "http://127.0.0.01",
}

// Not http or https with a host, or not a URL: refused, whatever the option.
var neverSent = []string{
	"", " ", "http://", "https://", "https:///path", "http:///localhost", "https://:443", "http://:8000", "https://u" + at,
	// No host, until the path is added: "https:/" + "/verify/math".
	"https:/", "http:/", "HTTPS:/", "https:", "http:", "https:/?", "https:/#", "https://?", "https://#", "https:///",
	"http:localhost:8000", "http:/localhost:8000", "https:qwed.example.com", "https:/qwed.example.com",
	"localhost:8000", "//localhost:8000", "/qwed", "qwed.example.com",
	"ftp://localhost", "ws://localhost:8000", "wss://qwed.example.com", "file:///etc/passwd", "httpss://qwed.example.com",
	" http://localhost:8000", "\thttp://localhost:8000", "http://localhost:8000\n", "http://local\thost", "http://local host",
	"http://localhost\\" + at + "evil.example", "http://localhost%00", "http://localhost%2eevil.example", "http://localhost:port",
	"\u200bhttp://localhost:8000", "\uff48ttp://localhost:8000",
}

func TestARequestThatIsNotProtectedIsNotSent(t *testing.T) {
	for _, baseURL := range append(append([]string{}, plainHTTPElsewhere...), neverSent...) {
		client, sent := recorded(baseURL)
		for name, call := range everyRequest {
			if err := call(context.Background(), client); !errors.Is(err, ErrInsecureTransport) {
				t.Errorf("%q: %s: want ErrInsecureTransport, got %v", baseURL, name, err)
			}
		}
		if len(sent.requests) != 0 {
			t.Errorf("%q: sent %d requests, the first to %s", baseURL, len(sent.requests), sent.requests[0].URL)
		}
	}
}

func TestAProtectedRequestIsSentToTheHostGiven(t *testing.T) {
	for baseURL, host := range map[string]string{
		"https://qwed.example.com":            "qwed.example.com",
		"HTTPS://qwed.example.com:8443/base":  "qwed.example.com:8443",
		"https://10.0.0.5":                    "10.0.0.5",
		"https://u" + at + "qwed.example.com": "qwed.example.com",
		// An empty port is the scheme's own. net/http drops the colon.
		"https://qwed.example.com:":      "qwed.example.com",
		"https://qwed.example.com:/v1/":  "qwed.example.com",
		"http://localhost:":              "localhost",
		"http://[::1]:":                  "[::1]",
		"https://QWED.example.com/?a=b":  "QWED.example.com",
		"https://b\u00fccher.example":    "b\u00fccher.example",
		"http://localhost:8000":          "localhost:8000",
		"http://localhost":               "localhost",
		"http://127.0.0.1:8000":          "127.0.0.1:8000",
		"http://127.5.5.5:9000":          "127.5.5.5:9000",
		"http://[::1]:8000":              "[::1]:8000",
		"http://[0:0:0:0:0:0:0:1]:8000":  "[0:0:0:0:0:0:0:1]:8000",
		"http://[::ffff:127.0.0.1]:8000": "[::ffff:127.0.0.1]:8000",
		// net/http would hand these two to the proxy HTTP_PROXY names, which
		// "localhost" in lower case is kept from.
		"http://LOCALHOST:8000": "localhost:8000",
		"HTTP://LocalHost":      "localhost",
	} {
		client, sent := recorded(baseURL)
		for name, call := range everyRequest {
			if err := call(context.Background(), client); err != nil {
				t.Errorf("%q: %s: %v", baseURL, name, err)
			}
		}
		if len(sent.requests) != len(everyRequest) {
			t.Fatalf("%q: sent %d requests, want %d", baseURL, len(sent.requests), len(everyRequest))
		}
		for _, req := range sent.requests {
			if req.URL.Host != host || req.Host != host || req.Header.Get("X-API-Key") != "the-key" {
				t.Errorf("%q: sent to %q (Host %q)", baseURL, req.URL.Host, req.Host)
			}
		}
	}
}

func TestTheKeyFetchKeepsLocalhostFromTheProxyToo(t *testing.T) {
	client, sent := recorded("http://LOCALHOST:8000")
	if _, err := client.GetJWKS(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got := sent.requests[0].URL.Host; got != "localhost:8000" {
		t.Fatalf("fetched from %q", got)
	}
}

// proxied gets the URL of each request the proxy of TestMain is sent.
var proxied = make(chan string, 100)

// TestMain runs the tests with HTTP_PROXY naming a proxy. net/http reads the
// variable once per process, so it is set before any request is made.
func TestMain(m *testing.M) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied <- r.URL.String()
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	for name, value := range map[string]string{
		"HTTP_PROXY": proxy.URL, "http_proxy": proxy.URL, "NO_PROXY": "", "no_proxy": "",
		"REQUEST_METHOD": "", // any other value reads as CGI, where net/http refuses HTTP_PROXY
	} {
		if err := os.Setenv(name, value); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	proxy.Close()
	os.Exit(code)
}

func TestRequestsToThisMachineDoNotGoToTheEnvironmentProxy(t *testing.T) {
	ctx := context.Background()
	for _, baseURL := range []string{"http://localhost:1", "http://LOCALHOST:1", "http://LocalHost:1", "http://127.0.0.1:1", "http://[::1]:1"} {
		// Most likely nothing listens there. What counts is what the proxy got.
		client := NewClient("the-key", WithBaseURL(baseURL))
		_, _ = client.VerifyMath(ctx, "1")
		_, _ = client.GetJWKS(ctx, true)
	}
	if len(proxied) != 0 {
		t.Fatalf("the proxy got %d requests, the first %s", len(proxied), <-proxied)
	}
	// The proxy is in use: a request to another machine goes to it.
	remote := NewClient("the-key", WithBaseURL("http://qwed.example.com"), WithAllowInsecureHTTP())
	if _, err := remote.Health(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-proxied; got != "http://qwed.example.com/health" {
		t.Fatalf("the proxy got %s", got)
	}
}

func TestWithAllowInsecureHTTPOpensPlainHTTPOnly(t *testing.T) {
	ctx := context.Background()
	for _, baseURL := range plainHTTPElsewhere {
		client, sent := recorded(baseURL, WithAllowInsecureHTTP())
		if _, err := client.Health(ctx); err != nil || len(sent.requests) != 1 {
			t.Errorf("%q: %v, %d requests", baseURL, err, len(sent.requests))
		}
		// Never the key fetch: a forged key would verify a forged answer.
		if _, err := client.GetJWKS(ctx, true); !errors.Is(err, ErrInsecureKeyFetch) {
			t.Errorf("%q: GetJWKS: %v", baseURL, err)
		}
		if len(sent.requests) != 1 {
			t.Errorf("%q: the keys were asked for", baseURL)
		}
	}
	for _, baseURL := range neverSent {
		client, sent := recorded(baseURL, WithAllowInsecureHTTP())
		_, err := client.Health(ctx)
		if !errors.Is(err, ErrInsecureTransport) || len(sent.requests) != 0 {
			t.Errorf("%q: %v, %d requests", baseURL, err, len(sent.requests))
		}
	}
}

func TestTheRefusalNamesOnlySchemeHostAndPort(t *testing.T) {
	const secret = "s3cret"
	rest := "/" + secret + "?token=" + secret + "#" + secret
	for baseURL, want := range map[string]string{
		"http://" + secret + ":" + secret + at + "qwed.example.com:8000" + rest: `"http://qwed.example.com:8000"`,
		"ftp://" + secret + ":" + secret + at + "qwed.example.com" + rest:       "https://",
		"http://" + secret + ":" + secret + at + "bad host" + rest:              "cannot be read",
	} {
		client, _ := recorded(baseURL)
		_, err := client.Health(context.Background())
		if !errors.Is(err, ErrInsecureTransport) {
			t.Fatalf("%q: %v", baseURL, err)
		}
		if text := err.Error(); strings.Contains(text, secret) || strings.Contains(text, "the-key") || !strings.Contains(text, want) {
			t.Errorf("%q: %s", baseURL, text)
		}
		// The option is named only where it would help.
		helps := strings.HasPrefix(want, `"http:`)
		if named := strings.Contains(err.Error(), "WithAllowInsecureHTTP"); named != helps {
			t.Errorf("%q: %s", baseURL, err)
		}
	}
}

func TestARedirectIsAnErrorAndNothingIsSentOn(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere++
		_, _ = w.Write([]byte(`{"status":"VERIFIED","admission":"ADMIT","proof_ref":"sha256:0"}`))
	}))
	defer other.Close()

	// A caller's own client that follows redirects does not change this.
	follows := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	for _, status := range []int{301, 302, 303, 307, 308} {
		redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, status)
		}))
		for _, opts := range [][]ClientOption{nil, {WithHTTPClient(follows)}, {WithAllowInsecureHTTP()}} {
			client := NewClient("the-key", append([]ClientOption{WithBaseURL(redirecting.URL)}, opts...)...)
			for name, call := range everyRequest {
				err := call(context.Background(), client)
				var refused *QWEDError
				if !errors.As(err, &refused) || refused.Code != "QWED-TRANSPORT-002" || refused.StatusCode != status {
					t.Errorf("%d: %s: %v", status, name, err)
				}
			}
			if resp, _ := client.VerifyMath(context.Background(), "1"); resp.IsAdmitted() {
				t.Errorf("%d: admitted", status)
			}
		}
		redirecting.Close()
	}
	if elsewhere != 0 {
		t.Fatalf("the redirect was followed: %d requests", elsewhere)
	}
	if follows.CheckRedirect(nil, nil) != nil {
		t.Fatal("the caller's client was changed")
	}
}

// net/http reads Location before it asks CheckRedirect. One that is not a URL
// is its error, with no code: an error all the same.
func TestARedirectWithNoReadableLocationIsAnError(t *testing.T) {
	for _, location := range []string{"", "http://[::1", "http://bad host/", "%zz", ":", "//"} {
		redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if location != "" {
				w.Header().Set("Location", location)
			}
			w.WriteHeader(http.StatusFound)
		}))
		client := NewClient("the-key", WithBaseURL(redirecting.URL))
		_, err := client.VerifyMath(context.Background(), "1")
		if err == nil {
			t.Errorf("%q: no error", location)
		}
		var refused *QWEDError
		if location == "" && (!errors.As(err, &refused) || refused.Code != "QWED-TRANSPORT-002") {
			t.Errorf("no Location: %v", err)
		}
		if _, err := client.GetJWKS(context.Background(), true); !errors.Is(err, ErrKeysUnavailable) {
			t.Errorf("%q: GetJWKS: %v", location, err)
		}
		redirecting.Close()
	}
}

func TestTheClientsTimeoutStillEndsARequest(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	started := time.Now()
	_, err := NewClient("the-key", WithBaseURL(slow.URL), WithTimeout(50*time.Millisecond)).Health(context.Background())
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || time.Since(started) > 5*time.Second {
		t.Fatalf("%v after %s", err, time.Since(started))
	}
}

// Whatever the base URL, a plain http request leaves only for this machine,
// read here by another parser than the client's, and https is not refused. Run it on with
// go test -fuzz FuzzPlainHTTPStaysOnThisMachine.
func FuzzPlainHTTPStaysOnThisMachine(f *testing.F) {
	for _, baseURL := range append(append([]string{"http://localhost:8000", "http://[::1]", "https://qwed.example.com", "https://qwed.example.com:"}, plainHTTPElsewhere...), neverSent...) {
		f.Add(baseURL)
	}
	f.Fuzz(func(t *testing.T, baseURL string) {
		client, sent := recorded(baseURL)
		_, err := client.VerifyMath(context.Background(), "1")
		// The host net/http reads in the base URL alone, with no path added.
		given, givenErr := http.NewRequest(http.MethodGet, baseURL, nil)
		if givenErr == nil && given.URL.Scheme == "https" && given.URL.Hostname() != "" && errors.Is(err, ErrInsecureTransport) {
			t.Fatalf("%q: https to a host was refused: %v", baseURL, err)
		}
		if (err == nil) != (len(sent.requests) == 1) {
			t.Fatalf("%q: %v, %d requests", baseURL, err, len(sent.requests))
		}
		for _, req := range sent.requests {
			host := req.URL.Hostname()
			if givenErr != nil || !strings.EqualFold(req.URL.Host, given.URL.Host) {
				t.Fatalf("%q: sent to %s", baseURL, req.URL)
			}
			address, notAddress := netip.ParseAddr(host)
			here := host == "localhost" || (notAddress == nil && address.Unmap().IsLoopback())
			if host == "" || (req.URL.Scheme != "https" && !(req.URL.Scheme == "http" && here)) {
				t.Fatalf("%q: sent to %s", baseURL, req.URL)
			}
		}
	})
}
