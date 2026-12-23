package qwed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// ErrInsecureTransport is wrapped by the error of every request to a base URL
// that would not protect the API key on the way (#828): plain http to another
// machine, or a URL that is not http or https with a host. The request is not
// sent. Use https, or WithAllowInsecureHTTP where the network to the server
// is trusted. Test with errors.Is.
var ErrInsecureTransport = errors.New("qwed: insecure transport")

// codeRedirect is the QWEDError code of a request the server answered with a
// redirect, the same as the TypeScript SDK's.
const codeRedirect = "QWED-TRANSPORT-002"

// WithAllowInsecureHTTP lets the client send the API key, and every query, in
// clear text over plain http to another machine (#828). Use it only where the
// network to the server is trusted, such as a private or container network;
// https, and http to this machine, do not need it. It opens http only, and
// never the fetch of the server's attestation keys: to verify attestations,
// such a client must be given them (WithJWKS).
func WithAllowInsecureHTTP() ClientOption {
	return func(c *Client) {
		c.allowInsecureHTTP = true
	}
}

// isLocalhost reports whether host is the name "localhost", in any case.
// Not strings.EqualFold, which also takes look-alikes such as "localho\u017ft".
func isLocalhost(host string) bool {
	return strings.ToLower(host) == "localhost"
}

// transportIsProtected reports whether what is sent to target cannot be read
// or changed on the way: https to a host, or plain http to this machine
// ("localhost" or a loopback address). It is the rule of the client's requests
// (#828) and of its key fetch (#735). allowPlainHTTP also takes plain http to
// any host.
func transportIsProtected(target *url.URL, allowPlainHTTP bool) bool {
	host := target.Hostname()
	if host == "" {
		return false
	}
	switch target.Scheme {
	case "https":
		return true
	case "http":
		ip := net.ParseIP(host)
		return allowPlainHTTP || isLocalhost(host) || (ip != nil && ip.IsLoopback())
	}
	return false
}

// newRequest makes a request to path on the server, or returns an error that
// wraps ErrInsecureTransport when what it carries would not be protected. It
// checks the request's own URL, the one net/http connects to.
func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		var unreadable *url.Error
		if errors.As(err, &unreadable) {
			// Not wrapped: it holds the whole URL, and a password in it.
			return nil, fmt.Errorf("%w: the base URL cannot be read as a URL", ErrInsecureTransport)
		}
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	if !transportIsProtected(req.URL, c.allowInsecureHTTP) {
		if !transportIsProtected(req.URL, true) {
			// Not plain http either: the option would not help, so it is not named.
			return nil, fmt.Errorf("%w: the base URL must be an https:// URL, or http:// to this machine, with a host", ErrInsecureTransport)
		}
		// Only the scheme, host and port: userinfo, a path or a query may hold
		// a credential, and the error is likely to be logged.
		return nil, fmt.Errorf("%w: %q would get the API key and every query in clear text: "+
			"plain http is used only to this machine (localhost, a loopback address). "+
			"Use https, or WithAllowInsecureHTTP if the network to the server is trusted",
			ErrInsecureTransport, req.URL.Scheme+"://"+req.URL.Host)
	}
	if isLocalhost(req.URL.Hostname()) {
		// net/http keeps a request to "localhost" from the proxy HTTP_PROXY
		// names, but only in lower case: "LOCALHOST" would go to the proxy.
		req.URL.Host = strings.ToLower(req.URL.Host)
		req.Host = req.URL.Host
	}
	return req, nil
}

// send sends the request once. A redirect is the answer, not followed:
// net/http would send the API key, and a request's body, on to wherever it
// points, plain http on another machine included.
func (c *Client) send(req *http.Request) (*http.Response, error) {
	noRedirects := *c.httpClient
	noRedirects.Transport = withoutLocation{c.httpClient.Transport}
	return noRedirects.Do(req)
}

// withoutLocation drops the Location of a redirect, and with none http.Client
// hands back the redirect itself. A CheckRedirect would come too late:
// http.Client reads Location first, and one that is not a URL ends in an error
// with no status.
type withoutLocation struct {
	next http.RoundTripper // nil is http.DefaultTransport, as in http.Client
}

func (t withoutLocation) RoundTrip(req *http.Request) (*http.Response, error) {
	next := t.next
	if next == nil {
		next = http.DefaultTransport
	}
	resp, err := next.RoundTrip(req)
	if resp != nil && isRedirect(resp.StatusCode) {
		resp.Header.Del("Location")
	}
	return resp, err
}

// isRedirect reports whether status is one net/http follows.
func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}
