package qwed

// #319: the Go SDK verifies attestations.
//
// Tokens are signed at test time with a key generated here, shaped as the
// server issues them (ES256, typ qwed-attestation+jwt, kid naming the key);
// none is stored in the repository.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testProof = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	testQuery = "2+2=4"
	testKid   = "did:qwed:node:local#test-key"
)

type testKey struct {
	private *ecdsa.PrivateKey
	jwks    *JWKS
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{private: private, jwks: &JWKS{Keys: []JWK{jwkOf(&private.PublicKey, testKid)}}}
}

func jwkOf(public *ecdsa.PublicKey, kid string) JWK {
	return JWK{
		Kty: "EC", Crv: "P-256", Kid: kid, Alg: "ES256", Use: "sig",
		X: b64(public.X.FillBytes(make([]byte, 32))),
		Y: b64(public.Y.FillBytes(make([]byte, 32))),
	}
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func b64JSON(t *testing.T, value interface{}) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b64(data)
}

func defaultHeader() map[string]interface{} {
	return map[string]interface{}{"alg": "ES256", "typ": "qwed-attestation+jwt", "kid": testKid}
}

// sign signs header.claims with key; highS gives the other valid signature,
// (r, n - s), which the server's own library may produce.
func sign(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]interface{}, highS bool) string {
	t.Helper()
	input := b64JSON(t, header) + "." + b64JSON(t, claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	half := new(big.Int).Rsh(n, 1)
	if highS != (s.Cmp(half) > 0) {
		s = new(big.Int).Sub(n, s)
	}
	return input + "." + b64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func testClaims(overrides map[string]interface{}) map[string]interface{} {
	now := time.Now().Unix()
	claims := map[string]interface{}{
		"iss": "did:qwed:node:local",
		"sub": StatementHash(testQuery),
		"iat": now,
		"exp": now + 3600,
		"jti": "att_test",
		"qwed": map[string]interface{}{
			"version":    "1.0",
			"result":     map[string]interface{}{"status": "VERIFIED", "verified": true, "engine": "math", "confidence": 1},
			"query_hash": StatementHash(testQuery),
			"proof_hash": testProof,
		},
	}
	for name, value := range overrides {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}
	return claims
}

func mustReject(t *testing.T, err error, want error, fragment string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want an error wrapping %v", err, want)
	}
	if fragment != "" && !strings.Contains(err.Error(), fragment) {
		t.Fatalf("got %q, want it to mention %q", err, fragment)
	}
}

// ============================================================================
// VerifyAttestation
// ============================================================================

func TestAGenuineAttestationVerifies(t *testing.T) {
	key := newTestKey(t)
	for _, highS := range []bool{false, true} {
		token := sign(t, key.private, defaultHeader(), testClaims(nil), highS)

		claims, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Query: testQuery})

		if err != nil {
			t.Fatalf("highS=%v: %v", highS, err)
		}
		if claims.QWED.ProofHash != testProof || claims.QWED.Result.Status != "VERIFIED" || claims.Issuer != DefaultIssuer {
			t.Fatalf("claims: %+v", claims)
		}
	}
}

func TestStatementHashIsTheServersQueryHash(t *testing.T) {
	// sha256("2+2=4"), as Python's hashlib and the server's query_hash give it.
	want := "sha256:ccb87154d21d3d96a3835bcdba1aa5f3481a06d34a84f437a7ba312bef8c8b43"
	if got := StatementHash(testQuery); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestRefusals(t *testing.T) {
	key := newTestKey(t)
	forger := newTestKey(t)
	now := time.Now().Unix()
	genuine := sign(t, key.private, defaultHeader(), testClaims(nil), false)
	parts := strings.Split(genuine, ".")

	cases := []struct {
		name     string
		token    string
		proofRef string
		opts     AttestationOptions
		want     error
		fragment string
	}{
		{"another answer's token", genuine, "sha256:" + strings.Repeat("f", 64), AttestationOptions{}, ErrAttestation, "another answer"},
		{"another statement", genuine, testProof, AttestationOptions{Query: "2+2=5"}, ErrAttestation, "another statement"},
		{"not VERIFIED", sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{
			"qwed": map[string]interface{}{"version": "1.0", "result": map[string]interface{}{"status": "BLOCKED"}, "proof_hash": testProof},
		}), false), testProof, AttestationOptions{}, ErrAttestation, "VERIFIED"},
		{"expired", sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"exp": now - 30}), false),
			testProof, AttestationOptions{}, ErrAttestation, "expired"},
		{"another issuer", sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"iss": "did:example:other"}), false),
			testProof, AttestationOptions{}, ErrAttestation, "issuer"},
		{"a missing claim", sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"jti": nil}), false),
			testProof, AttestationOptions{}, ErrAttestation, "jti"},
		{"before its nbf", sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"nbf": now + 30}), false),
			testProof, AttestationOptions{}, ErrAttestation, "not yet valid"},
		{"an nbf that is not a number", sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"nbf": "soon"}), false),
			testProof, AttestationOptions{}, ErrAttestation, "claims"},
		{"another key under the right kid", sign(t, forger.private, defaultHeader(), testClaims(nil), false),
			testProof, AttestationOptions{}, ErrKeyMismatch, "signature"},
		{"a payload changed after signing", parts[0] + "." + b64JSON(t, testClaims(map[string]interface{}{"jti": "att_other"})) + "." + parts[2],
			testProof, AttestationOptions{}, ErrKeyMismatch, "signature"},
		{"a kid the JWKS does not hold", sign(t, key.private, map[string]interface{}{"alg": "ES256", "typ": "qwed-attestation+jwt", "kid": "other"}, testClaims(nil), false),
			testProof, AttestationOptions{}, ErrKeyMismatch, "kid"},
		{"no kid", sign(t, key.private, map[string]interface{}{"alg": "ES256", "typ": "qwed-attestation+jwt"}, testClaims(nil), false),
			testProof, AttestationOptions{}, ErrAttestation, "no key"},
		{"not a QWED attestation", sign(t, key.private, map[string]interface{}{"alg": "ES256", "typ": "JWT", "kid": testKid}, testClaims(nil), false),
			testProof, AttestationOptions{}, ErrAttestation, "not a QWED attestation"},
		{"alg none", b64JSON(t, map[string]interface{}{"alg": "none", "typ": "qwed-attestation+jwt", "kid": testKid}) + "." + parts[1] + ".x",
			testProof, AttestationOptions{}, ErrAttestation, "ES256"},
		{"alg HS256", b64JSON(t, map[string]interface{}{"alg": "HS256", "typ": "qwed-attestation+jwt", "kid": testKid}) + "." + parts[1] + "." + parts[2],
			testProof, AttestationOptions{}, ErrAttestation, "ES256"},
		{"no token", "", testProof, AttestationOptions{}, ErrAttestation, "no attestation"},
		{"no proof_ref", genuine, "", AttestationOptions{}, ErrAttestation, "no proof_ref"},
		{"not a JWT", "not.a.jwt", testProof, AttestationOptions{}, ErrAttestation, "not a JWT"},
		{"two segments", "a.b", testProof, AttestationOptions{}, ErrAttestation, "not a JWT"},
		{"not base64", "%%.%%.%%", testProof, AttestationOptions{}, ErrAttestation, "not a JWT"},
		{"a header that is not an object", "W10." + parts[1] + "." + parts[2], testProof, AttestationOptions{}, ErrAttestation, "not a JWT"},
		{"a signature that is no base64", parts[0] + "." + parts[1] + ".A", testProof, AttestationOptions{}, ErrAttestation, "not a JWT"},
		{"a signature of the wrong length", parts[0] + "." + parts[1] + "." + b64([]byte("short")), testProof, AttestationOptions{}, ErrKeyMismatch, "signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := VerifyAttestation(tc.token, key.jwks, tc.proofRef, tc.opts)
			if claims != nil {
				t.Fatalf("verified: %+v", claims)
			}
			mustReject(t, err, tc.want, tc.fragment)
		})
	}
}

func TestExpiryLeewayAndBoundary(t *testing.T) {
	key := newTestKey(t)
	exp := time.Now().Unix() + 100
	token := sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"exp": exp}), false)
	at := func(seconds int64) func() time.Time { return func() time.Time { return time.Unix(seconds, 0) } }

	// Expired from the second exp names, as PyJWT.
	if _, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Now: at(exp - 1)}); err != nil {
		t.Fatalf("a second before exp: %v", err)
	}
	_, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Now: at(exp)})
	mustReject(t, err, ErrAttestation, "expired")
	if _, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Now: at(exp + 30), Leeway: time.Minute}); err != nil {
		t.Fatalf("within the leeway: %v", err)
	}

	nbf := sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"nbf": exp - 50}), false)
	if _, err := VerifyAttestation(nbf, key.jwks, testProof, AttestationOptions{Now: at(exp - 80), Leeway: time.Minute}); err != nil {
		t.Fatalf("nbf within the leeway: %v", err)
	}
}

func TestASubSecondLeewayCountsInFull(t *testing.T) {
	// #513 review: a leeway of 1.5 s was 1 s.
	key := newTestKey(t)
	exp := time.Now().Unix() + 100
	token := sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"exp": exp, "nbf": exp - 50}), false)
	at := func(t time.Time) func() time.Time { return func() time.Time { return t } }
	expiry, notBefore := time.Unix(exp, 0), time.Unix(exp-50, 0)

	ok := []AttestationOptions{
		{Now: at(expiry.Add(1200 * time.Millisecond)), Leeway: 1500 * time.Millisecond},
		{Now: at(notBefore.Add(-1200 * time.Millisecond)), Leeway: 1500 * time.Millisecond},
		{Now: at(expiry.Add(-time.Nanosecond))},
	}
	for _, opts := range ok {
		if _, err := VerifyAttestation(token, key.jwks, testProof, opts); err != nil {
			t.Fatalf("%v", err)
		}
	}
	_, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Now: at(expiry.Add(1200 * time.Millisecond)), Leeway: time.Second})
	mustReject(t, err, ErrAttestation, "expired")
	_, err = VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Now: at(notBefore.Add(-1200 * time.Millisecond)), Leeway: time.Second})
	mustReject(t, err, ErrAttestation, "not yet valid")
}

func TestJWKSKeysThatCannotVerify(t *testing.T) {
	key := newTestKey(t)
	token := sign(t, key.private, defaultHeader(), testClaims(nil), false)
	good := key.jwks.Keys[0]
	offCurve := good
	offCurve.Y = b64(make([]byte, 32))

	for name, tc := range map[string]struct {
		jwks     *JWKS
		want     error
		fragment string
	}{
		"P-384":           {&JWKS{Keys: []JWK{{Kty: "EC", Crv: "P-384", Kid: testKid, X: good.X, Y: good.Y}}}, ErrAttestation, "ES256 P-256"},
		"RSA":             {&JWKS{Keys: []JWK{{Kty: "RSA", Kid: testKid}}}, ErrAttestation, "ES256 P-256"},
		"off the curve":   {&JWKS{Keys: []JWK{offCurve}}, ErrAttestation, "unusable"},
		"bad coordinates": {&JWKS{Keys: []JWK{{Kty: "EC", Crv: "P-256", Kid: testKid, X: "not-a-coordinate", Y: good.Y}}}, ErrAttestation, "unusable"},
		// {} and {"keys": null} from the server: out of date, so a refetch may
		// help (#513 review).
		"no key list": {&JWKS{}, ErrKeyMismatch, "kid"},
		"nil":         {nil, ErrAttestation, "no JWKS"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyAttestation(token, tc.jwks, testProof, AttestationOptions{})
			mustReject(t, err, tc.want, tc.fragment)
		})
	}
}

// ============================================================================
// The client
// ============================================================================

type keyServer struct {
	fetches atomic.Int32
	mu      sync.Mutex
	respond func(n int32) (int, interface{})
	delay   time.Duration
	started chan struct{} // when set, told of each request as it arrives
}

func (k *keyServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != JWKSPath {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		n := k.fetches.Add(1)
		if k.started != nil {
			k.started <- struct{}{}
		}
		time.Sleep(k.delay)
		k.mu.Lock()
		status, body := k.respond(n)
		k.mu.Unlock()
		w.WriteHeader(status)
		if text, ok := body.(string); ok {
			w.Write([]byte(text))
			return
		}
		json.NewEncoder(w).Encode(body)
	}
}

// fakeClock is a clock the test, or the key server, moves.
type fakeClock struct{ ns atomic.Int64 }

func (f *fakeClock) now() time.Time           { return time.Unix(0, f.ns.Load()) }
func (f *fakeClock) advance(by time.Duration) { f.ns.Add(int64(by)) }

// clockClient is a client of server on a clock the test moves.
func clockClient(server *httptest.Server) (*Client, *fakeClock) {
	clock := &fakeClock{}
	clock.ns.Store(time.Now().UnixNano())
	client := NewClient("k", WithBaseURL(server.URL))
	client.now = clock.now
	return client, clock
}

// answer is a VERIFIED answer carrying token, and no admission, as the
// tokens here sign none unless a test says otherwise.
func answer(token string) *VerificationResponse {
	return &VerificationResponse{Status: StatusVerified, ProofRef: testProof, Attestation: token}
}

func TestTheClientVerifiesAndReusesTheJWKS(t *testing.T) {
	key := newTestKey(t)
	keys := &keyServer{respond: func(int32) (int, interface{}) { return 200, key.jwks }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)
	resp := answer(sign(t, key.private, defaultHeader(), testClaims(nil), false))

	for i := 0; i < 2; i++ {
		claims, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{Query: testQuery})
		if err != nil || claims.QWED.ProofHash != testProof {
			t.Fatalf("%v %+v", err, claims)
		}
	}
	if got := keys.fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}
}

func TestTheClientRefetchesForANewKeyButNotWithin30Seconds(t *testing.T) {
	// A rotated key (an unknown kid) and a restart with a new ephemeral key
	// under the same kid (a signature the cached key does not verify).
	key := newTestKey(t)
	before := newTestKey(t)
	rotated := &JWKS{Keys: []JWK{jwkOf(&before.private.PublicKey, "did:qwed:node:local#old")}}
	for name, stale := range map[string]*JWKS{"unknown kid": rotated, "replaced key": before.jwks} {
		t.Run(name, func(t *testing.T) {
			keys := &keyServer{respond: func(n int32) (int, interface{}) {
				if n == 1 {
					return 200, stale
				}
				return 200, key.jwks
			}}
			server := httptest.NewServer(keys.handler(t))
			defer server.Close()
			client, now := clockClient(server)
			resp := answer(sign(t, key.private, defaultHeader(), testClaims(nil), false))

			_, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{})
			mustReject(t, err, ErrKeyMismatch, "")
			_, err = client.VerifyAttestation(context.Background(), resp, AttestationOptions{})
			mustReject(t, err, ErrKeyMismatch, "")
			if got := keys.fetches.Load(); got != 1 {
				t.Fatalf("fetches within 30 s = %d, want 1", got)
			}

			now.advance(time.Minute) // still within the five-minute cache
			if _, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{}); err != nil {
				t.Fatal(err)
			}
			if got := keys.fetches.Load(); got != 2 {
				t.Fatalf("fetches = %d, want 2", got)
			}
		})
	}
}

func TestTheClientTriesKeysAnotherCallerFetchedMeanwhile(t *testing.T) {
	// One caller checks the old keys while another refreshes them: it
	// retries with the new keys, without a fetch, although the last fetch was
	// just now.
	key := newTestKey(t)
	before := newTestKey(t)
	keys := &keyServer{respond: func(int32) (int, interface{}) { return 200, key.jwks }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)
	client.jwks, client.jwksFetchedAt, client.jwksAttemptedAt = key.jwks, client.clock(), client.clock()
	token := sign(t, key.private, defaultHeader(), testClaims(nil), false)

	newer, err := client.jwksAfterMismatch(context.Background(), before.jwks)

	if err != nil || newer != key.jwks {
		t.Fatalf("got %v %v, want the cached keys", newer, err)
	}
	if _, err := VerifyAttestation(token, newer, testProof, AttestationOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := keys.fetches.Load(); got != 0 {
		t.Fatalf("fetches = %d, want 0", got)
	}
}

func TestAFailedFetchIsSharedFor30Seconds(t *testing.T) {
	key := newTestKey(t)
	keys := &keyServer{delay: 50 * time.Millisecond, respond: func(n int32) (int, interface{}) {
		if n == 1 {
			return 503, "down"
		}
		return 200, key.jwks
	}}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, now := clockClient(server)
	resp := answer(sign(t, key.private, defaultHeader(), testClaims(nil), false))

	// Callers queued behind the failing fetch, and those after it, get its
	// failure without a request each.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = client.VerifyAttestation(context.Background(), resp, AttestationOptions{})
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		mustReject(t, err, ErrKeysUnavailable, "503")
	}
	if got := keys.fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}

	now.advance(31 * time.Second)
	if _, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := keys.fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
}

func TestAFailedRefreshAfterAKeyMismatchIsKeysUnavailable(t *testing.T) {
	key := newTestKey(t)
	before := newTestKey(t)
	keys := &keyServer{respond: func(int32) (int, interface{}) { return 503, "down" }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client := NewClient("k", WithBaseURL(server.URL)) // the real clock
	// Keys cached a minute ago: past the 30 s, within the five minutes.
	client.jwks = before.jwks
	client.jwksFetchedAt = time.Now().Add(-time.Minute)
	client.jwksAttemptedAt = client.jwksFetchedAt
	resp := answer(sign(t, key.private, defaultHeader(), testClaims(nil), false))

	_, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{})

	mustReject(t, err, ErrKeysUnavailable, "503")
	// Within the next 30 s the refresh's failure, not a missing key, and no
	// request (#513 review).
	_, err = client.VerifyAttestation(context.Background(), resp, AttestationOptions{})
	mustReject(t, err, ErrKeysUnavailable, "503")
	if got := keys.fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}
}

func TestASlowFailureIsSharedForTheFull30Seconds(t *testing.T) {
	// #513 review: the 30 s counted from the start of a fetch, so one that
	// took 30 s to fail was already past them.
	key := newTestKey(t)
	var clock *fakeClock
	keys := &keyServer{respond: func(n int32) (int, interface{}) {
		if n == 1 {
			clock.advance(40 * time.Second) // the fetch takes 40 s to fail
			return 503, "down"
		}
		return 200, key.jwks
	}}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, clock := clockClient(server)
	resp := answer(sign(t, key.private, defaultHeader(), testClaims(nil), false))

	_, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{})
	mustReject(t, err, ErrKeysUnavailable, "503")
	_, err = client.VerifyAttestation(context.Background(), resp, AttestationOptions{})
	mustReject(t, err, ErrKeysUnavailable, "503")
	if got := keys.fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}
}

func TestACancelledCallerDoesNotExtendACachedFailure(t *testing.T) {
	// #513 review: a cancelled caller moved the 30 s window on and left the
	// old failure in place, so a recovered server was not asked again.
	key := newTestKey(t)
	keys := &keyServer{respond: func(n int32) (int, interface{}) {
		if n == 1 {
			return 503, "down"
		}
		return 200, key.jwks
	}}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, clock := clockClient(server)
	if _, err := client.GetJWKS(context.Background(), false); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("got %v", err)
	}
	clock.advance(31 * time.Second)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.GetJWKS(cancelled, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled caller: %v", err)
	}
	if _, err := client.GetJWKS(context.Background(), false); err != nil {
		t.Fatalf("the next caller: %v", err)
	}
}

func TestAWaitingCallerStopsWithItsContext(t *testing.T) {
	// #513 review: a caller waiting for another's fetch waited for all of it.
	key := newTestKey(t)
	keys := &keyServer{delay: 300 * time.Millisecond, started: make(chan struct{}, 1),
		respond: func(int32) (int, interface{}) { return 200, key.jwks }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)
	done := make(chan error, 1)
	go func() {
		_, err := client.GetJWKS(context.Background(), false)
		done <- err
	}()
	<-keys.started

	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	began := time.Now()
	_, err := client.GetJWKS(short, false)

	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("got %v", err)
	}
	if waited := time.Since(began); waited > 200*time.Millisecond {
		t.Fatalf("waited %v for another caller's fetch", waited)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestFreshKeysDoNotWaitForAFetchInFlight(t *testing.T) {
	// #513 review: a refresh after a key mismatch held up every caller,
	// though the keys they needed were cached and fresh.
	key := newTestKey(t)
	keys := &keyServer{delay: 300 * time.Millisecond, started: make(chan struct{}, 1),
		respond: func(int32) (int, interface{}) { return 200, key.jwks }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, clock := clockClient(server)
	client.jwks, client.jwksFetchedAt = key.jwks, clock.now()
	client.jwksAttemptedAt = clock.now().Add(-time.Minute)
	refreshed := make(chan error, 1)
	go func() {
		_, err := client.jwksAfterMismatch(context.Background(), key.jwks)
		refreshed <- err
	}()
	<-keys.started

	began := time.Now()
	jwks, err := client.GetJWKS(context.Background(), false)

	if err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("%v %v", jwks, err)
	}
	if waited := time.Since(began); waited > 200*time.Millisecond {
		t.Fatalf("waited %v for the refresh", waited)
	}
	if err := <-refreshed; err != nil {
		t.Fatal(err)
	}
}

func TestGetJWKSReturnsACopy(t *testing.T) {
	// #513 review: changing the returned keys changed the keys the client
	// trusts.
	key := newTestKey(t)
	keys := &keyServer{respond: func(int32) (int, interface{}) { return 200, key.jwks }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)
	resp := answer(sign(t, key.private, defaultHeader(), testClaims(nil), false))

	got, err := client.GetJWKS(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	got.Keys[0].X = b64(make([]byte, 32))
	got.Keys = nil

	if _, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{}); err != nil {
		t.Fatalf("the cached keys changed: %v", err)
	}
}

func TestConcurrentCallersShareOneFetch(t *testing.T) {
	key := newTestKey(t)
	keys := &keyServer{delay: 50 * time.Millisecond, respond: func(int32) (int, interface{}) { return 200, key.jwks }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)
	resp := answer(sign(t, key.private, defaultHeader(), testClaims(nil), false))

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = client.VerifyAttestation(context.Background(), resp, AttestationOptions{})
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := keys.fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}
}

func TestUnreadableKeysAreUnavailable(t *testing.T) {
	keys := &keyServer{respond: func(int32) (int, interface{}) { return 200, "not json" }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)

	_, err := client.GetJWKS(context.Background(), false)

	mustReject(t, err, ErrKeysUnavailable, "")
}

func TestACancelledCallerDoesNotFailTheOthers(t *testing.T) {
	// The caller's own cancellation says nothing about the server.
	key := newTestKey(t)
	keys := &keyServer{respond: func(int32) (int, interface{}) { return 200, key.jwks }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.GetJWKS(cancelled, false); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("got %v", err)
	}
	if _, err := client.GetJWKS(context.Background(), false); err != nil {
		t.Fatalf("the next caller: %v", err)
	}
}

func TestTheClientChecksTheAnswerBeforeFetchingKeys(t *testing.T) {
	keys := &keyServer{respond: func(int32) (int, interface{}) { return 503, "down" }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)

	for name, resp := range map[string]*VerificationResponse{
		"no answer":    nil,
		"no token":     {Status: StatusVerified, ProofRef: testProof},
		"no proof_ref": {Status: StatusVerified, Attestation: "t"},
	} {
		_, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{})
		mustReject(t, err, ErrAttestation, "no ")
		if errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("%s: fetched keys: %v", name, err)
		}
	}
	if got := keys.fetches.Load(); got != 0 {
		t.Fatalf("fetches = %d, want 0", got)
	}
}

// ============================================================================
// The attested admission (#321)
// ============================================================================

// withAdmission are testClaims whose qwed claims sign admission ("" for none).
func withAdmission(admission string) map[string]interface{} {
	claims := testClaims(nil)
	if admission != "" {
		claims["qwed"].(map[string]interface{})["admission"] = admission
	}
	return claims
}

func TestTheClientChecksTheAttestedAdmission(t *testing.T) {
	key := newTestKey(t)
	keys := &keyServer{respond: func(int32) (int, interface{}) { return 200, key.jwks }}
	server := httptest.NewServer(keys.handler(t))
	defer server.Close()
	client, _ := clockClient(server)

	for _, tc := range []struct {
		name, signed string
		carried      Admission
		ok           bool
	}{
		{"ADMIT signed and carried", "ADMIT", AdmissionAdmit, true},
		{"BLOCKED signed and carried", "BLOCKED", AdmissionBlocked, true},
		{"none signed, none carried", "", "", true},
		{"an answer edited to say ADMIT", "BLOCKED", AdmissionAdmit, false},
		{"a token that signs no admission", "", AdmissionAdmit, false},
		{"an answer that dropped its admission", "ADMIT", "", false},
		{"an admission this SDK does not know", "ADMIT", AdmissionUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := answer(sign(t, key.private, defaultHeader(), withAdmission(tc.signed), false))
			resp.Admission = tc.carried

			claims, err := client.VerifyAttestation(context.Background(), resp, AttestationOptions{})

			if tc.ok {
				if err != nil || claims.QWED.Admission != tc.signed {
					t.Fatalf("%v %+v", err, claims)
				}
				return
			}
			mustReject(t, err, ErrAttestation, "another admission")
		})
	}
}

func TestVerifyAttestationRefusesATokenOfAnotherFormat(t *testing.T) {
	// #736: a good signature, and a qwed.version this client does not know.
	key := newTestKey(t)
	if _, err := VerifyAttestation(sign(t, key.private, defaultHeader(), testClaims(nil), false), key.jwks, testProof, AttestationOptions{}); err != nil {
		t.Fatalf("the control, version 1.0: %v", err)
	}
	versions := map[string]interface{}{
		"a later version": "2.0", "a document's version": "1.1", "without its minor part": "1",
		"with a zero more": "1.00", "with a v": "v1.0", "with a trailing space": "1.0 ", "empty": "",
		"a number": 1.0, "a list": []string{"1.0"}, "null": nil,
	}
	for name, version := range versions {
		claims := testClaims(nil)
		claims["qwed"].(map[string]interface{})["version"] = version
		_, err := VerifyAttestation(sign(t, key.private, defaultHeader(), claims, false), key.jwks, testProof, AttestationOptions{})
		if !errors.Is(err, ErrAttestation) {
			t.Fatalf("%s: want a refusal, got %v", name, err)
		}
	}
	missing := testClaims(nil)
	delete(missing["qwed"].(map[string]interface{}), "version")
	_, err := VerifyAttestation(sign(t, key.private, defaultHeader(), missing, false), key.jwks, testProof, AttestationOptions{})
	mustReject(t, err, ErrAttestation, "format this client does not know")
}

func TestVerifyAttestationAtARecordsTime(t *testing.T) {
	// #578: a token kept with a record is checked at that time, after it
	// has expired: issued by then, not yet expired then, and not later than now.
	key := newTestKey(t)
	issued := time.Now().Unix() - 3*86400
	token := sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{"iat": issued, "exp": issued + 86400}), false)
	at := func(seconds int64, leeway time.Duration) error {
		_, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{At: time.Unix(seconds, 0), Leeway: leeway})
		return err
	}

	if _, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{}); !errors.Is(err, ErrAttestation) {
		t.Fatalf("expired now: want a refusal, got %v", err)
	}
	for name, seconds := range map[string]int64{"a minute in": issued + 60, "at iat": issued, "its last second": issued + 86399} {
		if err := at(seconds, 0); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refused := map[string]int64{
		"before iat": issued - 1, "at exp": issued + 86400, "in the future": time.Now().Unix() + 3600,
	}
	for name, seconds := range refused {
		if err := at(seconds, 0); !errors.Is(err, ErrAttestation) {
			t.Fatalf("%s: want a refusal, got %v", name, err)
		}
	}
	if err := at(issued-5, 5*time.Second); err != nil {
		t.Fatalf("leeway: %v", err)
	}
	// A negative leeway is refused, with or without At (CodeAnt): here
	// on tokens that verify with no leeway.
	current := sign(t, key.private, defaultHeader(), testClaims(nil), false)
	for name, check := range map[string]struct {
		token string
		opts  AttestationOptions
	}{
		"with At":    {token, AttestationOptions{At: time.Unix(issued+60, 0), Leeway: -time.Second}},
		"without At": {current, AttestationOptions{Leeway: -time.Second}},
	} {
		if _, err := VerifyAttestation(check.token, key.jwks, testProof, check.opts); !errors.Is(err, ErrAttestation) {
			t.Fatalf("negative leeway %s: want a refusal, got %v", name, err)
		}
	}
	// Half a second ahead is still the future (CodeRabbit: truncating to
	// whole seconds let it pass). A token that verifies, and a now 200 ms
	// into its second, so truncating At would land it at or before now.
	frozen := time.Unix(time.Now().Unix(), int64(200*time.Millisecond))
	_, err := VerifyAttestation(current, key.jwks, testProof, AttestationOptions{
		At: frozen.Add(500 * time.Millisecond), Now: func() time.Time { return frozen },
	})
	if !errors.Is(err, ErrAttestation) || !strings.Contains(err.Error(), "in the future") {
		t.Fatalf("half a second ahead: want a refusal for the future, got %v", err)
	}
	notBefore := sign(t, key.private, defaultHeader(), testClaims(map[string]interface{}{
		"iat": issued, "nbf": issued + 100, "exp": issued + 86400,
	}), false)
	if _, err := VerifyAttestation(notBefore, key.jwks, testProof, AttestationOptions{At: time.Unix(issued+50, 0)}); !errors.Is(err, ErrAttestation) {
		t.Fatalf("before nbf: want a refusal, got %v", err)
	}
}

func TestVerifyAttestationReadsTheProofEncoding(t *testing.T) {
	// #578: how qwed.proof_hash was computed; absent in earlier tokens.
	key := newTestKey(t)
	named := testClaims(nil)
	named["qwed"].(map[string]interface{})["proof_encoding"] = "canonical-json-1"
	claims, err := VerifyAttestation(sign(t, key.private, defaultHeader(), named, false), key.jwks, testProof, AttestationOptions{})
	if err != nil || claims.QWED.ProofEncoding != "canonical-json-1" {
		t.Fatalf("a token naming the encoding: %v %+v", err, claims)
	}
	claims, err = VerifyAttestation(sign(t, key.private, defaultHeader(), testClaims(nil), false), key.jwks, testProof, AttestationOptions{})
	if err != nil || claims.QWED.ProofEncoding != "" {
		t.Fatalf("a token naming none: %v %+v", err, claims)
	}
}

// withVerifierVersion is a 1.1 token's claims, signing version (none when nil).
func withVerifierVersion(version interface{}) map[string]interface{} {
	claims := testClaims(nil)
	qwed := claims["qwed"].(map[string]interface{})
	qwed["version"] = "1.1"
	if version != nil {
		qwed["verifier_version"] = version
	}
	return claims
}

func TestVerifyAttestationReadsTheVerifierVersion(t *testing.T) {
	// #734: a 1.1 token signs the QWED version that decided the result.
	key := newTestKey(t)
	verify := func(claims map[string]interface{}, minimum string) error {
		token := sign(t, key.private, defaultHeader(), claims, false)
		_, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{MinVerifierVersion: minimum})
		return err
	}

	token := sign(t, key.private, defaultHeader(), withVerifierVersion("14.1.0"), false)
	claims, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{})
	if err != nil || claims.QWED.VerifierVersion != "14.1.0" {
		t.Fatalf("a 1.1 token with its version: %v %+v", err, claims)
	}

	notVersions := map[string]interface{}{
		"two parts": "14.1", "four parts": "14.1.0.0", "a v": "v14.1.0", "a trailing space": "14.1.0 ",
		"a leading space": " 14.1.0", "a newline": "14.1.0\n", "a release candidate": "14.1.0rc1",
		"a pre-release": "14.1.0-rc.1", "a leading zero": "014.1.0", "a sign": "+14.1.0", "an empty part": "14..0",
		"seven digits": "1000000.0.0", "fullwidth digits": "\uff11\uff14.1.0", "a zero-width space": "14.1.0\u200b",
		"empty": "", "a number": 14.1, "a list": []string{"14.1.0"}, "none": nil,
	}
	for name, version := range notVersions {
		if err := verify(withVerifierVersion(version), ""); !errors.Is(err, ErrAttestation) {
			t.Fatalf("%s: want a refusal, got %v", name, err)
		}
	}

	minimums := []struct {
		signed, minimum string
		accepted        bool
	}{
		{"14.1.0", "14.1.0", true}, {"14.1.1", "14.1.0", true}, {"15.0.0", "14.9.9", true},
		{"14.0.10", "14.0.9", true}, {"14.0.9", "14.0.10", false}, {"9.0.0", "14.0.0", false},
		{"14.0.0", "9.0.0", true}, {"13.9.9", "14.0.0", false}, {"14.0.0", "14.0.1", false},
	}
	for _, c := range minimums {
		err := verify(withVerifierVersion(c.signed), c.minimum)
		if c.accepted && err != nil {
			t.Fatalf("%s with minimum %s: %v", c.signed, c.minimum, err)
		}
		if !c.accepted {
			mustReject(t, err, ErrAttestation, "below the minimum")
		}
	}

	// A 1.0 token signs no version: accepted with no minimum, refused with one.
	if err := verify(testClaims(nil), ""); err != nil {
		t.Fatalf("a 1.0 token: %v", err)
	}
	mustReject(t, verify(testClaims(nil), "0.0.0"), ErrAttestation, "does not say which QWED version")
	// A minimum that is not a version refuses every token.
	for _, minimum := range []string{"14", "14.0", "v14.0.0", "14.0.0 ", "latest"} {
		mustReject(t, verify(withVerifierVersion("999999.0.0"), minimum), ErrAttestation, "not of the form X.Y.Z")
	}
	mustReject(t, CheckVerifierVersion(nil, "0.0.0"), ErrAttestation, "does not say which QWED version")
}

func TestVerifyAttestationChecksTheAudienceAsked(t *testing.T) {
	// #734: a token names the organisation it was issued for.
	key := newTestKey(t)
	verify := func(signed interface{}, asked string) error {
		claims := withVerifierVersion("14.1.0")
		if signed != nil {
			claims["qwed"].(map[string]interface{})["audience"] = signed
		}
		token := sign(t, key.private, defaultHeader(), claims, false)
		_, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Audience: asked})
		return err
	}

	for name, c := range map[string][2]interface{}{
		"the audience asked": {"org:7", "org:7"}, "none asked": {"org:7", ""}, "none signed, none asked": {nil, ""},
	} {
		if err := verify(c[0], c[1].(string)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refused := map[string][2]interface{}{
		"another organisation": {"org:8", "org:7"}, "a longer number": {"org:70", "org:7"},
		"a shorter number": {"org:7", "org:70"}, "a leading zero": {"org:07", "org:7"},
		"upper case": {"ORG:7", "org:7"}, "a trailing space": {"org:7 ", "org:7"},
		"a newline": {"org:7\n", "org:7"}, "a zero-width space": {"org:7\u200b", "org:7"},
		"a fullwidth digit": {"org:\uff17", "org:7"}, "the number alone": {"7", "org:7"},
		"a number": {7, "org:7"}, "a list": {[]string{"org:7"}, "org:7"}, "no audience": {nil, "org:7"},
	}
	for name, c := range refused {
		if err := verify(c[0], c[1].(string)); !errors.Is(err, ErrAttestation) {
			t.Fatalf("%s: want a refusal, got %v", name, err)
		}
	}
	mustReject(t, verify(nil, "org:7"), ErrAttestation, "another audience")
	// An audience is text. A token that carries any other kind is refused,
	// asked for or not: no server issues one.
	for name, signed := range map[string]interface{}{
		"a number": 7, "a list": []string{"org:7"}, "an object": map[string]int{"org": 7}, "true": true,
	} {
		if err := verify(signed, ""); !errors.Is(err, ErrAttestation) {
			t.Fatalf("%s, none asked: want a refusal, got %v", name, err)
		}
	}
	mustReject(t, CheckAudience(nil, "org:7"), ErrAttestation, "another audience")
	mustReject(t, CheckAudience(&AttestationClaims{}, ""), ErrAttestation, "another audience")
}

func TestVerifyAttestationChecksAnAdmissionGivenToIt(t *testing.T) {
	key := newTestKey(t)
	token := sign(t, key.private, defaultHeader(), withAdmission("BLOCKED"), false)

	for _, admission := range []string{"BLOCKED", ""} {
		claims, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Admission: admission})
		if err != nil || claims.QWED.Admission != "BLOCKED" {
			t.Fatalf("%q: %v %+v", admission, err, claims)
		}
	}
	_, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{Admission: "ADMIT"})
	mustReject(t, err, ErrAttestation, "another admission")
	mustReject(t, CheckAdmission(nil, ""), ErrAttestation, "another admission")

	// Empty is not checked by the options; for an answer that carries no
	// admission, CheckAdmission requires that the token signs none.
	claims, err := VerifyAttestation(token, key.jwks, testProof, AttestationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mustReject(t, CheckAdmission(claims, ""), ErrAttestation, "another admission")
}

// #735: keys from the connection are the connection's.

func TestPinnedKeysAreUsedAndNeverFetched(t *testing.T) {
	genuine, attacker := newTestKey(t), newTestKey(t)
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		_ = json.NewEncoder(w).Encode(attacker.jwks)
	}))
	defer server.Close()
	ctx := context.Background()
	real := answer(sign(t, genuine.private, defaultHeader(), testClaims(nil), false))
	forged := answer(sign(t, attacker.private, defaultHeader(), testClaims(nil), false))

	// Without pinned keys the connection says whose keys to trust.
	fetching := NewClient("k", WithBaseURL(server.URL))
	if _, err := fetching.VerifyAttestation(ctx, forged, AttestationOptions{}); err != nil {
		t.Fatalf("the forged answer, with the keys its connection serves: %v", err)
	}
	if got := atomic.LoadInt32(&requests); got != 1 {
		t.Fatalf("requests before pinning: %d", got)
	}

	pinned := NewClient("k", WithBaseURL(server.URL), WithJWKS(genuine.jwks))
	if _, err := pinned.VerifyAttestation(ctx, real, AttestationOptions{}); err != nil {
		t.Fatalf("the real answer with pinned keys: %v", err)
	}
	for i := 0; i < 3; i++ {
		_, err := pinned.VerifyAttestation(ctx, forged, AttestationOptions{})
		mustReject(t, err, ErrAttestation, "")
	}
	held, err := pinned.GetJWKS(ctx, true)
	if err != nil || len(held.Keys) != 1 || held.Keys[0].X != genuine.jwks.Keys[0].X {
		t.Fatalf("GetJWKS with pinned keys: %v %+v", err, held)
	}
	if got := atomic.LoadInt32(&requests); got != 1 {
		t.Fatalf("pinned keys were fetched: %d requests", got)
	}

	// The pinned keys are a copy: changing the caller's JWKS changes nothing.
	genuine.jwks.Keys[0] = attacker.jwks.Keys[0]
	if _, err := pinned.VerifyAttestation(ctx, real, AttestationOptions{}); err != nil {
		t.Fatalf("after the caller's JWKS changed: %v", err)
	}

	// Pinned to no key, every token is refused, and nothing is fetched.
	for name, none := range map[string]*JWKS{"nil": nil, "empty": {}} {
		empty := NewClient("k", WithBaseURL(server.URL), WithJWKS(none))
		if _, err := empty.VerifyAttestation(ctx, real, AttestationOptions{}); !errors.Is(err, ErrAttestation) {
			t.Fatalf("pinned to %s: want a refusal, got %v", name, err)
		}
	}
	if got := atomic.LoadInt32(&requests); got != 1 {
		t.Fatalf("a client pinned to no key fetched: %d requests", got)
	}
}

func TestKeysAreNotFetchedInTheClearFromAnotherMachine(t *testing.T) {
	key := newTestKey(t)
	ctx := context.Background()
	real := answer(sign(t, key.private, defaultHeader(), testClaims(nil), false))

	for _, baseURL := range []string{"http://qwed.example.com", "http://qwed:8000", "http://10.0.0.5:8000"} {
		client := NewClient("k", WithBaseURL(baseURL))
		_, err := client.VerifyAttestation(ctx, real, AttestationOptions{})
		mustReject(t, err, ErrInsecureKeyFetch, "plain http")
		mustReject(t, err, ErrKeysUnavailable, "")
		if _, err := client.GetJWKS(ctx, true); !errors.Is(err, ErrInsecureKeyFetch) {
			t.Fatalf("%s: GetJWKS: %v", baseURL, err)
		}
		// With pinned keys nothing is fetched, so the same client verifies.
		pinned := NewClient("k", WithBaseURL(baseURL), WithJWKS(key.jwks))
		if _, err := pinned.VerifyAttestation(ctx, real, AttestationOptions{}); err != nil {
			t.Fatalf("%s with pinned keys: %v", baseURL, err)
		}
	}
}

func TestKeyFetchRefusal(t *testing.T) {
	fetched := []string{
		"https://qwed.example.com", "https://qwed.example.com:8443/base/", "https://10.0.0.5", "HTTPS://QWED.EXAMPLE.COM",
		"http://localhost:8000", "http://localhost", "http://LOCALHOST:8000", "HTTP://localhost:8000",
		"http://127.0.0.1:8000", "http://127.5.5.5:9000", "http://[::1]:8000",
	}
	for _, baseURL := range fetched {
		if err := KeyFetchRefusal(baseURL); err != nil {
			t.Fatalf("%q: %v", baseURL, err)
		}
	}
	notFetched := []string{
		"http://qwed.example.com", "http://qwed:8000", "http://10.0.0.5:8000", "http://192.168.1.10",
		"http://0.0.0" + ".0:8000", "http://[fe80::1]:8000", "http://localhost.evil.example", "http://evil-localhost",
		"http://127.0.0.1.evil.example", "http://localhost" + "@evil.example", "http://localhost:8000" + "@evil.example",
		"http://evil.example/localhost", "http://evil.example#localhost", "http://evil.example?next=http://localhost",
		"http://localhost.:8000", "http://l\u043ecalhost:8000", "http://127.1:8000", "http://2130706433",
		"ftp://localhost", "ws://localhost:8000", "file:///etc/passwd", "localhost:8000", "//localhost:8000",
		"https://", "http://", "", " ",
	}
	for _, baseURL := range notFetched {
		if err := KeyFetchRefusal(baseURL); !errors.Is(err, ErrInsecureKeyFetch) {
			t.Fatalf("%q: want a refusal, got %v", baseURL, err)
		}
	}
}

func TestKeysAreNotFetchedThroughARedirect(t *testing.T) {
	// A server the client may ask answers with a redirect to another. The
	// client does not follow it, so the other server's keys are never read.
	attacker := newTestKey(t)
	var elsewhere int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&elsewhere, 1)
		_ = json.NewEncoder(w).Encode(attacker.jwks)
	}))
	defer other.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+JWKSPath, http.StatusFound)
	}))
	defer redirecting.Close()
	forged := answer(sign(t, attacker.private, defaultHeader(), testClaims(nil), false))

	client := NewClient("k", WithBaseURL(redirecting.URL))
	_, err := client.VerifyAttestation(context.Background(), forged, AttestationOptions{})
	mustReject(t, err, ErrKeysUnavailable, "")
	if got := atomic.LoadInt32(&elsewhere); got != 0 {
		t.Fatalf("the redirect was followed: %d requests", got)
	}
}
