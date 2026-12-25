package web

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// answer computes the router challenge response the same way the router's own page does.
func answer(login, password, realm, nonce string) string {
	m := md5.Sum([]byte(login + ":" + realm + ":" + password))
	s := sha256.Sum256([]byte(nonce + hex.EncodeToString(m[:])))
	return hex.EncodeToString(s[:])
}

// fakeRouter mimics the firmware web server: the challenge is bound to the session cookie; admin's password is secret.
// With offersNdw4 it also offers the x-ndw4 sign-in of KeeneticOS 5.2 (see ndw4Account).
type fakeRouter struct {
	mu         sync.Mutex
	nonces     map[string]string // session → challenge
	authed     map[string]bool
	logouts    int
	broken     bool
	offersNdw4 bool
	endpoint   string                  // where x-ndw4 steps go; "" means /auth
	ndw4       map[string]*ndw4Account // logins with an x-ndw4 password
	steps      map[string]*ndw4Step    // session → x-ndw4 sign-in in progress
}

// ndw4Account is an account with an x-ndw4 password: what the router sends and expects in a correct sign-in.
// The fake router checks the browser's values against these instead of computing them.
type ndw4Account struct {
	Salt, Nonce                      string // Nonce is the server nonce
	Iter, Memcost                    int
	Proof, Signature, SignatureProof string
}

type ndw4Step struct {
	login  string
	proved bool // the proof matched the password
	signed bool // the router has sent its signature
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// testAccount stands for the right password; the values are opaque to trassa, only their sizes matter.
var testAccount = &ndw4Account{
	Salt: b64(bytes.Repeat([]byte{7}, 16)), Nonce: testClientNonce + "@0011223344556677%abcdefgh", Iter: 2, Memcost: 8,
	Proof: b64(bytes.Repeat([]byte{1}, 64)), Signature: b64(bytes.Repeat([]byte{2}, 64)),
	SignatureProof: b64(bytes.Repeat([]byte{3}, 64)),
}

var (
	testClientNonce = b64(bytes.Repeat([]byte{5}, 16))
	wrongProof      = b64(bytes.Repeat([]byte{6}, 64)) // what a wrong password makes
)

func newFakeRouter() *fakeRouter {
	return &fakeRouter{nonces: map[string]string{}, authed: map[string]bool{}, ndw4: map[string]*ndw4Account{},
		steps: map[string]*ndw4Step{}}
}

// ndw4Data sets the X-NDM-Data header: base64 of JSON, as the firmware sends step results.
func ndw4Data(w http.ResponseWriter, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("X-NDM-Data", b64(b))
}

func (f *fakeRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	sid := ""
	if c, err := r.Cookie("sid"); err == nil {
		sid = c.Value
	}
	endpoint := f.endpoint
	if endpoint == "" {
		endpoint = "/auth"
	}
	switch r.Method {
	case http.MethodGet:
		if f.authed[sid] {
			return
		}
		sid = fmt.Sprintf("s%d", len(f.nonces)+1)
		f.nonces[sid] = "nonce-" + sid
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/"})
		w.Header().Set("X-NDM-Realm", "Netcraze Giga")
		w.Header().Set("X-NDM-Challenge", f.nonces[sid])
		w.Header().Add("WWW-Authenticate", `x-ndw2-interactive realm="Netcraze Giga" challenge="`+f.nonces[sid]+`"`)
		if f.offersNdw4 {
			w.Header().Add("WWW-Authenticate", `x-ndw4-interactive endpoint="`+endpoint+`" data="e30="`)
		}
		w.WriteHeader(http.StatusUnauthorized)
	case http.MethodPost:
		var in struct {
			Login, Password, Nonce, Proof string
			SignatureProof                string `json:"signature-proof"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		nonce, ok := f.nonces[sid]
		if in.Password != "" {
			if r.URL.Path != "/auth" || !ok || in.Login != "admin" || f.ndw4[in.Login] != nil ||
				in.Password != answer("admin", "secret", "Netcraze Giga", nonce) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			f.authed[sid] = true
			return
		}
		if r.URL.Path != endpoint || !f.offersNdw4 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		st, acc := f.steps[sid], f.ndw4[in.Login]
		switch {
		case !ok:
			w.WriteHeader(http.StatusUnauthorized)
		case in.SignatureProof != "":
			if st == nil || !st.proved || !st.signed || in.Login != st.login || in.Nonce != f.ndw4[st.login].Nonce ||
				in.SignatureProof != f.ndw4[st.login].SignatureProof {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			f.authed[sid] = true
		case in.Proof != "":
			if st == nil || in.Login != st.login || in.Nonce != acc.Nonce {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			// Any proof gets a signature; for a wrong one the signature fits no password.
			st.proved, st.signed = in.Proof == acc.Proof, true
			sig := acc.Signature
			if !st.proved {
				sig = b64(bytes.Repeat([]byte{9}, 64))
			}
			ndw4Data(w, map[string]string{"signature": sig})
			w.WriteHeader(http.StatusUnauthorized)
		case in.Nonce != "":
			// An account whose password predates x-ndw4 gets no salt: only x-ndw2 works for it.
			if acc != nil {
				f.steps[sid] = &ndw4Step{login: in.Login}
				ndw4Data(w, map[string]any{"salt": acc.Salt, "nonce": acc.Nonce, "iter": acc.Iter, "memcost": acc.Memcost})
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	case http.MethodDelete:
		delete(f.authed, sid)
		delete(f.nonces, sid)
		delete(f.steps, sid)
		f.logouts++
	}
}

// open reports how many firmware sessions are still open.
func (f *fakeRouter) open() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.nonces)
}

// Firmware 5.1 (Netcraze Hopper 4G+) refuses /auth on 127.0.0.1 with 403 and issues challenges only on
// its home network address: the challenge comes from the fallback, and the sign-in goes there too.
func TestRouterAuthFallback(t *testing.T) {
	var refused int
	var mu sync.Mutex
	loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		refused++
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	defer loopback.Close()
	fr := newFakeRouter()
	lan := httptest.NewServer(fr)
	defer lan.Close()
	a := RouterAuth{Base: loopback.URL, Fallback: lan.URL}
	ctx := context.Background()

	ch, err := a.Challenge(ctx)
	if err != nil || ch.Realm != "Netcraze Giga" {
		t.Fatalf("challenge: %+v, %v", ch, err)
	}
	if ok, err := a.Verify(ctx, ch, "admin", answer("admin", "secret", ch.Realm, ch.Nonce)); !ok || err != nil {
		t.Fatalf("correct password: %v, %v", ok, err)
	}
	fr.mu.Lock()
	if fr.logouts != 1 || len(fr.nonces) != 0 {
		t.Errorf("the fallback's session not closed: logouts %d, open sessions %d", fr.logouts, len(fr.nonces))
	}
	fr.mu.Unlock()
	mu.Lock()
	if refused != 1 {
		t.Errorf("requests to the refusing address: %d, want only the first challenge", refused)
	}
	mu.Unlock()

	// A firmware error is not a refusal: no fallback.
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer broken.Close()
	if _, err := (RouterAuth{Base: broken.URL, Fallback: lan.URL}).Challenge(ctx); err == nil {
		t.Error("a firmware error must not fall back to the other address")
	}
}

func TestRouterAuth(t *testing.T) {
	fr := newFakeRouter()
	srv := httptest.NewServer(fr)
	defer srv.Close()
	a := RouterAuth{Base: srv.URL}
	ctx := context.Background()

	ch, err := a.Challenge(ctx)
	if err != nil || ch.Realm != "Netcraze Giga" || ch.Nonce == "" {
		t.Fatalf("challenge: %+v, %v", ch, err)
	}
	if ok, err := a.Verify(ctx, ch, "admin", answer("admin", "secret", ch.Realm, ch.Nonce)); !ok || err != nil {
		t.Fatalf("correct password: %v, %v", ok, err)
	}
	fr.mu.Lock()
	if fr.logouts != 1 || len(fr.authed) != 0 || len(fr.nonces) != 0 {
		t.Errorf("firmware session not closed: logouts %d, open sessions %d", fr.logouts, len(fr.nonces))
	}
	fr.mu.Unlock()

	ch, _ = a.Challenge(ctx)
	if ok, err := a.Verify(ctx, ch, "admin", answer("admin", "wrong", ch.Realm, ch.Nonce)); ok || err != nil {
		t.Errorf("wrong password: %v, %v", ok, err)
	}
	// A response to another challenge does not fit: the challenge is bound to its session.
	ch1, _ := a.Challenge(ctx)
	ch2, _ := a.Challenge(ctx)
	if ok, _ := a.Verify(ctx, ch2, "admin", answer("admin", "secret", ch1.Realm, ch1.Nonce)); ok {
		t.Error("a response to another challenge was accepted")
	}
	// A challenge that was never answered is closed separately.
	a.Release(ctx, ch1)
	fr.mu.Lock()
	if len(fr.nonces) != 0 {
		t.Errorf("after failed sign-ins and an abandoned challenge the firmware still has open sessions: %d", len(fr.nonces))
	}
	fr.mu.Unlock()

	fr.mu.Lock()
	fr.broken = true
	fr.mu.Unlock()
	if _, err := a.Challenge(ctx); err == nil {
		t.Error("the firmware answered with an error — there must be no challenge")
	}
	if _, err := a.Verify(ctx, ch, "admin", "x"); err == nil {
		t.Error("the firmware answered with an error — that is a failure, not a wrong password")
	}
}

// KeeneticOS 5.2 signs in with x-ndw4: the browser computes everything, trassa passes the three steps
// to the firmware with the challenge's session cookie and opens no session of its own on the way.
func TestRouterAuthNdw4(t *testing.T) {
	fr := newFakeRouter()
	fr.offersNdw4 = true
	fr.ndw4["admin"] = testAccount
	srv := httptest.NewServer(fr)
	defer srv.Close()
	a := RouterAuth{Base: srv.URL}
	ctx := context.Background()

	ch, err := a.Challenge(ctx)
	if err != nil || !ch.Ndw4 {
		t.Fatalf("challenge: %+v, %v", ch, err)
	}
	// Reproduce the old page's failure even though the firmware advertises both schemes.
	if ok, err := a.Verify(ctx, ch, "admin", answer("admin", "secret", ch.Realm, ch.Nonce)); ok || err != nil {
		t.Fatalf("legacy login with an x-ndw4 account: %v, %v", ok, err)
	}
	ch, err = a.Challenge(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Ndw4Start(ctx, ch, "admin", testClientNonce)
	want := Ndw4Params{Salt: testAccount.Salt, Nonce: testAccount.Nonce, Iter: 2, Memcost: 8}
	if err != nil || p == nil || *p != want {
		t.Fatalf("first step: %+v, %v", p, err)
	}
	if sig, err := a.Ndw4Prove(ctx, ch, testAccount.Proof); sig != testAccount.Signature || err != nil {
		t.Fatalf("proof: %q, %v", sig, err)
	}
	if ok, err := a.Ndw4Finish(ctx, ch, testAccount.SignatureProof); !ok || err != nil {
		t.Fatalf("signature proof: %v, %v", ok, err)
	}
	if n := fr.open(); n != 0 || fr.logouts != 2 {
		t.Errorf("firmware session not closed: logouts %d, open sessions %d", fr.logouts, n)
	}

	// A wrong password: the firmware signs any proof, and only the browser can tell the signature does not
	// fit. The answer the browser could make to it is refused.
	ch, _ = a.Challenge(ctx)
	a.Ndw4Start(ctx, ch, "admin", testClientNonce)
	if sig, err := a.Ndw4Prove(ctx, ch, wrongProof); sig == "" || sig == testAccount.Signature || err != nil {
		t.Fatalf("wrong proof: %q, %v", sig, err)
	}
	if ok, err := a.Ndw4Finish(ctx, ch, testAccount.SignatureProof); ok || err != nil {
		t.Errorf("signature proof after a wrong proof: %v, %v", ok, err)
	}

	// An account whose password was set before x-ndw4 has no salt: no parameters and no error,
	// only x-ndw2 signs it in.
	ch, _ = a.Challenge(ctx)
	if p, err := a.Ndw4Start(ctx, ch, "old", testClientNonce); p != nil || err != nil {
		t.Errorf("account without an x-ndw4 password: %+v, %v", p, err)
	}
	a.Release(ctx, ch)
	if n := fr.open(); n != 0 {
		t.Errorf("open firmware sessions: %d", n)
	}

	// Firmware before 5.2 does not offer x-ndw4.
	fr.mu.Lock()
	fr.offersNdw4 = false
	fr.mu.Unlock()
	if ch, err := a.Challenge(ctx); err != nil || ch.Ndw4 {
		t.Errorf("firmware without x-ndw4: %+v, %v", ch, err)
	}

	// A firmware error is an error, not a wrong password.
	fr.mu.Lock()
	fr.offersNdw4, fr.broken = true, false
	fr.mu.Unlock()
	ch, _ = a.Challenge(ctx)
	fr.mu.Lock()
	fr.broken = true
	fr.mu.Unlock()
	if _, err := a.Ndw4Start(ctx, ch, "admin", testClientNonce); err == nil {
		t.Error("first step: the firmware answered with an error")
	}
	if _, err := a.Ndw4Prove(ctx, ch, testAccount.Proof); err == nil {
		t.Error("proof: the firmware answered with an error")
	}
	if _, err := a.Ndw4Finish(ctx, ch, testAccount.SignatureProof); err == nil {
		t.Error("signature proof: the firmware answered with an error")
	}
}

func TestRouterAuthNdw4Only(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("WWW-Authenticate", `Basic realm="router", X-NDW4-Interactive endpoint="/Auth4"`)
		case http.MethodPost:
			if r.URL.Path != "/Auth4" {
				t.Errorf("sign-in path %q", r.URL.Path)
			}
			ndw4Data(w, map[string]string{"salt": testAccount.Salt, "nonce": testAccount.Nonce, "iter": "2", "memcost": "8"})
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	a := RouterAuth{Base: srv.URL}
	ctx := context.Background()
	ch, err := a.Challenge(ctx)
	if err != nil || !ch.Ndw4 {
		t.Fatalf("x-ndw4 without x-ndw2: %+v, %v", ch, err)
	}
	defer a.Release(ctx, ch)
	p, err := a.Ndw4Start(ctx, ch, "admin", testClientNonce)
	if err != nil || p == nil || p.Iter != 2 || p.Memcost != 8 {
		t.Errorf("quoted costs: %+v, %v", p, err)
	}
}

// An explicit error or a partial reply must not send the page down the legacy sign-in path.
func TestRouterAuthNdw4StartError(t *testing.T) {
	for _, reply := range []map[string]string{
		{"error": "failed"}, {"e": "failed"}, {"nonce": testAccount.Nonce},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ndw4Data(w, reply)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		a := RouterAuth{Base: srv.URL}
		p, err := a.Ndw4Start(context.Background(), &Challenge{}, "admin", testClientNonce)
		srv.Close()
		if err == nil || p != nil {
			t.Errorf("reply %v: got %+v, %v", reply, p, err)
		}
	}
}

func TestRouterAuthRedirectIsNotSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth" {
			t.Error("followed the sign-in redirect")
		} else if r.Method == http.MethodPost {
			http.Redirect(w, r, "/index.html", http.StatusFound)
		}
	}))
	defer srv.Close()
	a := RouterAuth{Base: srv.URL}
	ctx := context.Background()
	if ok, err := a.Verify(ctx, &Challenge{}, "admin", "response"); ok || err == nil {
		t.Errorf("x-ndw2 redirect: %v, %v", ok, err)
	}
	if ok, err := a.Ndw4Finish(ctx, &Challenge{}, testAccount.SignatureProof); ok || err == nil {
		t.Errorf("x-ndw4 redirect: %v, %v", ok, err)
	}
}

// The firmware names where x-ndw4 steps go, as its own page reads it; a name that is not a plain path
// on the same server is ignored.
func TestRouterAuthNdw4Endpoint(t *testing.T) {
	for _, c := range []struct{ offered, used string }{
		{"/auth", "/auth"}, {"/ndw4/Auth", "/ndw4/Auth"}, {"//evil.example/auth", "/auth"}, {"http://evil.example/auth", "/auth"},
		{"/a b", "/auth"}, {"", "/auth"},
	} {
		fr := newFakeRouter()
		fr.offersNdw4, fr.endpoint = true, c.offered
		fr.ndw4["admin"] = testAccount
		srv := httptest.NewServer(fr)
		a := RouterAuth{Base: srv.URL}
		ch, err := a.Challenge(context.Background())
		if err != nil {
			t.Fatalf("%q: %v", c.offered, err)
		}
		if ch.endpoint != c.used {
			t.Errorf("offered %q: steps go to %q, want %q", c.offered, ch.endpoint, c.used)
		}
		if c.offered == c.used {
			if p, err := a.Ndw4Start(context.Background(), ch, "admin", testClientNonce); p == nil || err != nil {
				t.Errorf("offered %q: first step %+v, %v", c.offered, p, err)
			}
		}
		srv.Close()
	}
}

// The firmware's first reply sets how much work the browser does: values the router's own page would
// not use are refused rather than passed on.
func TestRouterAuthNdw4ParamsChecked(t *testing.T) {
	valid := testAccount.Nonce
	for _, acc := range []ndw4Account{
		{Salt: b64(bytes.Repeat([]byte{7}, 15)), Nonce: valid, Iter: 2, Memcost: 8},
		{Salt: "not base64!", Nonce: valid, Iter: 2, Memcost: 8},
		{Salt: testAccount.Salt, Nonce: "", Iter: 2, Memcost: 8},
		{Salt: testAccount.Salt, Nonce: "another-client", Iter: 2, Memcost: 8},
		{Salt: testAccount.Salt, Nonce: testClientNonce, Iter: 2, Memcost: 8},
		{Salt: testAccount.Salt, Nonce: valid + strings.Repeat("n", 300), Iter: 2, Memcost: 8},
		{Salt: testAccount.Salt, Nonce: valid, Iter: 0, Memcost: 8},
		{Salt: testAccount.Salt, Nonce: valid, Iter: 100, Memcost: 8},
		{Salt: testAccount.Salt, Nonce: valid, Iter: 2, Memcost: 7},
		{Salt: testAccount.Salt, Nonce: valid, Iter: 2, Memcost: 1 << 20},
	} {
		fr := newFakeRouter()
		fr.offersNdw4 = true
		fr.ndw4["admin"] = &acc
		srv := httptest.NewServer(fr)
		a := RouterAuth{Base: srv.URL}
		ch, _ := a.Challenge(context.Background())
		if p, err := a.Ndw4Start(context.Background(), ch, "admin", testClientNonce); p != nil || err == nil {
			t.Errorf("%+v: %+v, %v", acc, p, err)
		}
		srv.Close()
	}
}
