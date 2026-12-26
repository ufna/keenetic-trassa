package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ufna/keenetic-trassa/internal/ctl"
	"github.com/ufna/keenetic-trassa/internal/exits"
	"github.com/ufna/keenetic-trassa/internal/rules"
	"github.com/ufna/keenetic-trassa/internal/store"
)

const rulesText = "exit vpn = Wireguard2\ndefault direct\nyoutube.com -> vpn\n"

// fakeAuth is a router with login admin and password secret; it counts released challenges. With
// ndw4 it offers x-ndw4 too, and with keys admin's password is kept for x-ndw4 (testAccount).
type fakeAuth struct {
	mu       sync.Mutex
	n        int
	released int
	ndw4     bool
	keys     bool
	proved   map[*Challenge]bool
}

func (f *fakeAuth) Release(ctx context.Context, ch *Challenge) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released++
}

func (f *fakeAuth) count() (challenges, released int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n, f.released
}

func (f *fakeAuth) Challenge(ctx context.Context) (*Challenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return &Challenge{Realm: "Netcraze Giga", Nonce: fmt.Sprintf("nonce%d", f.n), Ndw4: f.ndw4}, nil
}

func (f *fakeAuth) Ndw4Start(ctx context.Context, ch *Challenge, login, nonce string) (*Ndw4Params, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if login != "admin" || !f.keys {
		return nil, nil
	}
	ch.login, ch.serverNonce = login, testAccount.Nonce
	return &Ndw4Params{Salt: testAccount.Salt, Nonce: testAccount.Nonce, Iter: testAccount.Iter, Memcost: testAccount.Memcost}, nil
}

func (f *fakeAuth) Ndw4Prove(ctx context.Context, ch *Challenge, proof string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.proved == nil {
		f.proved = map[*Challenge]bool{}
	}
	f.proved[ch] = proof == testAccount.Proof
	if f.proved[ch] {
		return testAccount.Signature, nil
	}
	return b64(bytes.Repeat([]byte{9}, 64)), nil
}

func (f *fakeAuth) Ndw4Finish(ctx context.Context, ch *Challenge, signatureProof string) (bool, error) {
	f.Release(ctx, ch)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.proved[ch] && signatureProof == testAccount.SignatureProof, nil
}

func (f *fakeAuth) Verify(ctx context.Context, ch *Challenge, login, response string) (bool, error) {
	return login == "admin" && response == answer("admin", "secret", ch.Realm, ch.Nonce), nil
}

type env struct {
	t      *testing.T
	srv    *Server
	h      http.Handler
	now    time.Time
	daemon func(cmd, arg string) (string, error)
	cookie *http.Cookie
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, store.RulesFile), []byte(rulesText), 0o644); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, now: time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)}
	e.daemon = func(cmd, arg string) (string, error) { return "", fmt.Errorf("%w (test)", ctl.ErrNoDaemon) }
	e.srv = &Server{
		Store:  &store.Store{Dir: dir},
		Auth:   &fakeAuth{},
		Daemon: func(cmd, arg string) (string, error) { return e.daemon(cmd, arg) },
		Tunnels: func(ctx context.Context, cfg *rules.Config) []exits.Tunnel {
			return []exits.Tunnel{{Exit: "vpn", Name: cfg.Exits[0].Interfaces[0], Description: "tunnel-a", Up: true}}
		},
		Now: func() time.Time { return e.now },
	}
	e.h = e.srv.Handler()
	return e
}

// do performs a request with a JSON body (or none) and the page header, as app.js does.
func (e *env) do(method, path string, body any) (int, []byte, *http.Response) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("X-Trassa", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if e.cookie != nil {
		req.AddCookie(e.cookie)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes(), rec.Result()
}

func decode[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("response %s: %v", b, err)
	}
	return v
}

// challengeReply is the answer to GET /api/login.
type challengeReply struct {
	ID, Realm, Challenge string
	Ndw4                 bool
}

// challenge gets a login challenge; ok is false when none was issued.
func (e *env) challenge() (challengeReply, int) {
	e.t.Helper()
	code, b, _ := e.do(http.MethodGet, "/api/login", nil)
	if code != http.StatusOK {
		return challengeReply{}, code
	}
	return decode[challengeReply](e.t, b), code
}

func (e *env) keepCookie(resp *http.Response) {
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			e.cookie = c
		}
	}
}

// login signs in with password and returns the status code of the sign-in.
func (e *env) login(password string) int {
	e.t.Helper()
	ch, code := e.challenge()
	if code != http.StatusOK {
		return code
	}
	code, _, resp := e.do(http.MethodPost, "/api/login", map[string]string{
		"id": ch.ID, "login": "admin", "response": answer("admin", password, ch.Realm, ch.Challenge)})
	e.keepCookie(resp)
	return code
}

// ndw4Login signs in the x-ndw4 way, as ndw4.js does: with the right password the proof and the answer
// to the signature are testAccount's; with a wrong one the proof is wrong, the signature does not fit,
// and the page says so with an empty answer. It returns the status code of the last step.
func (e *env) ndw4Login(right bool) int {
	e.t.Helper()
	ch, code := e.challenge()
	if code != http.StatusOK {
		return code
	}
	if code, b, _ := e.do("POST", "/api/login/ndw4", map[string]string{"id": ch.ID, "login": "admin", "nonce": testClientNonce}); code != 200 {
		return code
	} else if p := decode[map[string]any](e.t, b); p["ndw4"] != true || p["salt"] != testAccount.Salt || p["nonce"] != testAccount.Nonce {
		e.t.Fatalf("first step: %s", b)
	}
	proof, answer := testAccount.Proof, testAccount.SignatureProof
	if !right {
		proof, answer = wrongProof, ""
	}
	if code, b, _ := e.do("POST", "/api/login/ndw4/proof", map[string]string{"id": ch.ID, "proof": proof}); code != 200 {
		return code
	} else if sig := decode[map[string]string](e.t, b)["signature"]; right != (sig == testAccount.Signature) {
		e.t.Fatalf("signature: %s", b)
	}
	code, _, resp := e.do("POST", "/api/login/ndw4/finish", map[string]string{"id": ch.ID, "signatureProof": answer})
	e.keepCookie(resp)
	return code
}

func newNdw4Env(t *testing.T) (*env, *fakeAuth) {
	e := newEnv(t)
	auth := e.srv.Auth.(*fakeAuth)
	auth.ndw4, auth.keys = true, true
	return e, auth
}

func TestLoginNdw4(t *testing.T) {
	e, _ := newNdw4Env(t)
	if ch, _ := e.challenge(); !ch.Ndw4 {
		t.Fatalf("the challenge does not say the router offers x-ndw4: %+v", ch)
	}
	if code := e.ndw4Login(true); code != 200 || e.cookie == nil {
		t.Fatalf("sign-in: %d", code)
	}
	if code, _, _ := e.do("GET", "/api/state", nil); code != 200 {
		t.Errorf("after sign-in: %d", code)
	}
}

func TestLoginNdw4WrongPasswordAndLockout(t *testing.T) {
	e, _ := newNdw4Env(t)
	for i := 0; i < maxFailures; i++ {
		if code := e.ndw4Login(false); code != 401 {
			t.Fatalf("attempt %d: %d", i+1, code)
		}
	}
	if code := e.ndw4Login(true); code != 429 || e.cookie != nil {
		t.Errorf("after %d failures sign-in must be locked: %d", maxFailures, code)
	}
	e.now = e.now.Add(failWindow)
	if code := e.ndw4Login(true); code != 200 {
		t.Errorf("after a pause: %d", code)
	}
}

// The firmware signs any proof, so trassa cannot see a wrong password: each proof counts as a failed
// sign-in until its sign-in completes, and proofs left unanswered still count.
func TestLoginNdw4ProofsCount(t *testing.T) {
	e, _ := newNdw4Env(t)
	for i := 0; i < maxFailures; i++ {
		e.now = e.now.Add(challengeEvery)
		ch, _ := e.challenge()
		e.do("POST", "/api/login/ndw4", map[string]string{"id": ch.ID, "login": "admin", "nonce": testClientNonce})
		if code, _, _ := e.do("POST", "/api/login/ndw4/proof", map[string]string{"id": ch.ID, "proof": wrongProof}); code != 200 {
			t.Fatalf("proof %d: %d", i+1, code)
		}
	}
	if _, code := e.challenge(); code != 429 {
		t.Errorf("after %d unanswered proofs: %d", maxFailures, code)
	}
}

// A sign-in whose proof made the last allowed failure still completes; success clears the failures.
func TestLoginNdw4AfterFailures(t *testing.T) {
	e, _ := newNdw4Env(t)
	for i := 0; i < maxFailures-1; i++ {
		e.now = e.now.Add(challengeEvery)
		e.ndw4Login(false)
	}
	e.now = e.now.Add(challengeEvery)
	if code := e.ndw4Login(true); code != 200 {
		t.Fatalf("right password after %d failures: %d", maxFailures-1, code)
	}
	e.cookie = nil
	for i := 0; i < maxFailures-1; i++ {
		e.now = e.now.Add(challengeEvery)
		if code := e.ndw4Login(false); code != 401 {
			t.Errorf("failures start over: attempt %d: %d", i+1, code)
		}
	}
}

// A password set before firmware 5.2 has no x-ndw4 form: the first step says so, the challenge is
// closed, and the page signs in the older way with a new one — no failure counted.
func TestLoginNdw4FallsBackToOlderPassword(t *testing.T) {
	e, auth := newNdw4Env(t)
	auth.keys = false
	ch, _ := e.challenge()
	code, b, _ := e.do("POST", "/api/login/ndw4", map[string]string{"id": ch.ID, "login": "admin", "nonce": testClientNonce})
	if p := decode[map[string]any](t, b); code != 200 || p["ndw4"] != false || p["salt"] != nil {
		t.Fatalf("first step: %d %s", code, b)
	}
	waitFor(t, func() bool { _, r := auth.count(); return r == 1 }, "the challenge's firmware session is not closed")
	if code, _, _ := e.do("POST", "/api/login/ndw4/proof", map[string]string{"id": ch.ID, "proof": testAccount.Proof}); code != 400 {
		t.Errorf("the closed challenge used again: %d", code)
	}
	for i := 0; i < maxFailures; i++ {
		e.now = e.now.Add(challengeEvery)
		ch, _ := e.challenge()
		e.do("POST", "/api/login/ndw4", map[string]string{"id": ch.ID, "login": "admin", "nonce": testClientNonce})
	}
	if code := e.login("secret"); code != 200 {
		t.Errorf("the older sign-in: %d", code)
	}
}

// Each step takes only the challenge at the stage before it; any other use closes the challenge.
func TestLoginNdw4StepsInOrder(t *testing.T) {
	e, auth := newNdw4Env(t)
	start := map[string]string{"login": "admin", "nonce": testClientNonce}
	proof := map[string]string{"proof": testAccount.Proof}
	finish := map[string]string{"signatureProof": testAccount.SignatureProof}
	with := func(m map[string]string, id string) map[string]string {
		out := map[string]string{"id": id}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	type step struct {
		path string
		body map[string]string
	}
	ndw2 := func(ch challengeReply) step {
		return step{"/api/login", map[string]string{"login": "admin", "response": answer("admin", "secret", ch.Realm, ch.Challenge)}}
	}
	cases := []struct {
		name   string
		before []step
		bad    func(challengeReply) step
	}{
		{"proof first", nil, func(challengeReply) step { return step{"/api/login/ndw4/proof", proof} }},
		{"answer first", nil, func(challengeReply) step { return step{"/api/login/ndw4/finish", finish} }},
		{"answer before proof", []step{{"/api/login/ndw4", start}}, func(challengeReply) step { return step{"/api/login/ndw4/finish", finish} }},
		{"start twice", []step{{"/api/login/ndw4", start}}, func(challengeReply) step { return step{"/api/login/ndw4", start} }},
		{"x-ndw2 after start", []step{{"/api/login/ndw4", start}}, ndw2},
		{"proof twice", []step{{"/api/login/ndw4", start}, {"/api/login/ndw4/proof", proof}}, func(challengeReply) step { return step{"/api/login/ndw4/proof", proof} }},
		{"short nonce", nil, func(challengeReply) step {
			return step{"/api/login/ndw4", map[string]string{"login": "admin", "nonce": b64([]byte("short"))}}
		}},
		{"no login", nil, func(challengeReply) step { return step{"/api/login/ndw4", map[string]string{"nonce": testClientNonce}} }},
		{"short proof", []step{{"/api/login/ndw4", start}}, func(challengeReply) step {
			return step{"/api/login/ndw4/proof", map[string]string{"proof": b64([]byte("short"))}}
		}},
		{"short answer", []step{{"/api/login/ndw4", start}, {"/api/login/ndw4/proof", proof}}, func(challengeReply) step {
			return step{"/api/login/ndw4/finish", map[string]string{"signatureProof": b64([]byte("short"))}}
		}},
	}
	for _, c := range cases {
		e.now = e.now.Add(time.Minute)
		ch, _ := e.challenge()
		for _, s := range c.before {
			if code, b, _ := e.do("POST", s.path, with(s.body, ch.ID)); code != 200 {
				t.Fatalf("%s: %s: %d %s", c.name, s.path, code, b)
			}
		}
		_, released := auth.count()
		bad := c.bad(ch)
		if code, _, _ := e.do("POST", bad.path, with(bad.body, ch.ID)); code != 400 {
			t.Errorf("%s: %d", c.name, code)
		}
		waitFor(t, func() bool { _, r := auth.count(); return r == released+1 }, c.name+": the challenge's firmware session is not closed")
	}

	// A router that does not offer x-ndw4 gets no x-ndw4 steps.
	auth.ndw4 = false
	ch, _ := e.challenge()
	if code, _, _ := e.do("POST", "/api/login/ndw4", with(start, ch.ID)); code != 400 {
		t.Errorf("x-ndw4 on a router that does not offer it: %d", code)
	}
}

func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error(msg)
}

func TestLogin(t *testing.T) {
	e := newEnv(t)
	if code, _, _ := e.do("GET", "/api/state", nil); code != 401 {
		t.Fatalf("not signed in: %d", code)
	}
	if code := e.login("secret"); code != 200 || e.cookie == nil {
		t.Fatalf("sign-in: %d", code)
	}
	if !e.cookie.HttpOnly || e.cookie.SameSite != http.SameSiteStrictMode || e.cookie.MaxAge != int(sessionTTL/time.Second) {
		t.Errorf("cookie: %+v", e.cookie)
	}
	if code, _, _ := e.do("GET", "/api/state", nil); code != 200 {
		t.Errorf("after sign-in: %d", code)
	}
	e.now = e.now.Add(sessionTTL)
	if code, _, _ := e.do("GET", "/api/state", nil); code != 401 {
		t.Errorf("after the session expired: %d", code)
	}
}

func TestLoginWrongPasswordAndLockout(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < maxFailures; i++ {
		if code := e.login("wrong"); code != 401 {
			t.Fatalf("attempt %d: %d", i+1, code)
		}
	}
	if code := e.login("secret"); code != 429 {
		t.Errorf("after %d failures sign-in must be locked: %d", maxFailures, code)
	}
	e.now = e.now.Add(failWindow)
	if code := e.login("secret"); code != 200 {
		t.Errorf("after a pause: %d", code)
	}
}

func TestChallengeIsSingleUse(t *testing.T) {
	e := newEnv(t)
	ch, _ := e.challenge()
	body := map[string]string{"id": ch.ID, "login": "admin", "response": answer("admin", "secret", ch.Realm, ch.Challenge)}
	if code, _, _ := e.do("POST", "/api/login", body); code != 200 {
		t.Fatalf("first time: %d", code)
	}
	if code, _, _ := e.do("POST", "/api/login", body); code != 400 {
		t.Errorf("same challenge again: %d", code)
	}
}

func TestDataNeedsSession(t *testing.T) {
	e := newEnv(t)
	for _, rq := range [][2]string{
		{"GET", "/api/state"}, {"GET", "/api/rules"}, {"POST", "/api/check"}, {"POST", "/api/save"},
		{"GET", "/api/history"}, {"GET", "/api/version?id=x"}, {"POST", "/api/rollback"}, {"POST", "/api/why"},
		{"POST", "/api/power"}, {"POST", "/api/virtualip"}, {"GET", "/api/answers"},
	} {
		if code, _, _ := e.do(rq[0], rq[1], map[string]string{}); code != 401 {
			t.Errorf("%s %s not signed in: %d", rq[0], rq[1], code)
		}
	}
}

// A foreign page can make the browser send a request, but not with the X-Trassa header.
func TestPostNeedsPageHeader(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	req := httptest.NewRequest("POST", "/api/save", strings.NewReader(`{"text":"default direct\n"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(e.cookie)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("no header: %d", rec.Code)
	}
	if text, _ := e.srv.Store.Current(); text != rulesText {
		t.Error("rules changed by a foreign request")
	}
}

func TestHostIsChecked(t *testing.T) {
	e := newEnv(t)
	e.srv.Hosts = []string{"192.168.1.1:8090"}
	e.h = e.srv.Handler()
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "http://evil.example/", nil))
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("foreign host name: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "http://192.168.1.1:8090/", nil))
	if rec.Code != 200 {
		t.Errorf("own address: %d", rec.Code)
	}
}

func TestPageIsServed(t *testing.T) {
	e := newEnv(t)
	code, b, resp := e.do("GET", "/", nil)
	if code != 200 || !strings.Contains(string(b), "<title>trassa</title>") {
		t.Fatalf("status %d, page %.200s", code, b)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP: %q", csp)
	}
	for _, f := range []string{"/app.js", "/hash.js", "/ndw4.js", "/style.css", "/icon.svg"} {
		if code, _, _ := e.do("GET", f, nil); code != 200 {
			t.Errorf("%s: %d", f, code)
		}
	}
}

func TestCheckAndSave(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	code, b, _ := e.do("POST", "/api/check", map[string]any{"text": "default direct\nfoo.com -> vpn\n"})
	chk := decode[checkJSON](t, b)
	if code != 200 || len(chk.Problems) != 1 || chk.Problems[0].Severity != "error" || chk.Problems[0].Line != 2 {
		t.Errorf("check with an error: %d %s", code, b)
	}
	warn := "exit vpn = Wireguard2\ndefault vpn strict\n"
	_, b, _ = e.do("POST", "/api/save", map[string]any{"text": warn})
	if res := decode[resultJSON](t, b); res.Saved || !res.NeedConfirm || res.Problems[0].Severity != "warning" {
		t.Errorf("warning without confirmation: %s", b)
	}
	_, b, _ = e.do("POST", "/api/save", map[string]any{"text": warn, "confirm": true})
	if res := decode[resultJSON](t, b); !res.Saved || res.Applied != "not-running" || res.Exits != 1 || res.Message == "" {
		t.Errorf("with confirmation: %s", b)
	}
	_, b, _ = e.do("GET", "/api/rules", nil)
	if got := decode[map[string]any](t, b)["text"]; got != warn {
		t.Errorf("rules in effect: %q", got)
	}
}

func TestHistoryAndRollback(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	e.do("POST", "/api/save", map[string]any{"text": rulesText + "t.me -> vpn\n"})
	_, b, _ := e.do("GET", "/api/history", nil)
	h := decode[[]store.Version](t, b)
	if len(h) != 2 || h[0].Kind != "page" || !h[0].Current || h[1].Kind != "outside" {
		t.Fatalf("history: %s", b)
	}
	_, b, _ = e.do("GET", "/api/version?id="+h[1].ID, nil)
	if decode[map[string]string](t, b)["text"] != rulesText {
		t.Errorf("version: %s", b)
	}
	_, b, _ = e.do("POST", "/api/rollback", map[string]any{"id": h[1].ID})
	if res := decode[resultJSON](t, b); !res.Saved {
		t.Errorf("restore: %s", b)
	}
	if text, _ := e.srv.Store.Current(); text != rulesText {
		t.Errorf("after restore: %q", text)
	}
	if code, _, _ := e.do("POST", "/api/rollback", map[string]any{"id": "../../etc/passwd"}); code != 400 {
		t.Errorf("foreign path: %d", code)
	}
}

func TestWhy(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	_, b, _ := e.do("POST", "/api/why", map[string]any{"subject": "https://www.youtube.com/watch?v=1"})
	out := decode[map[string]string](t, b)
	if out["source"] != "file" || !strings.HasPrefix(out["text"], "www.youtube.com → vpn\n") {
		t.Errorf("without the daemon: %s", b)
	}
	e.daemon = func(cmd, arg string) (string, error) {
		return arg + " → vpn\nexit vpn: now via Wireguard2\n", nil
	}
	_, b, _ = e.do("POST", "/api/why", map[string]any{"subject": "t.me"})
	if out = decode[map[string]string](t, b); out["source"] != "daemon" || !strings.Contains(out["text"], "now via") {
		t.Errorf("from the daemon: %s", b)
	}
	e.daemon = func(cmd, arg string) (string, error) {
		return "", errors.New(`"149.154" looks like an address but is malformed`)
	}
	if code, b, _ := e.do("POST", "/api/why", map[string]any{"subject": "149.154"}); code != 400 || !strings.Contains(string(b), "looks like an address") {
		t.Errorf("daemon error: %d %s", code, b)
	}
}

func TestState(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	_, b, _ := e.do("GET", "/api/state", nil)
	st := decode[stateJSON](t, b)
	if st.Daemon != nil || !strings.Contains(st.DaemonError, "not running") || len(st.Tunnels) != 1 || st.Tunnels[0].Name != "Wireguard2" {
		t.Errorf("without the daemon: %s", b)
	}
	e.daemon = func(cmd, arg string) (string, error) {
		b, _ := json.Marshal(ctl.State{Mode: "route", Rules: 1})
		return string(b), nil
	}
	_, b, _ = e.do("GET", "/api/state", nil)
	if st = decode[stateJSON](t, b); st.Daemon == nil || st.Daemon.Mode != "route" || st.DaemonError != "" {
		t.Errorf("with the daemon: %s", b)
	}
}

func TestLogout(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	if code, _, _ := e.do("POST", "/api/logout", nil); code != 200 {
		t.Fatal(code)
	}
	if code, _, _ := e.do("GET", "/api/state", nil); code != 401 {
		t.Errorf("after sign-out: %d", code)
	}
}

// Each login challenge opens a firmware session: a foreign page must not be able to request them
// (with an image or a link), and our own page no more often than a person needs.
func TestChallengeNeedsPageHeaderAndIsRateLimited(t *testing.T) {
	e := newEnv(t)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/login", nil))
	if n, _ := e.srv.Auth.(*fakeAuth).count(); rec.Code != 403 || n != 0 {
		t.Errorf("no header: status %d, firmware challenges %d", rec.Code, n)
	}
	for i := 0; i < challengeBurst; i++ {
		if code, _, _ := e.do("GET", "/api/login", nil); code != 200 {
			t.Fatalf("challenge %d: %d", i+1, code)
		}
	}
	if code, _, _ := e.do("GET", "/api/login", nil); code != 429 {
		t.Errorf("beyond the allowance: %d", code)
	}
	e.now = e.now.Add(challengeEvery)
	if code, _, _ := e.do("GET", "/api/login", nil); code != 200 {
		t.Errorf("after a pause: %d", code)
	}
}

// A challenge that was not answered (evicted or expired) is closed at the firmware.
func TestStaleChallengesAreReleased(t *testing.T) {
	e := newEnv(t)
	auth := e.srv.Auth.(*fakeAuth)
	for i := 0; i < maxPending+1; i++ {
		e.now = e.now.Add(challengeEvery)
		e.do("GET", "/api/login", nil)
	}
	waitReleased := func(want int) {
		t.Helper()
		for i := 0; i < 100; i++ {
			if _, r := auth.count(); r == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		_, r := auth.count()
		t.Errorf("released challenges %d, want %d", r, want)
	}
	waitReleased(1)
	ch, _ := e.challenge() // evicts one more
	e.now = e.now.Add(pendingTTL)
	code, _, _ := e.do("POST", "/api/login", map[string]string{
		"id": ch.ID, "login": "admin", "response": answer("admin", "secret", ch.Realm, ch.Challenge)})
	if code != 400 {
		t.Errorf("expired challenge: %d", code)
	}
	waitReleased(3)
}

func TestStateReportsDaemonKind(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("%w (test)", ctl.ErrNoDaemon), "not-running"},
		{fmt.Errorf("%w (test)", ctl.ErrNoReply), "no-reply"},
		{errors.New("something else"), "error"},
		{nil, "running"},
	} {
		e.daemon = func(cmd, arg string) (string, error) {
			if c.err != nil {
				return "", c.err
			}
			b, _ := json.Marshal(ctl.State{Mode: "route"})
			return string(b), nil
		}
		_, b, _ := e.do("GET", "/api/state", nil)
		if got := decode[stateJSON](t, b).DaemonState; got != c.want {
			t.Errorf("%v: daemonState %q, want %q", c.err, got, c.want)
		}
	}
}

func TestSaveRejectedByDaemon(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	e.srv.Store.Apply = func() (store.Applied, string) { return store.Rejected, "interface W does not exist on the router" }
	_, b, _ := e.do("POST", "/api/save", map[string]any{"text": rulesText + "t.me -> vpn\n"})
	if res := decode[resultJSON](t, b); res.Saved || res.Applied != "rejected" || !strings.Contains(res.Message, "does not exist") {
		t.Errorf("result: %s", b)
	}
	if text, _ := e.srv.Store.Current(); text != rulesText {
		t.Errorf("the rules file changed: %q", text)
	}
}

func TestPower(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	stops := 0
	e.daemon = func(cmd, arg string) (string, error) {
		if cmd == "stop" {
			stops++
			return "stopping", nil
		}
		return "", fmt.Errorf("%w (test)", ctl.ErrNoDaemon)
	}
	_, b, _ := e.do("GET", "/api/state", nil)
	if !decode[stateJSON](t, b).Enabled {
		t.Fatalf("turned on by default: %s", b)
	}
	if code, b, _ := e.do("POST", "/api/power", map[string]any{"on": false}); code != 200 || decode[map[string]any](t, b)["enabled"] != false {
		t.Fatalf("turn off: %d %s", code, b)
	}
	if !e.srv.Store.Disabled() || stops != 1 {
		t.Errorf("after turning off: disabled %v, daemon asked to stop %d times", e.srv.Store.Disabled(), stops)
	}
	if _, b, _ = e.do("GET", "/api/state", nil); decode[stateJSON](t, b).Enabled {
		t.Errorf("state after turning off: %s", b)
	}
	// The daemon may already be down: turning off still succeeds.
	e.daemon = func(cmd, arg string) (string, error) { return "", fmt.Errorf("%w (test)", ctl.ErrNoDaemon) }
	if code, _, _ := e.do("POST", "/api/power", map[string]any{"on": false}); code != 200 {
		t.Errorf("turn off with no daemon: %d", code)
	}
	if code, _, _ := e.do("POST", "/api/power", map[string]any{"on": true}); code != 200 || e.srv.Store.Disabled() {
		t.Errorf("turn on: %d, disabled %v", code, e.srv.Store.Disabled())
	}
}

func TestAnswers(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	if code, b, _ := e.do("GET", "/api/answers?after=0", nil); code != 200 || string(b) != `{"epoch":0,"last":0,"full":true,"answers":[]}`+"\n" {
		t.Errorf("no daemon: %d %s", code, b)
	}
	var asked string
	e.daemon = func(cmd, arg string) (string, error) {
		asked = cmd + " " + arg
		return `{"last":7,"full":false,"answers":[{"seq":7,"at":"2026-10-03T12:00:00Z","client":"192.168.1.94","name":"x.example","action":"vpn","line":3}]}`, nil
	}
	code, b, _ := e.do("GET", "/api/answers?after=6", nil)
	if code != 200 || asked != "answers 6" || !strings.Contains(string(b), `"name":"x.example"`) {
		t.Errorf("answers: %d %s, asked %q", code, b, asked)
	}
	if code, _, _ := e.do("GET", "/api/answers?after=-1", nil); code != 400 {
		t.Errorf("a malformed number: %d", code)
	}
}

// The page offers the exits and device lists of the saved rules in its "add a rule" window.
func TestRulesCarryExitsAndLists(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	os.WriteFile(filepath.Join(e.srv.Store.Dir, store.RulesFile), []byte("exit vpn = W\nexit alt = W\ndevice tv = 1.2.3.4\ndefault direct\n"), 0o644)
	_, b, _ := e.do("GET", "/api/rules", nil)
	got := decode[map[string]any](t, b)
	if fmt.Sprint(got["exits"]) != "[vpn alt]" || fmt.Sprint(got["lists"]) != "[tv]" {
		t.Errorf("rules: %s", b)
	}
}

// A busy daemon is an error, so the page keeps the answers it has.
func TestAnswersFromABusyDaemon(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	e.daemon = func(cmd, arg string) (string, error) { return "", fmt.Errorf("%w (test)", ctl.ErrNoReply) }
	if code, _, _ := e.do("GET", "/api/answers?after=3", nil); code != 503 {
		t.Errorf("busy daemon: %d", code)
	}
}

func TestVirtualIPSetting(t *testing.T) {
	e := newEnv(t)
	e.login("secret")
	calls := 0
	var fail error
	e.daemon = func(cmd, arg string) (string, error) {
		switch cmd {
		case "state":
			return `{"mode":"route","virtualIp":true,"virtualIpCount":7}`, nil
		case "virtualip":
			calls++
			if arg != "false" {
				t.Errorf("want false, got %q", arg)
			}
			return "", fail
		default:
			t.Fatalf("unrelated command %q", cmd)
			return "", nil
		}
	}
	state := func() stateJSON {
		_, b, _ := e.do("GET", "/api/state", nil)
		return decode[stateJSON](t, b)
	}
	if s := state(); !s.VirtualIP || !s.Daemon.VirtualIP || s.Daemon.VirtualIPCount != 7 {
		t.Fatalf("unexpected initial state %+v", s)
	}
	for _, bad := range []any{nil, "false", 0} {
		if code, _, _ := e.do("POST", "/api/virtualip", map[string]any{"on": bad}); code != 400 {
			t.Fatalf("invalid input %v: %d", bad, code)
		}
	}
	post := func(on bool, want int) {
		t.Helper()
		if code, b, _ := e.do("POST", "/api/virtualip", map[string]bool{"on": on}); code != want {
			t.Fatalf("change to %t: %d %s", on, code, b)
		}
	}
	fail = errors.New("kernel rejected change")
	post(false, 500)
	if !state().VirtualIP {
		t.Fatal("refusal changed persisted option")
	}
	fail = ctl.ErrNoDaemon
	post(false, 200)
	if s := state(); s.VirtualIP || !s.Enabled {
		t.Fatal("wrong setting or affected power")
	}
	if err := e.srv.Store.Disable(); err != nil {
		t.Fatal(err)
	}
	post(true, 200)
	if s := state(); !s.VirtualIP || s.Enabled || calls != 2 {
		t.Fatalf("offline switch: %+v, %d calls", s, calls)
	}
	if text, err := e.srv.Store.Current(); err != nil || text != rulesText {
		t.Error("changed rules")
	}
}
