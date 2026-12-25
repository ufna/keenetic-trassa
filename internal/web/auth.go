// Package web is the trassa page on the router: rule editing, "why", status and version history.
package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"strings"
	"time"
)

// Authenticator checks an administrator sign-in with the router.
type Authenticator interface {
	// Challenge gets a one-time login challenge from the router.
	Challenge(ctx context.Context) (*Challenge, error)
	// Verify passes the challenge response to the router: true means the login and password are
	// correct. The firmware session opened by the challenge is closed afterwards whatever the outcome.
	Verify(ctx context.Context, ch *Challenge, login, response string) (bool, error)
	// Release closes the firmware session of a challenge that was never answered.
	Release(ctx context.Context, ch *Challenge)

	// Ndw4Start begins the KeeneticOS 5.2 sign-in with the browser's nonce. A nil result without
	// an error means the firmware has no x-ndw4 parameters for this account.
	Ndw4Start(ctx context.Context, ch *Challenge, login, nonce string) (*Ndw4Params, error)
	// Ndw4Prove passes the browser's proof of the password and returns the router's signature. The
	// firmware signs any proof, a wrong one too: only the browser can tell whether the signature fits
	// the password. An empty signature means the firmware refused the proof itself.
	Ndw4Prove(ctx context.Context, ch *Challenge, proof string) (string, error)
	// Ndw4Finish passes the browser's answer to the signature: true means the firmware has signed the
	// login in. The firmware session is closed afterwards whatever the outcome.
	Ndw4Finish(ctx context.Context, ch *Challenge, signatureProof string) (bool, error)
}

// Challenge is a router login challenge. It is bound to a firmware session, and the session to a cookie in Jar.
type Challenge struct {
	Realm string
	Nonce string
	Ndw4  bool // the firmware offers the x-ndw4 sign-in
	Jar   http.CookieJar
	base  string // the firmware web server that issued it: the response goes there too

	endpoint    string // where x-ndw4 steps go, as the firmware names it
	login       string // the x-ndw4 sign-in in progress: the login and the server nonce of its first step
	serverNonce string
	stage       int // the last completed step, checked by Server.takeStage
}

func (ch *Challenge) hasNdw2() bool { return ch.Realm != "" && ch.Nonce != "" }

// Ndw4Params is the firmware's reply to the first x-ndw4 step: the browser derives the password key
// with Argon2id from them.
type Ndw4Params struct {
	Salt    string `json:"salt"`    // base64 of 16 bytes
	Nonce   string `json:"nonce"`   // the server nonce
	Iter    int    `json:"iter"`    // Argon2id passes
	Memcost int    `json:"memcost"` // Argon2id memory, KiB
}

// RouterAuth asks the firmware web server with the same /auth request its own page uses.
// The browser computes the x-ndw2 response or x-ndw4 proofs. The password never reaches trassa.
type RouterAuth struct {
	Base string // e.g. http://127.0.0.1:79
	// Fallback is asked when Base refuses to issue a challenge (403 or 404): firmware 5.1 on a
	// Netcraze Hopper 4G+ answers /auth on 127.0.0.1 with 403 and issues challenges only on its home
	// network address, e.g. http://192.168.1.1.
	Fallback string
	Timeout  time.Duration // 0 means 5 seconds
}

func (a RouterAuth) client(jar http.CookieJar) *http.Client {
	t := a.Timeout
	if t == 0 {
		t = 5 * time.Second
	}
	// Only the firmware's own reply can confirm a sign-in. A redirect to a page that returns
	// 200 must not count, and a redirect must not forward a proof to another server.
	return &http.Client{Jar: jar, Timeout: t, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func drain(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}

func (a RouterAuth) Challenge(ctx context.Context) (*Challenge, error) {
	ch, code, err := a.challenge(ctx, a.Base)
	if err != nil && a.Fallback != "" && (code == http.StatusForbidden || code == http.StatusNotFound) {
		ch, _, err = a.challenge(ctx, a.Fallback)
	}
	return ch, err
}

// challenge asks one firmware web server for a challenge. The status code is 0 when it did not answer.
func (a RouterAuth) challenge(ctx context.Context, base string) (*Challenge, int, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/auth", nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := a.client(jar).Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("firmware is not responding: %w", err)
	}
	drain(resp)
	ch := &Challenge{Realm: resp.Header.Get("X-NDM-Realm"), Nonce: resp.Header.Get("X-NDM-Challenge"), Jar: jar, base: base}
	ch.Ndw4, ch.endpoint = ndw4Offer(resp.Header.Values("WWW-Authenticate"))
	if resp.StatusCode != http.StatusUnauthorized || (!ch.Ndw4 && !ch.hasNdw2()) {
		return nil, resp.StatusCode, fmt.Errorf("firmware did not issue a login challenge (status %d)", resp.StatusCode)
	}
	return ch, resp.StatusCode, nil
}

// base is the firmware web server of a challenge.
func (a RouterAuth) base(ch *Challenge) string {
	if ch.base != "" {
		return ch.base
	}
	return a.Base
}

func (a RouterAuth) Verify(ctx context.Context, ch *Challenge, login, response string) (bool, error) {
	defer a.Release(ctx, ch)
	body, err := json.Marshal(map[string]string{"login": login, "password": response})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base(ch)+"/auth", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client(ch.Jar).Do(req)
	if err != nil {
		return false, fmt.Errorf("firmware is not responding: %w", err)
	}
	drain(resp)
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return false, nil
	}
	return false, fmt.Errorf("firmware answered the sign-in with status %d", resp.StatusCode)
}

func (a RouterAuth) Release(ctx context.Context, ch *Challenge) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, a.base(ch)+"/auth", nil)
	if err != nil {
		return
	}
	if resp, err := a.client(ch.Jar).Do(req); err == nil {
		drain(resp)
	}
}

var endpointAttr = regexp.MustCompile(`(?i)\bendpoint\s*=\s*"([^"]*)"`)

// ndw4Offer reads the WWW-Authenticate headers as the router's own page does: whether the firmware
// offers x-ndw4 and where its steps go. Only a plain path on the same server is taken; /auth otherwise.
func ndw4Offer(headers []string) (bool, string) {
	for _, h := range headers {
		// Some servers combine the schemes in one header. Only the scheme and attribute
		// names are case insensitive. The endpoint path must keep its case.
		for _, offer := range strings.Split(h, ",") {
			parts := strings.Fields(offer)
			if len(parts) == 0 || !strings.EqualFold(parts[0], "x-ndw4-interactive") {
				continue
			}
			if m := endpointAttr.FindStringSubmatch(offer); m != nil && plainPath(m[1]) {
				return true, m[1]
			}
			return true, "/auth"
		}
	}
	return false, ""
}

func plainPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._~-/", c)) {
			return false
		}
	}
	return true
}

// The firmware can quote the decimal values in X-NDM-Data.
type ndw4Reply struct {
	Salt, Nonce, Signature string
	Iter, Memcost          json.Number
	Error, E               string
}

// step posts one x-ndw4 step in the challenge's firmware session and reads the X-NDM-Data header.
func (a RouterAuth) step(ctx context.Context, ch *Challenge, body map[string]string) (int, *ndw4Reply, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	endpoint := ch.endpoint
	if endpoint == "" {
		endpoint = "/auth"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base(ch)+endpoint, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client(ch.Jar).Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("firmware is not responding: %w", err)
	}
	drain(resp)
	h := resp.Header.Get("X-NDM-Data")
	var reply ndw4Reply
	if h != "" {
		data, err := base64.StdEncoding.DecodeString(h)
		if err != nil || json.Unmarshal(data, &reply) != nil {
			return resp.StatusCode, nil, fmt.Errorf("firmware sent unreadable sign-in data")
		}
		if reply.Error != "" || reply.E != "" {
			return resp.StatusCode, nil, fmt.Errorf("firmware reported a sign-in error")
		}
	}
	return resp.StatusCode, &reply, nil
}

// fixedBase64 reports whether s is standard base64 of exactly n bytes.
func fixedBase64(s string, n int) bool {
	if len(s) != base64.StdEncoding.EncodedLen(n) {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == n
}

// printable reports whether s is 1 to max printable ASCII characters without spaces.
func printable(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

func (a RouterAuth) Ndw4Start(ctx context.Context, ch *Challenge, login, nonce string) (*Ndw4Params, error) {
	code, data, err := a.step(ctx, ch, map[string]string{"login": login, "nonce": nonce})
	if err != nil {
		return nil, err
	}
	if code != http.StatusUnauthorized {
		return nil, fmt.Errorf("firmware answered the sign-in with status %d", code)
	}
	if *data == (ndw4Reply{}) {
		return nil, nil
	}
	if !fixedBase64(data.Salt, 16) || !printable(data.Nonce, 256) ||
		!strings.HasPrefix(data.Nonce, nonce) || data.Nonce == nonce {
		return nil, fmt.Errorf("firmware sent an invalid sign-in salt or nonce")
	}
	// The browser does as much work as these say: the router's own page uses 2 passes and 8 KiB.
	iter, iterErr := data.Iter.Int64()
	mem, memErr := data.Memcost.Int64()
	if iterErr != nil || memErr != nil || iter < 1 || iter > 16 || mem < 8 || mem > 65536 {
		return nil, fmt.Errorf("firmware asked for unsupported sign-in costs")
	}
	ch.login, ch.serverNonce = login, data.Nonce
	return &Ndw4Params{Salt: data.Salt, Nonce: data.Nonce, Iter: int(iter), Memcost: int(mem)}, nil
}

func (a RouterAuth) Ndw4Prove(ctx context.Context, ch *Challenge, proof string) (string, error) {
	code, data, err := a.step(ctx, ch, map[string]string{"login": ch.login, "nonce": ch.serverNonce, "proof": proof})
	if err != nil {
		return "", err
	}
	switch code {
	case http.StatusUnauthorized:
		if data.Signature != "" && !fixedBase64(data.Signature, 64) {
			return "", fmt.Errorf("firmware sent an unreadable signature")
		}
		return data.Signature, nil
	case http.StatusForbidden:
		return "", nil
	}
	return "", fmt.Errorf("firmware answered the sign-in with status %d", code)
}

func (a RouterAuth) Ndw4Finish(ctx context.Context, ch *Challenge, signatureProof string) (bool, error) {
	// The firmware session is no longer needed whatever the outcome: the trassa page has its own.
	defer a.Release(ctx, ch)
	code, _, err := a.step(ctx, ch, map[string]string{"login": ch.login, "nonce": ch.serverNonce, "signature-proof": signatureProof})
	if err != nil {
		return false, err
	}
	switch code {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return false, nil
	default:
		return false, fmt.Errorf("firmware answered the sign-in with status %d", code)
	}
	// As the router's own page does: the session must now be signed in.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base(ch)+"/auth", nil)
	if err != nil {
		return false, err
	}
	resp, err := a.client(ch.Jar).Do(req)
	if err != nil {
		return false, fmt.Errorf("firmware is not responding: %w", err)
	}
	drain(resp)
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusUnauthorized:
		return false, nil
	}
	return false, fmt.Errorf("firmware answered the sign-in check with status %d", resp.StatusCode)
}
