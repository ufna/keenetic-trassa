package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/ufna/keenetic-trassa/internal/exits"
	"github.com/ufna/keenetic-trassa/internal/rules"
	"github.com/ufna/keenetic-trassa/internal/store"
)

//go:embed static
var staticFiles embed.FS

// Server is the trassa page and its HTTP API.
type Server struct {
	Store *store.Store
	Auth  Authenticator
	// Daemon sends a command to the daemon over the control socket.
	Daemon func(cmd, arg string) (string, error)
	// Tunnels reports what the firmware knows about the exit interfaces; nil means do not ask.
	Tunnels func(ctx context.Context, cfg *rules.Config) []exits.Tunnel
	// Hosts are the allowed Host header values; empty means any. Protects against DNS rebinding.
	Hosts []string
	Now   func() time.Time
	Logf  func(format string, args ...any)

	gate gate
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Handler returns the handler for all requests: the page and its HTTP API.
func (s *Server) Handler() http.Handler {
	files, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err)
	}
	static := http.FileServerFS(files)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		static.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /api/login", s.guard(false, s.loginChallenge))
	mux.HandleFunc("POST /api/login", s.guard(false, s.login))
	mux.HandleFunc("POST /api/login/ndw4", s.guard(false, s.ndw4Start))
	mux.HandleFunc("POST /api/login/ndw4/proof", s.guard(false, s.ndw4Proof))
	mux.HandleFunc("POST /api/login/ndw4/finish", s.guard(false, s.ndw4Finish))
	mux.HandleFunc("POST /api/logout", s.guard(false, s.logout))
	mux.HandleFunc("GET /api/state", s.guard(true, s.state))
	mux.HandleFunc("GET /api/rules", s.guard(true, s.rulesText))
	mux.HandleFunc("POST /api/check", s.guard(true, s.check))
	mux.HandleFunc("POST /api/save", s.guard(true, s.save))
	mux.HandleFunc("GET /api/history", s.guard(true, s.history))
	mux.HandleFunc("GET /api/version", s.guard(true, s.version))
	mux.HandleFunc("POST /api/rollback", s.guard(true, s.rollback))
	mux.HandleFunc("POST /api/why", s.guard(true, s.why))
	mux.HandleFunc("POST /api/virtualip", s.guard(true, s.virtualIP))
	mux.HandleFunc("POST /api/power", s.guard(true, s.power))
	mux.HandleFunc("GET /api/answers", s.guard(true, s.answers))
	return s.secure(mux)
}

// secure sets protective headers and rejects requests addressed to a foreign host name.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if len(s.Hosts) > 0 && !slices.Contains(s.Hosts, r.Host) {
			http.Error(w, "the trassa page is at http://"+s.Hosts[0]+"/", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// guard lets requests reach data only with a valid session. Any API request is accepted only from
// the trassa page: a foreign page (form, image, link) cannot set the X-Trassa header without the
// server's permission, and the server never grants it.
func (s *Server) guard(needSession bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Header.Get("X-Trassa") != "1" {
			writeError(w, http.StatusForbidden, "the request did not come from the trassa page")
			return
		}
		if needSession && !s.signedIn(r) {
			writeError(w, http.StatusUnauthorized, "sign-in required")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, store.MaxSize+64<<10)
		next(w, r)
	}
}

func (s *Server) signedIn(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && s.gate.valid(c.Value, s.now())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// readJSON decodes the request body; on error it writes the response itself and returns false.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "cannot parse the request: "+err.Error())
		return false
	}
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func lockedMessage(wait time.Duration) string {
	return fmt.Sprintf("too many failed sign-in attempts — wait %d s", int(wait/time.Second)+1)
}

// release closes the firmware sessions of unanswered challenges; the page response does not wait for it.
func (s *Server) release(chs ...*Challenge) {
	for _, ch := range chs {
		go func(ch *Challenge) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			s.Auth.Release(ctx, ch)
		}(ch)
	}
}

func (s *Server) loginChallenge(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	if wait, locked := s.gate.locked(now); locked {
		writeError(w, http.StatusTooManyRequests, lockedMessage(wait))
		return
	}
	if !s.gate.allowChallenge(now) {
		writeError(w, http.StatusTooManyRequests, "sign-in attempts are too frequent — wait a second")
		return
	}
	ch, err := s.Auth.Challenge(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "the router did not issue a login challenge: "+err.Error())
		return
	}
	id, stale := s.gate.addPending(ch, now)
	s.release(stale...)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "realm": ch.Realm, "challenge": ch.Nonce, "ndw4": ch.Ndw4})
}

// Stages of a login challenge: what the page may send with it next. The page answers a challenge
// either the x-ndw2 way (POST /api/login) or in three x-ndw4 steps.
const (
	stageIssued  = iota // the x-ndw2 response or the first x-ndw4 step
	stageStarted        // the x-ndw4 proof
	stageSigned         // the x-ndw4 answer to the router's signature
)

// takeStage hands out a challenge for the step that follows stage. A challenge that has expired or is
// at another stage is closed, and the page is told to start over.
func (s *Server) takeStage(w http.ResponseWriter, id string, stage int, now time.Time) *Challenge {
	ch, fresh := s.gate.takePending(id, now)
	if fresh && ch.stage == stage {
		return ch
	}
	if ch != nil {
		s.release(ch)
	}
	writeError(w, http.StatusBadRequest, "the login challenge has expired — try again")
	return nil
}

// openSession opens a page session after the router has accepted the sign-in.
func (s *Server) openSession(w http.ResponseWriter, r *http.Request, login, how string, now time.Time) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.gate.newSession(now), Path: "/",
		MaxAge: int(sessionTTL / time.Second), HttpOnly: true, SameSite: http.SameSiteStrictMode})
	s.logf("page sign-in: %s, login %q%s", clientIP(r), login, how)
	writeJSON(w, http.StatusOK, map[string]string{"login": login})
}

func (s *Server) wrongPassword(w http.ResponseWriter, r *http.Request, login, how string) {
	s.logf("failed page sign-in: %s, login %q%s", clientIP(r), login, how)
	writeError(w, http.StatusUnauthorized, "wrong login or password")
}

type ndw4Request struct {
	ID             string `json:"id"`
	Login          string `json:"login"`
	Nonce          string `json:"nonce"`
	Proof          string `json:"proof"`
	SignatureProof string `json:"signatureProof"`
}

const viaNdw4 = " (x-ndw4)"

// ndw4Start passes the first x-ndw4 step: the login and the browser's nonce. The reply is the router's
// salt, server nonce and Argon2id cost; or ndw4 false when the login's password predates x-ndw4, and
// then the page signs in the older way with a new challenge.
func (s *Server) ndw4Start(w http.ResponseWriter, r *http.Request) {
	var in ndw4Request
	if !readJSON(w, r, &in) {
		return
	}
	now := s.now()
	if wait, locked := s.gate.locked(now); locked {
		writeError(w, http.StatusTooManyRequests, lockedMessage(wait))
		return
	}
	ch := s.takeStage(w, in.ID, stageIssued, now)
	if ch == nil {
		return
	}
	if !ch.Ndw4 || in.Login == "" || len(in.Login) > 64 || !fixedBase64(in.Nonce, 16) {
		s.release(ch)
		writeError(w, http.StatusBadRequest, "an x-ndw4 sign-in needs a router that offers it, a login and a 16-byte nonce")
		return
	}
	p, err := s.Auth.Ndw4Start(r.Context(), ch, in.Login, in.Nonce)
	if err != nil {
		s.release(ch)
		writeError(w, http.StatusBadGateway, "the router could not check the sign-in: "+err.Error())
		return
	}
	if p == nil {
		s.release(ch)
		if !ch.hasNdw2() {
			s.gate.fail(now)
			s.wrongPassword(w, r, in.Login, viaNdw4)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ndw4": false})
		return
	}
	ch.stage = stageStarted
	s.release(s.gate.keepPending(in.ID, ch, now)...)
	writeJSON(w, http.StatusOK, map[string]any{"ndw4": true, "salt": p.Salt, "nonce": p.Nonce, "iter": p.Iter, "memcost": p.Memcost})
}

// ndw4Proof passes the browser's proof of the password and returns the router's signature.
func (s *Server) ndw4Proof(w http.ResponseWriter, r *http.Request) {
	var in ndw4Request
	if !readJSON(w, r, &in) {
		return
	}
	now := s.now()
	if wait, locked := s.gate.locked(now); locked {
		writeError(w, http.StatusTooManyRequests, lockedMessage(wait))
		return
	}
	ch := s.takeStage(w, in.ID, stageStarted, now)
	if ch == nil {
		return
	}
	if !fixedBase64(in.Proof, 64) {
		s.release(ch)
		writeError(w, http.StatusBadRequest, "a 64-byte proof is required")
		return
	}
	// Every proof is a password guess, and the firmware signs any: only the page can tell from the
	// signature whether the password was right. So each counts as a failed sign-in until its sign-in
	// completes (a sign-in clears the failures).
	s.gate.fail(now)
	sig, err := s.Auth.Ndw4Prove(r.Context(), ch, in.Proof)
	if err != nil {
		s.release(ch)
		writeError(w, http.StatusBadGateway, "the router could not check the sign-in: "+err.Error())
		return
	}
	if sig == "" {
		s.release(ch)
		s.wrongPassword(w, r, ch.login, viaNdw4)
		return
	}
	ch.stage = stageSigned
	s.release(s.gate.keepPending(in.ID, ch, now)...)
	writeJSON(w, http.StatusOK, map[string]string{"signature": sig})
}

// ndw4Finish passes the browser's answer to the router's signature. An empty answer means the
// signature does not fit the password the page has: a wrong password. There is no lockout check: the
// attempt was counted at its proof.
func (s *Server) ndw4Finish(w http.ResponseWriter, r *http.Request) {
	var in ndw4Request
	if !readJSON(w, r, &in) {
		return
	}
	now := s.now()
	ch := s.takeStage(w, in.ID, stageSigned, now)
	if ch == nil {
		return
	}
	if in.SignatureProof == "" {
		s.release(ch)
		s.wrongPassword(w, r, ch.login, viaNdw4)
		return
	}
	if !fixedBase64(in.SignatureProof, 64) {
		s.release(ch)
		writeError(w, http.StatusBadRequest, "a 64-byte answer to the signature is required")
		return
	}
	good, err := s.Auth.Ndw4Finish(r.Context(), ch, in.SignatureProof)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the router could not check the sign-in: "+err.Error())
		return
	}
	if !good {
		s.wrongPassword(w, r, ch.login, viaNdw4)
		return
	}
	s.openSession(w, r, ch.login, viaNdw4, now)
}

type loginRequest struct {
	ID       string `json:"id"`
	Login    string `json:"login"`
	Response string `json:"response"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in loginRequest
	if !readJSON(w, r, &in) {
		return
	}
	now := s.now()
	if wait, locked := s.gate.locked(now); locked {
		writeError(w, http.StatusTooManyRequests, lockedMessage(wait))
		return
	}
	ch := s.takeStage(w, in.ID, stageIssued, now)
	if ch == nil {
		return
	}
	if !ch.hasNdw2() || in.Login == "" || len(in.Login) > 64 || len(in.Response) != 64 {
		s.release(ch)
		writeError(w, http.StatusBadRequest, "a login and a challenge response are required")
		return
	}
	good, err := s.Auth.Verify(r.Context(), ch, in.Login, in.Response)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the router could not check the sign-in: "+err.Error())
		return
	}
	if !good {
		s.gate.fail(now)
		s.wrongPassword(w, r, in.Login, "")
		return
	}
	s.openSession(w, r, in.Login, "", now)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.gate.drop(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]string{})
}
