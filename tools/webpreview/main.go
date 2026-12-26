// webpreview serves the trassa page without a router, for screenshots during development.
// It is not part of the trassa binary.
//
//	go run ./tools/webpreview                                  — demo: rules from rules/rules.conf
//	go run ./tools/webpreview -rules tools/webpreview/demo.conf — demo with the README's sample rules
//	go run ./tools/webpreview -router http://192.168.1.1:8090  — the real router page
//
// The page opens already signed in: http://127.0.0.1:8091/
package main

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ufna/keenetic-trassa/internal/ctl"
	"github.com/ufna/keenetic-trassa/internal/exits"
	"github.com/ufna/keenetic-trassa/internal/rules"
	"github.com/ufna/keenetic-trassa/internal/store"
	"github.com/ufna/keenetic-trassa/internal/web"
)

func answer(login, password, realm, nonce string) string {
	m := md5.Sum([]byte(login + ":" + realm + ":" + password))
	s := sha256.Sum256([]byte(nonce + hex.EncodeToString(m[:])))
	return hex.EncodeToString(s[:])
}

// demoAuth lets in admin with password demo.
type demoAuth struct{}

func (demoAuth) Challenge(ctx context.Context) (*web.Challenge, error) {
	return &web.Challenge{Realm: "Netcraze Giga", Nonce: "DEMO"}, nil
}

func (demoAuth) Verify(ctx context.Context, ch *web.Challenge, login, response string) (bool, error) {
	return login == "admin" && response == answer("admin", "demo", ch.Realm, ch.Nonce), nil
}

func (demoAuth) Release(ctx context.Context, ch *web.Challenge) {}

// The demo router offers only x-ndw2, so the page never takes the x-ndw4 steps.
func (demoAuth) Ndw4Start(ctx context.Context, ch *web.Challenge, login, nonce string) (*web.Ndw4Params, error) {
	return nil, nil
}

func (demoAuth) Ndw4Prove(ctx context.Context, ch *web.Challenge, proof string) (string, error) {
	return "", nil
}

func (demoAuth) Ndw4Finish(ctx context.Context, ch *web.Challenge, signatureProof string) (bool, error) {
	return false, nil
}

// signIn signs in to the page and returns the session cookie. do performs a request.
func signIn(do func(*http.Request) (*http.Response, error), base, password string) (*http.Cookie, error) {
	req, _ := http.NewRequest(http.MethodGet, base+"/api/login", nil)
	req.Header.Set("X-Trassa", "1")
	resp, err := do(req)
	if err != nil {
		return nil, err
	}
	var ch struct{ ID, Realm, Challenge string }
	err = json.NewDecoder(resp.Body).Decode(&ch)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || ch.Realm == "" || ch.Challenge == "" {
		return nil, fmt.Errorf("preview requires an x-ndw2 login challenge (status %d)", resp.StatusCode)
	}
	body, _ := json.Marshal(map[string]string{"id": ch.ID, "login": "admin",
		"response": answer("admin", password, ch.Realm, ch.Challenge)})
	req, _ = http.NewRequest(http.MethodPost, base+"/api/login", strings.NewReader(string(body)))
	req.Header.Set("X-Trassa", "1")
	req.Header.Set("Content-Type", "application/json")
	if resp, err = do(req); err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == "trassa_session" {
			return c, nil
		}
	}
	b, _ := io.ReadAll(resp.Body)
	return nil, fmt.Errorf("sign-in failed: %s %s", resp.Status, b)
}

// demo is the page with rules from rulesPath and a made-up but plausible daemon state; off starts
// it with trassa turned off, delay slows down the state as a busy router does.
func demo(rulesPath string, off bool, delay time.Duration) (http.Handler, error) {
	text, err := os.ReadFile(rulesPath)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "trassa-preview-")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, store.RulesFile), text, 0o644); err != nil {
		return nil, err
	}
	st := &store.Store{Dir: dir, Apply: func() (store.Applied, string) { return store.Running, "rules reloaded" }}
	// Enough versions and answers for the lists to scroll.
	for i := 1; i <= 8; i++ {
		st.Save(string(text)+fmt.Sprintf("# example edit %d from the page\n", i), true)
	}
	// The rules in effect are the file as it is.
	st.Save(string(text), true)
	if off {
		st.Disable()
	}
	now := time.Now()
	state := ctl.State{Mode: "route", Started: now.Add(-124 * time.Minute), Rules: 12, Addrs: 25, Claims: 33,
		Stats: ctl.Stats{Packets: 1140, Answers: 870, Claimed: 31, Changes: 50},
		Exits: []ctl.ExitState{{Name: "vpn", Via: "Wireguard2", Known: true}},
		Recent: []ctl.Observation{
			{At: now.Add(-5 * time.Second), Client: "192.168.1.97", Device: "Game console", Name: "ps5.np.playstation.net", Action: "direct"},
			{At: now.Add(-20 * time.Second), Client: "192.168.1.94", Device: "Desktop", Name: "www.youtube.com", Action: "vpn", Line: 8},
			{At: now.Add(-41 * time.Second), Client: "192.168.1.97", Device: "Game console", Via: "fe80::c803:47ff:fe04:97ae", Name: "passport.yandex.by", Action: "direct"},
			{At: now.Add(-50 * time.Second), Client: "192.168.1.61", Name: "connectivitycheck.gstatic.com", Action: "direct"},
			{At: now.Add(-63 * time.Second), Client: "192.168.1.94", Device: "Desktop", Name: "t.me", Action: "vpn", Line: 13},
			{At: now.Add(-70 * time.Second), Client: "192.168.1.94", Device: "Desktop", Name: "rr3---sn-4g5lznlz.googlevideo.com", Action: "vpn", Line: 8},
			{At: now.Add(-75 * time.Second), Client: "192.168.1.97", Device: "Game console", Name: "e9126.dscx.akamaiedge.net", Action: "direct"},
		}}
	for i, n := 0, len(state.Recent); i < 8; i++ {
		o := state.Recent[i%n]
		o.At = o.At.Add(-time.Duration(i+1) * 80 * time.Second)
		state.Recent = append(state.Recent, o)
	}
	// The demo's DNS answers: the sample ones, then a new one every two seconds, so that the page's
	// refresh can be seen.
	var mu sync.Mutex
	var answers []ctl.Answer // oldest first
	for i := len(state.Recent) - 1; i >= 0; i-- {
		answers = append(answers, ctl.Answer{Seq: uint64(len(answers) + 1), Observation: state.Recent[i]})
	}
	lastAdd := time.Now()
	answersAfter := func(after uint64) ctl.Answers {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(lastAdd) >= 2*time.Second {
			o := state.Recent[len(answers)%len(state.Recent)]
			o.At = time.Now()
			answers = append(answers, ctl.Answer{Seq: uint64(len(answers) + 1), Observation: o})
			lastAdd = time.Now()
		}
		last := uint64(len(answers))
		out := ctl.Answers{Last: last, Answers: []ctl.Answer{}}
		if after == 0 || after > last {
			out.Full, after = true, 0
		}
		for i := len(answers) - 1; i >= 0 && answers[i].Seq > after; i-- {
			out.Answers = append(out.Answers, answers[i])
		}
		return out
	}
	desc := map[string]string{"Wireguard0": "tunnel-b", "Wireguard1": "tunnel-c", "Wireguard2": "tunnel-a",
		"Wireguard3": "tunnel-d", "Wireguard4": "tunnel-e"}
	srv := &web.Server{
		Store: st,
		Auth:  demoAuth{},
		Daemon: func(cmd, arg string) (string, error) {
			if cmd == "virtualip" {
				return "", nil
			}
			if cmd == "stop" {
				return "trassa is stopping\n", nil
			}
			if cmd == "state" {
				time.Sleep(delay)
			}
			if cmd == "answers" && !st.Disabled() {
				time.Sleep(delay)
				after, _ := strconv.ParseUint(arg, 10, 64)
				b, _ := json.Marshal(answersAfter(after))
				return string(b), nil
			}
			if cmd == "state" && !st.Disabled() {
				snapshot := state
				snapshot.VirtualIP, _ = st.VirtualIP()
				if snapshot.VirtualIP {
					snapshot.VirtualIPCount = 3
				}
				b, _ := json.Marshal(snapshot)
				return string(b), nil
			}
			if cmd == "why" && !st.Disabled() {
				return demoWhy(st, state.Recent, arg)
			}
			return "", fmt.Errorf("%w (demo)", ctl.ErrNoDaemon)
		},
		Tunnels: func(ctx context.Context, cfg *rules.Config) []exits.Tunnel {
			var out []exits.Tunnel
			for _, e := range cfg.Exits {
				for _, n := range e.Interfaces {
					out = append(out, exits.Tunnel{Exit: e.Name, Name: n, ID: n, Description: desc[n], Up: n == "Wireguard2"})
				}
			}
			return out
		},
	}
	return srv.Handler(), nil
}

// demoWhy answers "why" as the daemon does: the decision by the rules in effect, then what the DNS
// answers told about the name. The addresses are made up.
func demoWhy(st *store.Store, recent []ctl.Observation, subject string) (string, error) {
	cur, err := st.Current()
	if err != nil {
		return "", err
	}
	cfg, _ := store.Load(st.Dir, cur)
	text, err := cfg.Explain(subject)
	if err != nil {
		return "", err
	}
	for _, o := range recent {
		if o.Name == strings.ToLower(subject) {
			who := o.Client
			if o.Device != "" {
				who += " (" + o.Device + ")"
			}
			return text + "addresses for this name in memory: 2: 142.251.150.4, 142.251.151.4\n" +
				fmt.Sprintf("last DNS answer: %ds ago, device %s\n", int(time.Since(o.At).Seconds()), who), nil
		}
	}
	return text + "no DNS answers for this name yet\n", nil
}

// withCookie adds the session cookie to every request.
func withCookie(h http.Handler, c *http.Cookie) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie(c.Name); err != nil {
			r.AddCookie(c)
		}
		h.ServeHTTP(w, r)
	})
}

var gif1x1 = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

// withWait delays the page load event by two seconds: Firefox takes the screenshot on that event,
// while the page fetches its data after parsing — without the delay the screenshot would be empty.
func withWait(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__wait":
			time.Sleep(2 * time.Second)
			w.Header().Set("Content-Type", "image/gif")
			w.Write(gif1x1)
		case "/":
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			for k, v := range rec.Header() {
				if k != "Content-Length" {
					w.Header()[k] = v
				}
			}
			w.WriteHeader(rec.Code)
			io.WriteString(w, strings.Replace(rec.Body.String(), "</body>", `<img src="/__wait" alt="" hidden></body>`, 1))
		default:
			h.ServeHTTP(w, r)
		}
	})
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8091", "address to serve on")
	rulesPath := flag.String("rules", "rules/rules.conf", "rules file for the demo")
	router := flag.String("router", "", "address of the real page, e.g. http://192.168.1.1:8090")
	passFile := flag.String("pass", "backup/.router-pass", "file with the router administrator password")
	off := flag.Bool("off", false, "demo: start with trassa turned off")
	delay := flag.Duration("delay", 0, "demo: how long the daemon state and answers take, like a busy router")
	flag.Parse()

	var h http.Handler
	if *router == "" {
		inner, err := demo(*rulesPath, *off, *delay)
		if err != nil {
			log.Fatal(err)
		}
		local := func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			inner.ServeHTTP(rec, r)
			return rec.Result(), nil
		}
		c, err := signIn(local, "", "demo")
		if err != nil {
			log.Fatal(err)
		}
		h = withCookie(inner, c)
	} else {
		target, err := url.Parse(*router)
		if err != nil {
			log.Fatal(err)
		}
		pass, err := os.ReadFile(*passFile)
		if err != nil {
			log.Fatal(err)
		}
		c, err := signIn(http.DefaultClient.Do, *router, strings.TrimSpace(string(pass)))
		if err != nil {
			log.Fatal(err)
		}
		proxy := httputil.NewSingleHostReverseProxy(target)
		director := proxy.Director
		proxy.Director = func(r *http.Request) { director(r); r.Host = target.Host }
		h = withCookie(proxy, c)
	}
	log.Printf("page: http://%s/", *listen)
	// Only this address: the -router mode carries a live session to the real router, and a page
	// that rebinds its own name to 127.0.0.1 must not reach it.
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != *listen {
			http.Error(w, "open http://"+*listen+"/", http.StatusMisdirectedRequest)
			return
		}
		withWait(h).ServeHTTP(w, r)
	})
	log.Fatal(http.ListenAndServe(*listen, guarded))
}
