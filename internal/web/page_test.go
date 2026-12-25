package web

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

func node(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("node")
	if err != nil {
		// CI must run them: there a skip would go unnoticed for good.
		if os.Getenv("CI") != "" {
			t.Fatal("no node in CI: the page script checks cannot run")
		}
		t.Skip("no node: page script checks skipped")
	}
	return p
}

// The JavaScript hashes must match Go, or the page cannot sign in with any password.
func TestHashScript(t *testing.T) {
	src, err := staticFiles.ReadFile("static/hash.js")
	if err != nil {
		t.Fatal(err)
	}
	inputs := []string{"", "a", "abc", "message digest", "admin:Netcraze Giga:пароль",
		strings.Repeat("x", 55), strings.Repeat("x", 56), strings.Repeat("x", 63), strings.Repeat("x", 64),
		strings.Repeat("x", 65), strings.Repeat("я", 1000)}
	in, _ := json.Marshal(inputs)
	script := string(src) + `
const inputs = JSON.parse(process.argv[1]);
const out = inputs.map(s => [TrassaHash.md5hex(s), TrassaHash.sha256hex(s)]);
out.push([TrassaHash.response("admin", "пароль", "Netcraze Giga", "ABCDEF"), ""]);
process.stdout.write(JSON.stringify(out));`
	b, err := exec.Command(node(t), "-e", script, string(in)).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got [][2]string
	if err := json.Unmarshal(b, &got); err != nil || len(got) != len(inputs)+1 {
		t.Fatalf("%s: %v", b, err)
	}
	for i, s := range inputs {
		m, h := md5.Sum([]byte(s)), sha256.Sum256([]byte(s))
		if got[i][0] != hex.EncodeToString(m[:]) || got[i][1] != hex.EncodeToString(h[:]) {
			t.Errorf("%.20q: md5 %s, sha256 %s", s, got[i][0], got[i][1])
		}
	}
	if want := answer("admin", "пароль", "Netcraze Giga", "ABCDEF"); got[len(inputs)][0] != want {
		t.Errorf("challenge response: %s, want %s", got[len(inputs)][0], want)
	}
}

// The x-ndw4 sign-in (KeeneticOS 5.2) needs Argon2id, SHA3-512 and HMAC-SHA3-512 in the page.
// testdata/ndw4.json holds reference values computed with hash-wasm 4.12.0, the library the router's
// own page uses, by the router page's own ndw4 steps; its SHA3, HMAC and BLAKE2b values also match
// Python's hashlib.
func TestNdw4Script(t *testing.T) {
	src, err := staticFiles.ReadFile("static/ndw4.js")
	if err != nil {
		t.Fatal(err)
	}
	vectors, err := filepath.Abs("testdata/ndw4.json")
	if err != nil {
		t.Fatal(err)
	}
	script := string(src) + `
const v = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
const N = TrassaNdw4, hex = b => Buffer.from(b).toString("hex"), unhex = s => new Uint8Array(Buffer.from(s, "hex"));
const bad = [];
const check = (what, got, want) => { if (got !== want) bad.push(what + ": " + got + ", want " + want); };
v.sha3.forEach((x, i) => check("sha3 " + i, hex(N.sha3(unhex(x.msg))), x.sum));
v.hmac.forEach((x, i) => check("hmac " + i, hex(N.hmac(unhex(x.key), unhex(x.msg))), x.mac));
v.blake2b.forEach((x, i) => check("blake2b " + i, hex(N.blake2b(unhex(x.msg), x.len)), x.sum));
v.argon2id.forEach((x, i) => check("argon2id " + i,
  hex(N.argon2id(new TextEncoder().encode(x.password), unhex(x.salt), x.iter, x.memcost)), x.tag));
v.ndw4.forEach((x, i) => {
  const k = N.keys(x.login, x.password, x.cnonce, { salt: x.salt, nonce: x.snonce, iter: x.iter, memcost: x.memcost });
  check("proof " + i, k.proof, x.proof);
  check("signature proof " + i, k.signatureProof(x.signature), x.signatureProof);
  // A signature made without this password: the router does not know it, or the password is wrong.
  check("foreign signature " + i, k.signatureProof(v.ndw4[1 - i].signature), null);
});
process.stdout.write(JSON.stringify({ checked: v.sha3.length + v.hmac.length + v.blake2b.length + v.argon2id.length + 3 * v.ndw4.length, bad }));`
	b, err := exec.Command(node(t), "-e", script, vectors).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got struct {
		Checked int
		Bad     []string
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	if got.Checked < 40 {
		t.Errorf("only %d reference values checked", got.Checked)
	}
	for _, s := range got.Bad {
		t.Error(s)
	}
}

func TestPageScriptsParse(t *testing.T) {
	n := node(t)
	for _, name := range []string{"app.js", "hash.js", "logic.js", "ndw4.js"} {
		src, err := staticFiles.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), name)
		os.WriteFile(p, src, 0o644)
		if out, err := exec.Command(n, "--check", p).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

// Everything the page references is embedded; there are no external resources, innerHTML or inline styles.
func TestPageIsSelfContained(t *testing.T) {
	page, err := staticFiles.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	refs := regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(string(page), -1)
	if len(refs) < 3 {
		t.Fatalf("references to page files: %d", len(refs))
	}
	for _, ref := range refs {
		if strings.Contains(ref[1], "//") {
			t.Errorf("external resource: %s", ref[1])
			continue
		}
		if _, err := staticFiles.ReadFile("static/" + ref[1]); err != nil {
			t.Errorf("missing file %s", ref[1])
		}
	}
	for _, name := range []string{"index.html", "app.js"} {
		b, _ := staticFiles.ReadFile("static/" + name)
		for _, bad := range []string{"innerHTML", "style=", "<style", "onclick"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s: %s", name, bad)
			}
		}
	}
}

// The sign-in form goes through ndw4.js, which needs hash.js for x-ndw2: both load before app.js.
func TestPageSignsInWithNdw4(t *testing.T) {
	page, _ := staticFiles.ReadFile("static/index.html")
	order := regexp.MustCompile(`<script src="([^"]+)"`).FindAllStringSubmatch(string(page), -1)
	at := map[string]int{}
	for i, m := range order {
		at[m[1]] = i + 1
	}
	if at["hash.js"] == 0 || at["ndw4.js"] == 0 || at["hash.js"] > at["app.js"] || at["ndw4.js"] > at["app.js"] {
		t.Errorf("scripts in index.html: %v", order)
	}
	app, _ := staticFiles.ReadFile("static/app.js")
	if !strings.Contains(string(app), "TrassaNdw4.signIn(api, ") {
		t.Error("app.js does not sign in through TrassaNdw4.signIn")
	}
}

// Signing in again (session expired, page reloaded) must not wipe an unsaved edit.
func TestLogicAdoptKeepsUnsavedEdit(t *testing.T) {
	src, err := staticFiles.ReadFile("static/logic.js")
	if err != nil {
		t.Fatal(err)
	}
	type tc struct{ Editor, Saved, Server, WantEditor, WantSaved, Note string }
	cases := []tc{
		{"", "", "A", "A", "A", ""},                                        // first load
		{"A", "A", "B", "B", "B", ""},                                      // no edit: take the router text
		{"A+edit", "A", "A", "A+edit", "A", "kept in the editor"},          // the edit is intact
		{"A+edit", "A", "B", "A+edit", "B", "changed while you were away"}, // the edit is intact, the router text changed
		{"B", "A", "B", "B", "B", ""},                                      // what was typed matches the router text
	}
	in, _ := json.Marshal(cases)
	script := string(src) + `
const cases = JSON.parse(process.argv[1]);
process.stdout.write(JSON.stringify(cases.map(c => TrassaLogic.adopt(c.Editor, c.Saved, c.Server))));`
	b, err := exec.Command(node(t), "-e", script, string(in)).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got []struct{ Editor, Saved, Note string }
	if err := json.Unmarshal(b, &got); err != nil || len(got) != len(cases) {
		t.Fatalf("%s: %v", b, err)
	}
	for i, c := range cases {
		g := got[i]
		if g.Editor != c.WantEditor || g.Saved != c.WantSaved || (c.Note == "") != (g.Note == "") || !strings.Contains(g.Note, c.Note) {
			t.Errorf("%+v: got %+v", c, g)
		}
	}
}

// The page's "add a rule" window and its filter: the parts that need no page.
func TestLogicRulesAndFilter(t *testing.T) {
	src, err := staticFiles.ReadFile("static/logic.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(src) + `
const L = TrassaLogic, out = {};
out.parents = [
  L.parents("rr3---sn-4g5e.googlevideo.com"), L.parents("www.youtube.com"), L.parents("youtube.com"),
  L.parents("news.bbc.co.uk"), L.parents("a.b.example.com.tr"), L.parents("сайт.рф"),
];
out.lines = [
  L.ruleLine({name: "googlevideo.com", exit: "vpn"}),
  L.ruleLine({name: "t.me", exit: "vpn", strict: true, scope: "only", list: "tv"}),
  L.ruleLine({name: "x.example", exit: "direct", strict: true, scope: "except", list: "office"}),
  L.ruleLine({name: "ads.example", exit: "none", strict: true}),
];
out.appended = [L.appendRule("", "a -> vpn"), L.appendRule("x\n", "a -> vpn"), L.appendRule("x", "a -> vpn"), L.appendRule("x\n\n\n", "a -> vpn")];
const rows = [
  {name: "www.youtube.com", client: "192.168.1.94", device: "Desktop"},
  {name: "t.me", client: "192.168.1.61", device: "Pixel"},
  {name: "i.ytimg.com", client: "192.168.1.94"},
];
out.filtered = [
  L.filter(rows, "", "").length, L.filter(rows, "YouTube", "").length, L.filter(rows, "y", "192.168.1.94").length,
  L.filter(rows, "", "192.168.1.61").length, L.filter(rows, "t.me", "192.168.1.94").length,
];
process.stdout.write(JSON.stringify(out));`
	b, err := exec.Command(node(t), "-e", script).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got struct {
		Parents  [][]string
		Lines    []string
		Appended []string
		Filtered []int
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	wantParents := `[[googlevideo.com] [youtube.com] [] [bbc.co.uk] [b.example.com.tr example.com.tr] []]`
	if fmt.Sprint(got.Parents) != wantParents {
		t.Errorf("parents %v\nwant    %s", got.Parents, wantParents)
	}
	wantLines := []string{"googlevideo.com -> vpn", "t.me -> vpn strict for tv", "x.example -> direct for !office", "ads.example -> none"}
	if fmt.Sprint(got.Lines) != fmt.Sprint(wantLines) {
		t.Errorf("lines %q, want %q", got.Lines, wantLines)
	}
	wantAppended := []string{"a -> vpn\n", "x\na -> vpn\n", "x\na -> vpn\n", "x\na -> vpn\n"}
	if fmt.Sprint(got.Appended) != fmt.Sprint(wantAppended) {
		t.Errorf("appended %q, want %q", got.Appended, wantAppended)
	}
	if fmt.Sprint(got.Filtered) != "[3 1 2 1 0]" {
		t.Errorf("filtered %v", got.Filtered)
	}
}

// Review of the answers panel: merging responses that overlap, come late or come from a restarted
// daemon; parents that stop at shared suffixes; a filter typed in Cyrillic.
func TestLogicMergeAnswersAndMore(t *testing.T) {
	src, err := staticFiles.ReadFile("static/logic.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(src) + `
const L = TrassaLogic, out = {};
const a = (seq) => ({seq: seq, name: "n" + seq + ".example"});
const seqs = (r) => r.answers.map(x => x.seq).join(",") + " last " + r.last + (r.reset ? " reset" : "");
let r = L.mergeAnswers([], {epoch: 1, last: 3, full: true, answers: [a(3), a(2), a(1)]}, {epoch: 0, last: 0}, 500);
out.full = seqs(r);
r = L.mergeAnswers(r.answers, {epoch: 1, last: 5, full: false, answers: [a(5), a(4)]}, {epoch: 1, last: 3}, 500);
out.newer = seqs(r);
// The same answers again, from a request that overlapped: nothing doubles.
out.again = seqs(L.mergeAnswers(r.answers, {epoch: 1, last: 5, full: false, answers: [a(5), a(4)]}, {epoch: 1, last: 5}, 500));
// A late response for an older request: the page's number does not go back.
out.late = seqs(L.mergeAnswers(r.answers, {epoch: 1, last: 4, full: false, answers: [a(4)]}, {epoch: 1, last: 5}, 500));
// Another daemon (restarted): ask for the whole list again.
out.restart = seqs(L.mergeAnswers(r.answers, {epoch: 2, last: 7, full: false, answers: [a(7)]}, {epoch: 1, last: 5}, 500));
out.cap = L.mergeAnswers([a(2), a(1)], {epoch: 1, last: 4, full: false, answers: [a(4), a(3)]}, {epoch: 1, last: 2}, 3).answers.length;
out.parents = [L.parents("user.github.io"), L.parents("a.user.github.io"), L.parents("shop.msk.ru"), L.parents("www.shop.msk.ru")];
out.cyrillic = L.filter([{name: "xn--80aswg.xn--p1ai", client: "1"}, {name: "example.com", client: "1"}], "сайт", "").length;
process.stdout.write(JSON.stringify(out));`
	b, err := exec.Command(node(t), "-e", script).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	want := map[string]string{
		"full": "3,2,1 last 3", "newer": "5,4,3,2,1 last 5", "again": "5,4,3,2,1 last 5", "late": "5,4,3,2,1 last 5",
		"restart": "5,4,3,2,1 last 0 reset", "cap": "3", "parents": "[[] [user.github.io] [] [shop.msk.ru]]", "cyrillic": "1",
	}
	for k, w := range want {
		if g := fmt.Sprint(got[k]); g != w {
			t.Errorf("%s: %s, want %s", k, g, w)
		}
	}
}

// The device filter names a device by its name, else by its address; two devices of one name
// get their addresses too, so they can be told apart.
func TestLogicDeviceOptions(t *testing.T) {
	src, err := staticFiles.ReadFile("static/logic.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(src) + `
var a = [{device: "iPhone", client: "192.168.1.61"}, {client: "192.168.1.70"}, {device: "Desktop", client: "192.168.1.94"},
  {device: "iPhone", client: "192.168.1.62"}, {device: "Desktop", client: "192.168.1.94"}];
process.stdout.write(JSON.stringify(TrassaLogic.deviceOptions(a)));`
	b, err := exec.Command(node(t), "-e", script).Output()
	want := `[{"value":"192.168.1.70","label":"192.168.1.70"},{"value":"192.168.1.94","label":"Desktop"},` +
		`{"value":"192.168.1.61","label":"iPhone · 192.168.1.61"},{"value":"192.168.1.62","label":"iPhone · 192.168.1.62"}]`
	if err != nil || string(b) != want {
		t.Errorf("%s, %v", b, err)
	}
}

// The device filter names a device by its name, else by its address.
func TestLogicDeviceLabel(t *testing.T) {
	src, err := staticFiles.ReadFile("static/logic.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(src) + `
process.stdout.write(JSON.stringify([TrassaLogic.deviceLabel({device: "Desktop", client: "192.168.1.94"}), TrassaLogic.deviceLabel({client: "192.168.1.61"})]));`
	b, err := exec.Command(node(t), "-e", script).Output()
	if err != nil || string(b) != `["Desktop","192.168.1.61"]` {
		t.Errorf("%s, %v", b, err)
	}
}

// The page signs in through trassa to a router that knows the reference account (testdata/ndw4.json):
// ndw4.js's own steps, the trassa server and RouterAuth, end to end. The browser's nonce is fixed so
// that the exchange matches the reference values.
func TestNdw4SignInFromPage(t *testing.T) {
	n := node(t)
	b, err := os.ReadFile("testdata/ndw4.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Ndw4 []struct {
			Login, Password, Cnonce, Salt, Snonce string
			Iter, Memcost                         int
			Proof, Signature, SignatureProof      string
		}
	}
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	v := vectors.Ndw4[0]
	if v.Login != "admin" || v.Password != "secret" {
		t.Fatalf("reference account %q / %q, the fake router knows admin / secret", v.Login, v.Password)
	}
	var scripts string
	for _, name := range []string{"hash.js", "ndw4.js"} {
		src, err := staticFiles.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		scripts += string(src) + "\n"
	}
	script := scripts + `
const [base, nonce, ...passwords] = process.argv.slice(1);
async function api(method, path, body) {
  const opt = { method, headers: { "X-Trassa": "1" } };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(base + path, opt);
  let data = null;
  try { data = await r.json(); } catch (e) { data = null; }
  if (!r.ok) { const err = new Error((data && data.error) || "error " + r.status); err.status = r.status; throw err; }
  return data;
}
const random = n => new Uint8Array(Buffer.from(nonce, "base64"));
(async () => {
  const out = [];
  for (const p of passwords) {
    try { await TrassaNdw4.signIn(api, "admin", p, random); out.push("signed in"); }
    catch (e) { out.push(e.status + ": " + e.message); }
  }
  process.stdout.write(JSON.stringify(out));
})();`

	fr := newFakeRouter()
	fr.offersNdw4 = true
	fr.ndw4["admin"] = &ndw4Account{Salt: v.Salt, Nonce: v.Snonce, Iter: v.Iter, Memcost: v.Memcost,
		Proof: v.Proof, Signature: v.Signature, SignatureProof: v.SignatureProof}
	router := httptest.NewServer(fr)
	defer router.Close()

	// run signs in with each password in turn through a fresh trassa page; it returns the outcomes and the page log.
	run := func(passwords ...string) ([]string, string) {
		t.Helper()
		e := newEnv(t)
		var log strings.Builder
		var mu sync.Mutex
		e.srv.Auth = RouterAuth{Base: router.URL}
		e.srv.Logf = func(format string, args ...any) {
			mu.Lock()
			defer mu.Unlock()
			fmt.Fprintf(&log, format+"\n", args...)
		}
		page := httptest.NewServer(e.srv.Handler())
		defer page.Close()
		out, err := exec.Command(n, append([]string{"-e", script, page.URL, v.Cnonce}, passwords...)...).Output()
		if err != nil {
			t.Fatalf("node: %v", err)
		}
		var got []string
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		mu.Lock()
		defer mu.Unlock()
		return got, log.String()
	}
	want := []string{"signed in", "401: wrong login or password"}

	got, log := run("secret", "wrong")
	if !slices.Equal(got, want) {
		t.Errorf("x-ndw4 account: %q, want %q", got, want)
	}
	if !strings.Contains(log, `page sign-in: 127.0.0.1, login "admin" (x-ndw4)`) || !strings.Contains(log, `failed page sign-in: 127.0.0.1, login "admin" (x-ndw4)`) {
		t.Errorf("x-ndw4 account, page log:\n%s", log)
	}

	// The same login with a password kept the older way: the page signs in with x-ndw2.
	fr.mu.Lock()
	delete(fr.ndw4, "admin")
	fr.mu.Unlock()
	got, log = run("secret", "wrong")
	if !slices.Equal(got, want) {
		t.Errorf("x-ndw2 account: %q, want %q", got, want)
	}
	if strings.Contains(log, "x-ndw4") || !strings.Contains(log, `page sign-in: 127.0.0.1, login "admin"`) {
		t.Errorf("x-ndw2 account, page log:\n%s", log)
	}

	// Firmware before 5.2 offers no x-ndw4.
	fr.mu.Lock()
	fr.offersNdw4 = false
	fr.mu.Unlock()
	if got, _ := run("secret", "wrong"); !slices.Equal(got, want) {
		t.Errorf("firmware without x-ndw4: %q, want %q", got, want)
	}
	waitFor(t, func() bool { return fr.open() == 0 }, "firmware sessions left open")
}
