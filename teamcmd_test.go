package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/local-athena/internal/engine"
	"github.com/pcmerc/local-athena/internal/server"
	"github.com/pcmerc/local-athena/internal/team"
)

func TestTeamCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "team")
	run := func(args ...string) (string, error) {
		var b bytes.Buffer
		err := runTeam(append(args, "--team-dir", dir), &b)
		return b.String(), err
	}
	out, err := run("add", "Ann Lee", "--can", "sql,notes")
	if err != nil {
		t.Fatal(err)
	}
	tok := regexp.MustCompile(`#token=([A-Za-z0-9_-]{43})`).FindStringSubmatch(out)
	if tok == nil || !strings.Contains(out, "THIS-COMPUTER") || !strings.Contains(out, "run their own SQL and add timeline notes") {
		t.Fatalf("add:\n%s", out)
	}
	store, err := team.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := store.Lookup(tok[1]); !ok || p.Name != "Ann Lee" {
		t.Fatalf("the printed link does not work: %+v", p)
	}
	// Once local-athena has served the team address, links use it.
	if err := store.SaveAddress("https://10.1.2.3:8643/"); err != nil {
		t.Fatal(err)
	}
	if out, err = run("add", "bob"); err != nil || !strings.Contains(out, "https://10.1.2.3:8643/#token=") || !strings.Contains(out, "save queries for everyone and look up or report an address (whois, AbuseIPDB).") {
		t.Fatalf("add bob: %v\n%s", err, out)
	}
	if _, err := run("add", "BOB"); err == nil || !strings.Contains(err.Error(), "team link") {
		t.Errorf("add twice: %v", err)
	}
	if out, err = run("rights", "bob", "--can", "view"); err != nil || !strings.Contains(out, "(and nothing more)") {
		t.Errorf("rights: %v %s", err, out)
	}
	if out, err = run("link", "Ann Lee"); err != nil || !strings.Contains(out, "old one no longer works") {
		t.Errorf("link: %v %s", err, out)
	}
	if _, ok := store.Lookup(tok[1]); ok {
		t.Error("the old link still works")
	}
	if out, err = run("revoke", "bob"); err != nil || !strings.Contains(out, "Revoked bob") {
		t.Errorf("revoke: %v %s", err, out)
	}
	log, _ := team.OpenLog(dir, nil)
	log.Write(team.Entry{Time: time.Now().Add(-5 * time.Minute), Who: "Ann Lee", IP: "10.0.0.2", Method: "POST", Path: "/api/query\x1b[2J", Status: 200, SQL: "SELECT 1\n-- \x1b]0;x\x07"})
	log.Close()
	out, err = run("list")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.Contains(lines[1], "Ann Lee") || !strings.Contains(lines[1], "sql,notes") || !strings.Contains(lines[1], "5 min ago") ||
		!strings.Contains(lines[2], "revoked") || !strings.Contains(lines[2], "never") {
		t.Errorf("list:\n%s", out)
	}
	out, err = run("log", "--who", "ann lee")
	if err != nil || strings.ContainsAny(out, "\x1b\x07") || !strings.Contains(out, "SELECT 1") {
		t.Errorf("log: %v %q", err, out)
	}
	for _, args := range [][]string{{}, {"add"}, {"add", "a", "b"}, {"list", "x"}, {"rights", "bob"}, {"revoke", "bob", "--can", "sql"}, {"promote", "bob"}, {"add", "x", "--can", "root"}, {"link", "nobody"}} {
		if _, err := run(args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

func TestCheckTeam(t *testing.T) {
	for _, c := range []struct {
		c  cli
		ok bool
	}{
		{cli{}, true},
		{cli{teamAddr: ":8643"}, true},
		{cli{teamAddr: ":8643", teamCert: "c.pem", teamKey: "k.pem"}, true},
		{cli{teamAddr: ":8643", teamCert: "c.pem"}, false},
		{cli{teamCert: "c.pem", teamKey: "k.pem"}, false},
		{cli{teamAddr: ":8643", repl: true}, false},
		{cli{teamAddr: ":8643", execute: "SELECT 1"}, false},
		{cli{teamAddr: ":8643", check: true}, false},
		{cli{teamAddr: ":8643", teamURL: "https://athena.example.com:8643/"}, true},
		{cli{teamAddr: ":8643", teamURL: "https://192.168.1.20"}, true},
		{cli{teamAddr: ":8643", teamURL: "https://[fd00::1]:8643"}, true},
		{cli{teamURL: "https://athena.example.com:8643/"}, false},
		{cli{teamAddr: ":8643", teamURL: "athena.example.com:8643"}, false},
		{cli{teamAddr: ":8643", teamURL: "http://athena.example.com:8643/"}, false},
		{cli{teamAddr: ":8643", teamURL: "https://athena.example.com/logs"}, false},
		{cli{teamAddr: ":8643", teamURL: "https://athena.example.com/#token=x"}, false},
		{cli{teamAddr: ":8643", teamURL: "https://a|b.example.com/"}, false},
	} {
		if err := checkTeam(c.c); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.c, err)
		}
	}
}

// In a container, the environment says where teammates reach the team
// address, before the first run too.
func TestTeamCommandAddress(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "team")
	t.Setenv("LOCAL_ATHENA_TEAM_DIR", dir)
	t.Setenv("LOCAL_ATHENA_TEAM_URL", "https://athena.example.com:8643")
	var b bytes.Buffer
	if err := runTeam([]string{"add", "alice"}, &b); err != nil || !strings.Contains(b.String(), "\n  https://athena.example.com:8643/#token=") || strings.Contains(b.String(), "last served") {
		t.Fatalf("add: %v\n%s", err, b.String())
	}
	store, err := team.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAddress("https://172.18.0.2:8643/"); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if err := runTeam([]string{"link", "alice"}, &b); err != nil || !strings.Contains(b.String(), "\n  https://athena.example.com:8643/#token=") {
		t.Fatalf("link: %v\n%s", err, b.String())
	}
}

// A container's name and address are new with each one: its certificate
// must not be.
func TestContainerCertificate(t *testing.T) {
	c := cli{teamAddr: ":8643", teamURL: "https://athena.example.com:8643/", teamDir: filepath.Join(t.TempDir(), "team")}
	start := func(inContainer bool) *team.Cert {
		t.Helper()
		srv := server.New(nil)
		srv.AllowedHosts = []string{"athena.example.com"}
		ts, err := startTeam(c, srv, nil, nil, inContainer)
		if err != nil {
			t.Fatal(err)
		}
		defer ts.close()
		return ts.cert
	}
	first := start(true)
	if want := []string{"athena.example.com", "localhost", "127.0.0.1", "::1"}; !first.Made || !slices.Equal(first.Names, want) {
		t.Errorf("made %v, for %v, want %v", first.Made, first.Names, want)
	}
	if again := start(true); again.Made || again.Fingerprint != first.Fingerprint {
		t.Error("the next container has another certificate")
	}
	if own := start(false); len(own.Names) <= len(first.Names) {
		t.Errorf("this computer's: %v", own.Names)
	}
}

func TestOutsideSources(t *testing.T) {
	logs := t.TempDir()
	srcs := []engine.Source{{Path: logs}}
	for _, inside := range []string{logs, filepath.Join(logs, "team"), filepath.Join(logs, "a", "b")} {
		if err := outsideSources(inside, srcs); err == nil {
			t.Errorf("%s: allowed", inside)
		}
	}
	for _, outside := range []string{t.TempDir(), logs + "-team", filepath.Dir(logs)} {
		if err := outsideSources(outside, srcs); err != nil {
			t.Errorf("%s: %v", outside, err)
		}
	}
	// Through a link to the folder.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(logs, link); err == nil {
		if err := outsideSources(filepath.Join(link, "team"), srcs); err == nil {
			t.Error("a path through a link into the logs was allowed")
		}
	}
}

func TestTeamCommandSignIn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "team")
	run := func(args ...string) (string, error) {
		var b bytes.Buffer
		err := runTeam(append(args, "--team-dir", dir), &b)
		return b.String(), err
	}
	out, err := run("add", "dave", "--email", "Dave@Example.com", "--can", "sql")
	if err != nil || strings.Contains(out, "#token=") || !strings.Contains(out, "sign in at the team address") || !strings.Contains(out, "as dave@example.com") {
		t.Fatalf("add with --email: %v\n%s", err, out)
	}
	if _, err := run("add", "dave2", "--email", "dave@example.com"); err == nil || !strings.Contains(err.Error(), "dave@example.com") {
		t.Errorf("the same address twice: %v", err)
	}
	if _, err := run("add", "x", "--email", "not an address"); err == nil {
		t.Error("a bad address was taken")
	}
	if _, err := run("link", "dave"); err == nil || !strings.Contains(err.Error(), "team email") {
		t.Errorf("a link for someone who signs in: %v", err)
	}
	if out, err = run("email", "dave", "none"); err != nil || !strings.Contains(out, "#token=") || !strings.Contains(out, "no longer signs in") {
		t.Errorf("email none: %v\n%s", err, out)
	}
	if out, err = run("email", "dave", "dave@example.org"); err != nil || !strings.Contains(out, "now signs in as dave@example.org") {
		t.Errorf("email: %v\n%s", err, out)
	}
	if _, err = run("add", "ann"); err != nil {
		t.Fatal(err)
	}
	out, err = run("list")
	if err != nil || !strings.Contains(out, "signs in as dave@example.org (not yet)") || !strings.Contains(out, "LINK OR SIGN-IN") {
		t.Errorf("list:\n%s", out)
	}
	if out, err = run("revoke", "dave"); err != nil || !strings.Contains(out, "can no longer sign in as dave@example.org") {
		t.Errorf("revoke: %v\n%s", err, out)
	}
	for _, args := range [][]string{{"email", "ann"}, {"email", "ann", ""}, {"link", "ann", "--email", "a@example.com"}, {"email", "nobody", "n@example.com"}, {"email", "dave", "d@example.com"}} {
		if _, err := run(args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

func TestCheckTeamSSO(t *testing.T) {
	sso := func(c cli) cli {
		c.ssoIssuer, c.ssoClientID = "https://idp.example.com", "id"
		return c
	}
	for _, c := range []struct {
		c  cli
		ok bool
	}{
		{sso(cli{teamAddr: ":8643"}), true},
		{sso(cli{teamAddr: ":8643", ssoURL: "https://athena.example.com:8643/"}), true},
		{sso(cli{}), false},                   // no --team
		{sso(cli{execute: "SELECT 1"}), true}, // set in the environment for the web UI runs
		{cli{teamAddr: ":8643", ssoIssuer: "https://idp.example.com"}, false},
		{cli{teamAddr: ":8643", ssoClientID: "id"}, false},
		{sso(cli{teamAddr: ":8643", ssoURL: "http://athena.example.com:8643/"}), false},
		{sso(cli{teamAddr: ":8643", ssoURL: "https://athena.example.com/?x=1"}), false},
		{sso(cli{teamAddr: ":8643", ssoURL: "https://u:p@athena.example.com/"}), false},
		{sso(cli{teamAddr: ":8643", ssoClaim: "email verified"}), false},
		{sso(cli{teamAddr: ":8643", ssoClaim: "xms_edov"}), true},
	} {
		if err := checkTeam(c.c); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.c, err)
		}
	}
}

func TestSecretFrom(t *testing.T) {
	env := map[string]string{"CS": " s3cret \n"}
	getenv := func(k string) string { return env[k] }
	if v, err := secretFrom("--sso-client-secret", "env:CS", "client secret", getenv); err != nil || v != "s3cret" {
		t.Errorf("env: %q %v", v, err)
	}
	file := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(file, []byte("from-a-file\n"), 0o600)
	if v, err := secretFrom("--sso-client-secret", file, "client secret", getenv); err != nil || v != "from-a-file" {
		t.Errorf("file: %q %v", v, err)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	os.WriteFile(empty, nil, 0o600)
	// Errors never repeat what was given: it may be the secret itself.
	for _, spec := range []string{"env:NOPE", "env:1BAD", "the-secret-itself", empty} {
		_, err := secretFrom("--sso-client-secret", spec, "client secret", getenv)
		if err == nil || strings.Contains(err.Error(), "the-secret-itself") {
			t.Errorf("%s: %v", spec, err)
		}
	}
}
