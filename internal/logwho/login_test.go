package logwho

import (
	"regexp"
	"strings"
	"testing"
)

func TestLogin(t *testing.T) {
	may := regexp.MustCompile(MayFail)
	if may.MatchString("User: jane\tIP Address: 203.0.113.7\tpage 12 of 400 opened") {
		t.Error("MayFail has any line")
	}
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
	for _, c := range []struct{ want, line string }{
		{Failed, "Login failed for user jane from 203.0.113.7"},
		{Failed, "LoginFailed user=jane ip=203.0.113.7"},
		{Failed, "login_failed user=jane ip=203.0.113.7"},
		{Failed, "Failed login attempt for user jane (203.0.113.7)"},
		{Failed, "User: jane\tIP Address: 203.0.113.7\t" + ua + "\tLogin failed: wrong password"},
		{Failed, "Invalid password for user jane from 203.0.113.7"},
		{Failed, "Authentication failure: Bad credentials, user=jane"},
		{Failed, "Failed password for invalid user jane from 203.0.113.7 port 4000 ssh2"},
		{Failed, "Failed publickey for jane from 203.0.113.7 port 4000 ssh2"},
		{Failed, "Access denied for user 'jane'@'203.0.113.7' (using password: YES)"},
		{Failed, "user jane failed to log in"},
		{Failed, "User jane failed to sign in from 203.0.113.7"},
		{Failed, "Unsuccessful login, user: jane"},
		{Failed, "Sign-in rejected for user=jane"},
		{Failed, "Account locked out after 5 tries, user=jane"},
		{Failed, `{"event":"login","success":false,"user":"jane","ip":"203.0.113.7"}`},
		{Failed, `{"event":"login","outcome":"failure","user":"jane","ip":"203.0.113.7"}`},
		{Failed, `{"event":"UserLoginFailed","user":"jane"}`},
		{Failed, `{"msg":"authentication failed","username":"jane","failed_attempts":3}`},
		{Failed, `203.0.113.7 user=jane "POST /login HTTP/1.1" 401 12`},
		{Failed, `POST /api/login 401 user=jane`},
		{Failed, `{"path":"/login","status":403,"user":"jane"}`},
		{Failed, "Failed login for user jane (last successful login 2 days ago)"},
		{Failed, "login: no such user jane"},
		{Failed, "Login for user jane: password does not match"},

		{Worked, "User jane logged in from 203.0.113.7"},
		{Worked, "user jane has successfully logged in"},
		{Worked, "Login successful for user jane"},
		{Worked, "Login succeeded, user=jane"},
		{Worked, "Accepted password for jane from 203.0.113.7 port 4000 ssh2"},
		{Worked, "Accepted publickey for jane from 203.0.113.7 port 4000 ssh2"},
		{Worked, "jane signed in"},
		{Worked, `{"event":"login","success":true,"user":"jane"}`},
		{Worked, `{"event":"login","outcome":"success","user":"jane","failures":0}`},
		{Worked, `{"event":"login","user":"jane","failed":false,"status":"success"}`},
		{Worked, "User jane logged in, 3 failed logins since the last time"},
		{Worked, "authenticated user=jane with 0 failed attempts"},
		{Worked, "Login OK user=jane"},

		{Active, "2026-12-10T10:00:00.000Z\t5608:34\t\tUser:jane\tIP Address: 203.0.113.7\t" + ua},
		{Active, "User: jane opened report 12"},
		{Active, "Login: user=jane ip=203.0.113.7"},
		{Active, `{"user":"jane","action":"view","ms":12}`},
		{Active, "Dialog in page opened, user=jane"},

		// Nobody, or nothing to go by.
		{"", "opened report 12"},
		{"", "Login attempt for user jane"},
		{"", "Login request, user=jane"},
		{"", "login page shown to user=jane"},
		{"", "User jane is not logged in"},
		{"", "user=jane must be logged in to see this"},
		{"", "Failed to save report 12, user=jane"},
		{"", "Permission denied: user=jane"},
		{"", "User jane logged out"},
		{"", "user=jane session closed"},
		{"", "Rate limit exceeded for user=jane"},
		{"", "blocked user=jane"},
		{"", "Authentication failed: token expired, user=jane"},
		{"", "Login failed for user=jane: connection refused"},
		{"", "Password reset failed for user=jane"},
		{"", "user not found: user=jane"},
		{"", ""},
	} {
		if got := Login(c.line); got != c.want {
			t.Errorf("Login(%q) = %q, want %q", c.line, got, c.want)
		}
		if c.want == Failed && !may.MatchString(c.line) {
			t.Errorf("MayFail leaves out %q", c.line)
		}
	}
	// A dump of something large is read at its start, and quickly.
	if got := Login("Login failed for user jane" + strings.Repeat(" x", 1<<20)); got != Failed {
		t.Errorf("a long line is %q", got)
	}
}

func TestSeen(t *testing.T) {
	for line, want := range map[string]string{
		"Login failed for user jane from 203.0.113.7":     "failed|203.0.113.7|jane",
		"Login failed from 203.0.113.7":                   "failed|203.0.113.7|",
		"Login failed for user jane":                      "failed||jane",
		"Login failed":                                    "",
		"User: jane  IP Address: 203.0.113.7":             "active|203.0.113.7|jane",
		"opened report 12 for 203.0.113.7":                "",
		"Login failed for user {hidden} from 203.0.113.7": "failed|203.0.113.7|{hidden}",
	} {
		if got := strings.ReplaceAll(Seen(line), "\x1f", "|"); got != want {
			t.Errorf("Seen(%q) = %q, want %q", line, got, want)
		}
	}
}

func BenchmarkSeen(b *testing.B) {
	for _, c := range []struct{ name, line string }{
		{"user", "2026-12-10T10:00:00.000Z\t5608:34\t\tUser:jane.roe\tIP Address: 203.0.113.7\tMozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"},
		{"other", "2026-12-10T10:00:00.000Z [INFO] loaded 12 rows from the orders table in 31 ms, cache hit ratio 0.98, pool 4/16"},
		{"failed", "2026-12-10T10:00:00.000Z WARN Login failed for user jane.roe from 203.0.113.7: wrong password"},
	} {
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				Seen(c.line)
			}
		})
	}
}
