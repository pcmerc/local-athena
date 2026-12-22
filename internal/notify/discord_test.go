package notify

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseDiscord(t *testing.T) {
	for _, c := range []struct{ spec, label string }{
		{"https://discord.com/api/webhooks/123/XXXXsecretXXXX", "Discord (discord.com)"},
		{"https://Canary.Discord.com/api/webhooks/123/XXXXsecretXXXX", "Discord (Canary.Discord.com)"},
		{"discord:https://discordapp.com/api/v10/webhooks/123/XXXXsecretXXXX", "Discord (discordapp.com)"},
		{"discord:https://relay.example.com/api/webhooks/1/XXXXsecretXXXX", "Discord (relay.example.com)"},
	} {
		tg, err := Parse(c.spec, nil)
		if err != nil || tg.Kind != Discord || tg.Label != c.label {
			t.Errorf("%s: %+v %v", c.spec, tg, err)
		}
		if !tg.Kind.TakesDigest() {
			t.Errorf("%s: Discord takes the digest", c.spec)
		}
	}
	for _, spec := range []string{
		"https://discord.com/channels/1/2",
		"discord:https://example.com/hook/XXXXsecretXXXX",
		"discord:http://discord.com/api/webhooks/1/XXXXsecretXXXX",
	} {
		_, err := Parse(spec, nil)
		if err == nil {
			t.Errorf("%s: want an error", spec)
		} else if strings.Contains(err.Error(), "XXXXsecretXXXX") {
			t.Errorf("%s: the error shows the secret: %v", spec, err)
		}
	}
}

func TestDiscordText(t *testing.T) {
	evil := "/x/[click](https://evil.example/)**_a_ ~~b~~ ||c|| @everyone <@123> <#456>"
	digest := Message{State: "digest", Source: "./logs",
		Lines: []string{"Daily digest, Thu 18 Dec 09:00 to Fri 19 Dec 09:00 CET",
			"alb_logs: 1,234 requests · 5xx 0.3%", "  Most 5xx: `" + evil + "` 3", "- # > quote"}}
	got := discordText(digest)
	for _, want := range []string{
		"📊 **Daily digest, Thu 18 Dec 09:00 to Fri 19 Dec 09:00 CET**",
		"alb\\_logs: 1,234 requests · 5xx 0.3%",
		// What came from the logs is a code span, as it was: nothing in a
		// code span is read as Markdown.
		"• Most 5xx: `" + evil + "` 3",
		"\\- # > quote",
		"Logs: `./logs`",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("digest: no %q in\n%s", want, got)
		}
	}

	fire := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs",
		Text: "Alert 5xx>2%: 5xx 3.4%, over 2%, most on " + evil}
	got = discordText(fire)
	if !strings.HasPrefix(got, "🔴 **Alert 5xx>2% on alb\\_logs**\n") {
		t.Errorf("firing heading: %s", got)
	}
	// Outside a code span every character Markdown reads is escaped: no
	// link, no emphasis, no spoiler, no mention.
	want := `5xx 3.4%, over 2%, most on /x/\[click\](https://evil.example/)\*\*\_a\_ \~\~b\~\~ \|\|c\|\| \@everyone \<\@123> \<#456>`
	if !strings.Contains(got, want) {
		t.Errorf("firing:\n got %s\nwant %s", got, want)
	}

	if got := discordText(Message{State: "resolved", Rule: "5xx>2%", Table: "alb_logs", Value: "5xx 0.4%", Peak: "5xx 9%"}); !strings.HasPrefix(got, "🟢 **Resolved 5xx>2% on alb\\_logs**\nNow 5xx 0.4%; at worst 5xx 9%") {
		t.Errorf("resolved: %s", got)
	}
	if got := discordText(Message{State: "test"}); !strings.HasPrefix(got, "✅ **local") {
		t.Errorf("test: %s", got)
	}

	// A long digest is cut at a line's end, within Discord's 2000
	// characters, and says how much was left out.
	long := Message{State: "digest", Lines: []string{"Daily digest"}}
	for range 300 {
		long.Lines = append(long.Lines, "  Most 5xx: `"+strings.Repeat("/a_b", 30)+"` 3")
	}
	got = discordText(long)
	if n := utf8.RuneCountInString(got); n > discordMax || !strings.Contains(got, "more lines") {
		t.Errorf("long digest: %d characters, ends %q", n, got[max(0, len(got)-40):])
	}
	// A line longer than a message is cut before it is escaped, so its
	// code span is closed.
	one := discordText(Message{State: "firing", Rule: "r", Table: "t", Text: strings.Repeat("_", 5000)})
	if n := utf8.RuneCountInString(one); n > discordMax {
		t.Errorf("one long line: %d characters", n)
	}
	span := discordLine("x `" + strings.Repeat("a", 1000) + "` y")
	if strings.Count(span, "`")%2 != 0 {
		t.Errorf("cut code span left open: %s", span)
	}
}

func TestDiscord(t *testing.T) {
	h := &hook{}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	tg, err := Parse("discord:"+srv.URL+"/api/webhooks/1/"+secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := Message{State: "firing", Rule: "5xx>2%", Table: "alb_logs", Text: "Alert 5xx>2%: @everyone"}
	if err := New([]Target{tg}, Options{Client: client(srv)}).deliver(context.Background(), tg, m); err != nil {
		t.Fatal(err)
	}
	got := h.got()
	if len(got) != 1 {
		t.Fatalf("got %v", got)
	}
	b := got[0]
	am, _ := b["allowed_mentions"].(map[string]any)
	if p, ok := am["parse"].([]any); !ok || len(p) != 0 {
		t.Errorf("allowed_mentions: %v (mentions must ping no one)", b["allowed_mentions"])
	}
	if b["flags"] != float64(4) {
		t.Errorf("flags: %v (link previews must be off)", b["flags"])
	}
	if c, _ := b["content"].(string); !strings.Contains(c, `\@everyone`) || b["username"] != "local-athena" {
		t.Errorf("body: %v", b)
	}
	if p := h.paths[0]; p != "/api/webhooks/1/"+secret {
		t.Errorf("path %s", p)
	}
}
