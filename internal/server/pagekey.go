package server

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
)

// What the page keeps in the browser (its SQL tabs, the queries run, filters
// and what was looked up) can have anything of the logs in it. With
// --encrypt-cache the page encrypts all that before the browser stores it,
// and keeps it out of the address bar:
//
//   - the page itself says that it does (keepMark), as it must know before it
//     reads or stores anything, and before anyone signed in. Every answer
//     says so too (keepHeader), for a page that was opened before this was
//     so, by a run without a key: it loads again;
//   - the key comes from GET /api/page-key, which takes a link or a sign-in
//     as every request does. It is made of the cache's, one for the owner and
//     one for each teammate, and the page has it in memory only: without a
//     running local-athena and a link that it takes, nobody reads what a
//     browser has on disk;
//   - signing in loads the page again. The link that was opened then can't be
//     stored first, as there is no key yet, so it waits here, with the
//     sign-in, and not on disk or with the identity provider (POST
//     /sso/login).

// keepMark is how the page is told that what it keeps is encrypted.
const (
	keepMark   = ` data-keep="sealed"`
	keepHeader = "X-Local-Athena-Keep"
)

// marked is the page b, told that what it keeps is encrypted.
func marked(b []byte) []byte {
	return bytes.Replace(b, []byte(`<html lang="en"`), []byte(`<html lang="en"`+keepMark), 1)
}

// pageKey gives the caller's page its key.
func (s *Server) pageKey(r *http.Request) (any, error) {
	if s.PageKey == nil {
		return nil, &apiError{http.StatusNotFound, "what the page keeps isn't encrypted (--encrypt-cache is off)", "error"}
	}
	c := callerOf(r)
	if !c.Owner && c.Person.Name == "" { // "" is the owner's
		return nil, badRequest("who is asking isn't known")
	}
	k, err := s.PageKey(c.author())
	if err != nil {
		return nil, err
	}
	return map[string]string{"key": base64.StdEncoding.EncodeToString(k)}, nil
}

// backLink is a link within the page, as its address bar has them: a view,
// and more after it in the characters that a link has.
var backLink = regexp.MustCompile(`^#(dashboard|trace|client|reports?|sql)([=&][A-Za-z0-9._~!$&'()*+,;=:@/?%{}-]*)?$`)

// maxBack is the longest link that waits for a sign-in. It goes back in a
// header, which a proxy in between may cut off at 4 KiB.
const maxBack = 3000

// cleanBack is link, or "" if it isn't one within the page.
func cleanBack(link string) string {
	if len(link) > maxBack || !backLink.MatchString(link) || strings.Contains(link, "token=") {
		return ""
	}
	return link
}
