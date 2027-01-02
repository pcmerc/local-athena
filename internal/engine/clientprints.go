package engine

import (
	"context"
	"fmt"
	"time"
)

// An address's TLS fingerprints, for its page: how AWS WAF, or Cloudflare, saw
// it open its connections, and who else does so alike. For a bot that changes address,
// those are its other addresses; for a person, everyone who has the same
// browser, so then none are named.

const (
	clientPrints    = 3  // fingerprints of an address shown
	clientSharers   = 25 // other addresses listed, or all there may be for one that doesn't look like a bot
	clientPrintDay  = 24 * time.Hour
	clientPrintDays = 8 * clientPrintDay // of logs looked in at most
)

// ClientPrint is one of an address's fingerprints and who has it, between
// From and To, in Table.
type ClientPrint struct {
	Table       string `json:"table"`
	From        string `json:"from"`
	To          string `json:"to"`
	Fingerprint string `json:"fingerprint"`
	// Rows are the address's own requests with it.
	Rows int64 `json:"rows"`
	// LooksLike is what the dashboard's TLS fingerprints panel says of it: ""
	// when it isn't like a bot's.
	LooksLike string `json:"looks_like"`
	// Everybody's with it, the address's own among them.
	Addresses int64 `json:"addresses"`
	Requests  int64 `json:"requests"`
	Stopped   int64 `json:"turned_away"`
	Let       int64 `json:"let_through"`
	// Others are the other addresses, the most let through first, without
	// the known-good ones: nil when so many have it that it says nothing.
	Others []ClientSharer `json:"others"`
	// More are those Others has no room for.
	More int64 `json:"more"`
}

// ClientSharer is another address with the same fingerprint.
type ClientSharer struct {
	Client   string `json:"client"`
	Requests int64  `json:"requests"`
	Stopped  int64  `json:"turned_away"`
	Let      int64  `json:"let_through"`
	Last     string `json:"last"`
	Country  string `json:"country,omitempty"`
	Cloud    string `json:"cloud,omitempty"`
	Bad      string `json:"bad,omitempty"`
}

// printsOf finds the fingerprints of addr's requests in t, whose l are, where
// it was seen from first to last, in the range asked about if one was.
func (e *Engine) printsOf(ctx context.Context, t *tableSet, l *printLog, addr string, first, last, from, to time.Time) ([]ClientPrint, error) {
	if from.IsZero() {
		// A day either side: where a bot was before, and where it went.
		from, to = first.Add(-clientPrintDay), last.Add(clientPrintDay)
		if to.Sub(from) > clientPrintDays {
			from = to.Add(-clientPrintDays)
		}
	}
	inRange := fmt.Sprintf("time >= %s AND time < %s", tsLiteral(from), tsLiteral(to))
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf(`WITH own AS (
  SELECT %[1]s AS fp, count(*) AS n
  FROM %[2]s
  WHERE %[3]s AND CAST(client_ip AS VARCHAR) = ? AND %[1]s IS NOT NULL
  GROUP BY 1
  ORDER BY n DESC, fp
  LIMIT %[4]d
)
SELECT own.fp, own.n, count(DISTINCT CAST(client_ip AS VARCHAR)), count(*), count(*) FILTER (WHERE %[5]s)
FROM %[2]s JOIN own ON own.fp = %[1]s
WHERE %[3]s
GROUP BY 1, 2
ORDER BY 2 DESC, 1`, fingerprintSQL, t.name, inRange, clientPrints, l.stopped), addr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientPrint
	for rows.Next() {
		p := ClientPrint{Table: t.name, From: from.UTC().Format(time.RFC3339), To: to.UTC().Format(time.RFC3339)}
		if err := rows.Scan(&p.Fingerprint, &p.Rows, &p.Addresses, &p.Requests, &p.Stopped); err != nil {
			return nil, err
		}
		p.Let = p.Requests - p.Stopped
		out = append(out, p)
	}
	if err := rows.Err(); err != nil || len(out) == 0 {
		return nil, err
	}
	// What the dashboard would say of them, next to everyone else's.
	looks := map[string]string{}
	q := "SELECT * FROM (" + e.printsSQL(l, false) + "\n)\nWHERE looks_like <> ''"
	err = e.boardRows(ctx, t, DashboardFilter{}, from, to, q, func(text func(string) string, _ func(string) int64) {
		looks[text("fingerprint")] = text("looks_like")
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		p := &out[i]
		p.LooksLike = looks[p.Fingerprint]
		if p.LooksLike == "" && p.Addresses > clientSharers+1 {
			continue
		}
		if err := e.sharersOf(ctx, t, l, addr, inRange, p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// sharersOf lists the addresses with p's fingerprint, other than addr.
func (e *Engine) sharersOf(ctx context.Context, t *tableSet, l *printLog, addr, inRange string, p *ClientPrint) error {
	rows, err := e.db.QueryContext(ctx, fmt.Sprintf(`SELECT *, count(*) OVER ()
FROM (
  SELECT CAST(client_ip AS VARCHAR) AS client_ip, count(*) AS n, count(*) FILTER (WHERE %s) AS stopped, max(time) AS last
  FROM %s
  WHERE %s AND %s = ? AND CAST(client_ip AS VARCHAR) <> ?
  GROUP BY 1
)
WHERE %s
ORDER BY n - stopped DESC, n DESC, client_ip
LIMIT %d`, l.stopped, t.name, inRange, fingerprintSQL, e.fingerprinted(), clientSharers), p.Fingerprint, addr)
	if err != nil {
		return err
	}
	defer rows.Close()
	p.Others = []ClientSharer{}
	var all int64
	for rows.Next() {
		var c ClientSharer
		var last time.Time
		if err := rows.Scan(&c.Client, &c.Requests, &c.Stopped, &last, &all); err != nil {
			return err
		}
		c.Let, c.Last = c.Requests-c.Stopped, FormatTime(last.UTC(), "TIMESTAMP")
		if g := e.geoDB(); g != nil {
			c.Country = g.Lookup(c.Client).Country
		}
		if r := e.ranges(); r != nil {
			c.Cloud, c.Bad = r.Cloud(c.Client), r.Bad(c.Client)
		}
		p.Others = append(p.Others, c)
	}
	p.More = all - int64(len(p.Others))
	return rows.Err()
}
