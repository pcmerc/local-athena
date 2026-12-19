package engine

import (
	"context"
	"database/sql/driver"
	"fmt"
	"strings"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/useragent"
)

// UAFunctions are the SQL functions over a User-Agent header, read on this
// machine with ua-parser's rules (bundled). NULL in is NULL out.
var UAFunctions = []SQLFunction{
	{"ua_kind", "browser, mobile, bot, script, other, or none for no header"},
	{"ua_family", "the browser, bot or library, such as Chrome, Googlebot or curl; Other if not known"},
	{"ua_version", "the family's version, such as 120.0.6099"},
	{"ua_os", "the operating system, such as Windows, Mac OS X, iOS or Android; Other if not known"},
	{"ua_device", "the device, such as iPhone, Mac or Spider (a bot); Other if not known"},
}

type uaFunc func(useragent.UA) string

func (f uaFunc) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t}, ResultTypeInfo: t}
}

func (f uaFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		s, _ := v[0].(string)
		u, err := useragent.Parse(s)
		if err != nil {
			return nil, err
		}
		return nonEmpty(f(u)), nil
	}}
}

// registerUA adds the ua_ functions to the database.
func (e *Engine) registerUA(ctx context.Context) error {
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	fns := map[string]uaFunc{
		"ua_kind":    func(u useragent.UA) string { return u.Kind },
		"ua_family":  func(u useragent.UA) string { return u.Family },
		"ua_version": func(u useragent.UA) string { return u.Version },
		"ua_os":      func(u useragent.UA) string { return u.OS },
		"ua_device":  func(u useragent.UA) string { return u.Device },
	}
	for _, f := range UAFunctions {
		fn := fns[f.Name]
		if err := duckdb.RegisterScalarUDF(c, f.Name, fn); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return nil
}

// UAInfo says how user agents are read, for the UI's notes.
type UAInfo struct {
	Rules     string        `json:"rules"`
	Functions []SQLFunction `json:"functions"`
	Kinds     []UAKind      `json:"kinds"`
}

// UAKind is one kind of client, and what counts as one.
type UAKind struct {
	Name string `json:"name"`
	Doc  string `json:"doc"`
}

func uaInfo() UAInfo {
	kinds := make([]UAKind, len(useragent.Kinds))
	for i, k := range useragent.Kinds {
		kinds[i] = UAKind{k, useragent.KindDocs[k]}
	}
	return UAInfo{Rules: useragent.RulesVersion, Functions: UAFunctions, Kinds: kinds}
}

// uaKindWhere is the condition for the dashboard's kind-of-client filter:
// each user agent read once, not once per row. The kind is one of
// useragent.Kinds, so nothing from the request reaches the SQL as typed.
func uaKindWhere(table, ua, value string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	ok := false
	for _, k := range useragent.Kinds {
		ok = ok || k == v
	}
	if !ok {
		return "", fmt.Errorf("kind-of-client filter %q: use %s", value, strings.Join(useragent.Kinds, ", "))
	}
	h := "coalesce(" + ua + ", '')"
	return fmt.Sprintf("%s IN (SELECT ua FROM (SELECT DISTINCT %s AS ua FROM %s) WHERE ua_kind(ua) = %s)",
		h, h, table, alb.SQLString(v)), nil
}

// uaName is SQL for what header h calls its software: ua-parser's family,
// or for one the rules don't know, its first product token (after
// "Mozilla/5.0 (compatible;", if it starts so). NULL for no header.
func uaName(h string) string {
	return "CASE WHEN ua_family(" + h + ") <> 'Other' THEN ua_family(" + h + ") " +
		"ELSE nullif(regexp_extract(" + h + `, '^(?:Mozilla/[0-9.]+ \(compatible; ?)?([A-Za-z][A-Za-z0-9._-]{0,30})', 1), '') END`
}

// uaSoftware is SQL for a short line on header h: software, version and
// operating system, such as "Chrome 120.0.6099 on Windows".
func uaSoftware(h string) string {
	return "nullif(concat_ws(' on ', nullif(concat_ws(' ', " + uaName(h) + ", ua_version(" + h + ")), ''), " +
		"nullif(ua_os(" + h + "), 'Other')), '')"
}
