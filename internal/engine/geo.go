package engine

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/pcmerc/local-athena/internal/alb"
	"github.com/pcmerc/local-athena/internal/geoip"
)

// GeoFunctions are the SQL functions over a GeoIP database, with what they
// return. They take an IP address as text (a port or brackets are fine) and
// return NULL when the database does not know it.
var GeoFunctions = []SQLFunction{
	{"geo_country", "ISO country code, such as US"},
	{"geo_country_name", "country name, in English"},
	{"geo_asn", "autonomous system number, such as 16509"},
	{"geo_org", "who runs the network, such as Amazon.com, Inc."},
}

// SQLFunction is one of the SQL functions local-athena adds, and what it returns.
type SQLFunction struct {
	Name string `json:"name"`
	Doc  string `json:"doc"`
}

// ErrNoGeoIP is what the geo_ functions say without a database.
var ErrNoGeoIP = errors.New("no GeoIP database: run `local-athena geoip download`, or start with --geoip FILE.mmdb")

type geoFunc struct {
	db     *geoip.DB
	result duckdb.Type
	get    func(geoip.Info) any
}

func (f *geoFunc) Config() duckdb.ScalarFuncConfig {
	in, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	out, _ := duckdb.NewTypeInfo(f.result)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{in}, ResultTypeInfo: out}
}

func (f *geoFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		if f.db == nil {
			return nil, ErrNoGeoIP
		}
		s, _ := v[0].(string)
		return f.get(f.db.Lookup(s)), nil
	}}
}

func nonEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// registerGeo adds the geo_ functions to the database. Without a GeoIP
// database they exist, and say how to get one.
func (e *Engine) registerGeo(ctx context.Context) error {
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	db := e.opts.GeoIP
	fns := map[string]*geoFunc{
		"geo_country":      {db, duckdb.TYPE_VARCHAR, func(i geoip.Info) any { return nonEmpty(i.Country) }},
		"geo_country_name": {db, duckdb.TYPE_VARCHAR, func(i geoip.Info) any { return nonEmpty(i.CountryName) }},
		"geo_org":          {db, duckdb.TYPE_VARCHAR, func(i geoip.Info) any { return nonEmpty(i.Org) }},
		"geo_asn": {db, duckdb.TYPE_BIGINT, func(i geoip.Info) any {
			if i.ASN == 0 {
				return nil
			}
			return int64(i.ASN)
		}},
	}
	for _, g := range GeoFunctions {
		if err := duckdb.RegisterScalarUDF(c, g.Name, fns[g.Name]); err != nil {
			return fmt.Errorf("%s: %w", g.Name, err)
		}
	}
	return nil
}

// GeoIP returns the GeoIP databases in use, or nil.
func (e *Engine) GeoIP() *geoip.DB { return e.opts.GeoIP }

var (
	countryFilter = regexp.MustCompile(`^[A-Za-z]{2}$`)
	asnFilter     = regexp.MustCompile(`^(?i:AS)?(\d{1,10})$`)
)

// geoWhere is the condition for a country or ASN filter on the dashboard:
// clients looked up once each, not once per row. "-" means unknown.
func geoWhere(table, client, fn, value string) (string, error) {
	var match string
	switch v := strings.TrimSpace(value); {
	case v == "-":
		match = fn + "(ip) IS NULL"
	case fn == "geo_country" && countryFilter.MatchString(v):
		match = fn + "(ip) = " + alb.SQLString(strings.ToUpper(v))
	case fn == "geo_asn" && asnFilter.MatchString(v):
		n, err := strconv.ParseUint(asnFilter.FindStringSubmatch(v)[1], 10, 32)
		if err != nil {
			return "", fmt.Errorf("network filter %q: use an ASN such as AS16509", value)
		}
		match = fmt.Sprintf("%s(ip) = %d", fn, n)
	case fn == "geo_country":
		return "", fmt.Errorf("country filter %q: use a two-letter code such as US", value)
	default:
		return "", fmt.Errorf("network filter %q: use an ASN such as AS16509", value)
	}
	return fmt.Sprintf("CAST(%s AS VARCHAR) IN (SELECT ip FROM (SELECT DISTINCT CAST(%s AS VARCHAR) AS ip FROM %s) WHERE %s)",
		client, client, table, match), nil
}
