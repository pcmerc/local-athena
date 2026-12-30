package engine

import (
	"context"
	"database/sql/driver"
	"fmt"
	"net/netip"
	"strings"

	duckdb "github.com/duckdb/duckdb-go/v2"
)

// NetFunctions are the SQL functions over the network an address is in.
var NetFunctions = []SQLFunction{
	{"ip_network", "the network the address is in: its /24, or for IPv6 its /48, such as 198.51.100.0/24"},
	{"ip_in", "ip_in(ip, network): whether the address is in the network, such as 10.0.0.0/8"},
}

// The networks clients are put together by: what one customer of a provider
// is usually given, so whoever has one address of it can have the others.
const (
	net4Bits = 24
	net6Bits = 48
)

// clientAddr is the address in a client column's value, which can have a
// port and brackets.
func clientAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	return a.Unmap().WithZone(""), true
}

// clientNetwork is the network a client's address is in; "" for no address.
func clientNetwork(s string) string {
	a, ok := clientAddr(s)
	if !ok {
		return ""
	}
	bits := net4Bits
	if a.Is6() {
		bits = net6Bits
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// parseNetwork reads a network such as 198.51.100.0/24.
func parseNetwork(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return netip.Prefix{}, false
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

// clientWhere is the condition for a client filter on column col of table:
// one address (or what else the column has), or a network, whose addresses
// are looked up once each rather than once a row.
func clientWhere(table, col, value string, lit func(string) string) string {
	p, ok := parseNetwork(value)
	if !ok {
		return "CAST(" + col + " AS VARCHAR) = " + lit(value)
	}
	return fmt.Sprintf("CAST(%s AS VARCHAR) IN (SELECT ip FROM (SELECT DISTINCT CAST(%s AS VARCHAR) AS ip FROM %s) WHERE ip_in(ip, %s))",
		col, col, table, lit(p.String()))
}

// networkFunc is ip_network(ip).
type networkFunc struct{}

func (networkFunc) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t}, ResultTypeInfo: t}
}

func (networkFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		s, _ := v[0].(string)
		return nonEmpty(clientNetwork(s)), nil
	}}
}

// inFunc is ip_in(ip, network).
type inFunc struct{}

func (inFunc) Config() duckdb.ScalarFuncConfig {
	in, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	out, _ := duckdb.NewTypeInfo(duckdb.TYPE_BOOLEAN)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{in, in}, ResultTypeInfo: out}
}

func (inFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		s, _ := v[0].(string)
		n, _ := v[1].(string)
		p, ok := parseNetwork(n)
		if !ok {
			return nil, fmt.Errorf("ip_in: %.60q is not a network: write it as 10.0.0.0/8", n)
		}
		a, ok := clientAddr(s)
		if !ok {
			return nil, nil
		}
		return p.Contains(a), nil
	}}
}

// registerNet adds the functions to the database.
func (e *Engine) registerNet(ctx context.Context) error {
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	fns := map[string]duckdb.ScalarFunc{"ip_network": networkFunc{}, "ip_in": inFunc{}}
	for _, f := range NetFunctions {
		if err := duckdb.RegisterScalarUDF(c, f.Name, fns[f.Name]); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return nil
}
