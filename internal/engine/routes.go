package engine

import (
	"context"
	"database/sql/driver"

	duckdb "github.com/duckdb/duckdb-go/v2"
	"github.com/pcmerc/local-athena/internal/routes"
)

// Route rules (--routes) group paths the way the app names them, such as
// /users/{id}/orders, everywhere the dashboard groups paths: its lists,
// filters, what changed, deploy comparison, the digest and the hourly
// summaries. A path no route matches is grouped as before, {n} and {uuid}.

// RouteFunctions are the SQL functions over paths.
var RouteFunctions = []SQLFunction{
	{"route_path", "the path as the dashboard groups it: its route (--routes), or numbers as {n} and UUIDs as {uuid}"},
}

// RoutesInfo says where the dashboard's routes come from, for the UI.
type RoutesInfo struct {
	Count     int           `json:"count"`
	Kind      string        `json:"kind"` // "routes file" or "OpenAPI description"
	Functions []SQLFunction `json:"functions"`
}

func (e *Engine) routesInfo() RoutesInfo {
	ri := RoutesInfo{Functions: RouteFunctions}
	if s := e.opts.Routes; s != nil {
		ri.Count, ri.Kind = s.Len(), s.Kind()
	}
	return ri
}

type routeFunc struct{ set *routes.Set }

func (f routeFunc) Config() duckdb.ScalarFuncConfig {
	t, _ := duckdb.NewTypeInfo(duckdb.TYPE_VARCHAR)
	return duckdb.ScalarFuncConfig{InputTypeInfos: []duckdb.TypeInfo{t}, ResultTypeInfo: t}
}

func (f routeFunc) Executor() duckdb.ScalarFuncExecutor {
	return duckdb.ScalarFuncExecutor{RowExecutor: func(v []driver.Value) (any, error) {
		s, _ := v[0].(string)
		return f.set.Group(s), nil
	}}
}

// registerRoutes adds route_path to the database. Without routes it
// groups as the dashboard's SQL does, so a saved query using it works
// either way.
func (e *Engine) registerRoutes(ctx context.Context) error {
	c, err := e.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	return duckdb.RegisterScalarUDF(c, "route_path", routeFunc{e.opts.Routes})
}

// pathSQL is SQL grouping the paths in col, as the dashboard shows them.
func (e *Engine) pathSQL(col string) string { return groupPath(col, e.opts.Routes != nil) }

// groupPath is SQL grouping the paths in col: by route, when there are
// routes, and else with pathPattern's SQL (route_path's Go gives the same,
// but the SQL is what earlier versions showed and cached).
func groupPath(col string, routed bool) string {
	if routed {
		return "route_path(coalesce(" + col + ", ''))"
	}
	return pathPattern(col)
}
