package engine

import (
	"encoding/base64"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strings"
	"time"

	duckdb "github.com/duckdb/duckdb-go/v2"
)

const maxSafeInt = 1 << 53

// JSONValue turns a value scanned from DuckDB into something encoding/json
// writes the way a person expects to read it. dbType is the column's
// DuckDB type name (it decides how times and blobs are shown).
func JSONValue(v any, dbType string) any {
	switch x := v.(type) {
	case nil, bool, string:
		return x
	case int8, int16, int32, uint8, uint16, uint32:
		return x
	case int:
		return safeInt(int64(x))
	case int64:
		return safeInt(x)
	case uint:
		return safeUint(uint64(x))
	case uint64:
		return safeUint(x)
	case float32:
		return safeFloat(float64(x))
	case float64:
		return safeFloat(x)
	case *big.Int:
		if x == nil {
			return nil
		}
		if x.IsInt64() {
			return safeInt(x.Int64())
		}
		return x.String()
	case time.Time:
		return FormatTime(x, dbType)
	case []byte:
		if strings.EqualFold(dbType, "UUID") && len(x) == 16 {
			u := duckdb.UUID(x)
			return u.String()
		}
		return base64.StdEncoding.EncodeToString(x)
	case duckdb.UUID:
		return x.String()
	case *duckdb.UUID:
		return x.String()
	case duckdb.Decimal:
		return x.String()
	case duckdb.Interval:
		return FormatInterval(x)
	case duckdb.Map:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(JSONValue(k, ""))] = JSONValue(val, "")
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = JSONValue(val, "")
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = JSONValue(val, elemType(dbType))
		}
		return out
	case fmt.Stringer:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

// TextValue renders a value for CSV and the terminal.
func TextValue(v any, dbType string) string {
	switch x := JSONValue(v, dbType).(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return formatFloat(x)
	case float32:
		return formatFloat(float64(x))
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + ": " + TextValue(x[k], "")
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = TextValue(e, "")
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return fmt.Sprint(x)
	}
}

func formatFloat(f float64) string {
	return fmt.Sprintf("%v", f)
}

func elemType(dbType string) string {
	if strings.HasSuffix(dbType, "[]") {
		return strings.TrimSuffix(dbType, "[]")
	}
	return ""
}

func safeInt(i int64) any {
	if i > maxSafeInt || i < -maxSafeInt {
		return fmt.Sprint(i)
	}
	return i
}

func safeUint(u uint64) any {
	if u > maxSafeInt {
		return fmt.Sprint(u)
	}
	return u
}

func safeFloat(f float64) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Sprint(f)
	}
	return f
}

// FormatTime shows t the way DuckDB's own CLI would for the column type.
func FormatTime(t time.Time, dbType string) string {
	switch strings.ToUpper(dbType) {
	case "DATE":
		return t.Format("2006-01-02")
	case "TIME", "TIMETZ", "TIME WITH TIME ZONE":
		return t.Format("15:04:05.999999")
	case "TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE":
		return t.UTC().Format("2006-01-02 15:04:05.999999") + "+00"
	default:
		return t.UTC().Format("2006-01-02 15:04:05.999999")
	}
}

// FormatInterval writes an interval like "1 day 02:03:04.5".
func FormatInterval(iv duckdb.Interval) string {
	var parts []string
	if iv.Months != 0 {
		y, m := iv.Months/12, iv.Months%12
		if y != 0 {
			parts = append(parts, plural(int64(y), "year"))
		}
		if m != 0 {
			parts = append(parts, plural(int64(m), "month"))
		}
	}
	if iv.Days != 0 {
		parts = append(parts, plural(int64(iv.Days), "day"))
	}
	if iv.Micros != 0 || len(parts) == 0 {
		d := time.Duration(iv.Micros) * time.Microsecond
		sign := ""
		if d < 0 {
			sign, d = "-", -d
		}
		h := int64(d / time.Hour)
		m := int64(d/time.Minute) % 60
		s := float64(d%time.Minute) / float64(time.Second)
		sec := fmt.Sprintf("%09.6f", s)
		sec = strings.TrimRight(strings.TrimRight(sec, "0"), ".")
		if len(sec) == 1 {
			sec = "0" + sec
		}
		parts = append(parts, fmt.Sprintf("%s%02d:%02d:%s", sign, h, m, sec))
	}
	return strings.Join(parts, " ")
}

func plural(n int64, unit string) string {
	if n == 1 || n == -1 {
		return fmt.Sprintf("%d %s", n, unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
