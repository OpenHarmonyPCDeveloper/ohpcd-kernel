package control

import (
	"strings"
	"testing"
)

// `:name` → `$n` 的展开规则。

func TestCompileBinds(t *testing.T) {
	cases := []struct {
		name  string
		src   string
		want  string
		names []string
	}{
		{"simple", "SELECT * FROM t WHERE id = :id", "SELECT * FROM t WHERE id = $1", []string{"id"}},
		{"same_name_once", ":a :a :b", "$1 $1 $2", []string{"a", "b"}},
		{"first_appearance_order", ":b, :a, :b", "$1, $2, $1", []string{"b", "a"}},
		{"jsonb_cast", "INSERT INTO e (payload) VALUES (CAST(:payload AS jsonb))",
			"INSERT INTO e (payload) VALUES (CAST($1 AS jsonb))", []string{"payload"}},
		{"type_cast_not_a_bind", "SELECT x::text, created_at::date", "SELECT x::text, created_at::date", nil},
		{"jsonb_operator_at", "WHERE t.capabilities @> :cap AND t.credentials_scope ? :label",
			"WHERE t.capabilities @> $1 AND t.credentials_scope ? $2", []string{"cap", "label"}},
		{"named_arg_arrow", "now() + make_interval(secs => :ttl)", "now() + make_interval(secs => $1)", []string{"ttl"}},
		{"any_array", "WHERE id = ANY(:ids)", "WHERE id = ANY($1)", []string{"ids"}},
		{"string_literal_untouched", "WHERE t = '12:00' AND u = 'it''s :x'", "WHERE t = '12:00' AND u = 'it''s :x'", nil},
		{"quoted_identifier_untouched", `SELECT "weird:name" FROM "a""b"`, `SELECT "weird:name" FROM "a""b"`, nil},
		{"line_comment_untouched", "-- :x 不是绑定\nSELECT :y -- :z\n", "-- :x 不是绑定\nSELECT $1 -- :z\n", []string{"y"}},
		{"block_comment_untouched_nested", "/* :a /* :b */ :c */ SELECT :d", "/* :a /* :b */ :c */ SELECT $1", []string{"d"}},
		{"dollar_quoted_untouched", "SELECT $$ :x $$, $tag$ :y $tag$, :z", "SELECT $$ :x $$, $tag$ :y $tag$, $1", []string{"z"}},
		{"positional_passthrough", "SELECT $1 + :a", "SELECT $1 + $1", []string{"a"}},
		{"escaped_colon", `WHERE a \= :x AND b \:y`, `WHERE a \= $1 AND b :y`, []string{"x"}},
		// 以下三条与 SQLAlchemy text() 的判定一致：不算绑定（Python 版同样不会绑定，所以 SQL 里没有这种写法）
		{"name_after_word_chars", "a:b", "a:b", nil},
		{"bind_followed_by_colon", "SELECT :a::int", "SELECT :a::int", nil},
		{"empty_name", "SELECT : , ::", "SELECT : , ::", nil},
		{"insert_shape", `INSERT INTO audit_events (chain_id, seq, payload) VALUES (:chain_id, :seq, CAST(:payload AS jsonb))
RETURNING entry_hash`, `INSERT INTO audit_events (chain_id, seq, payload) VALUES ($1, $2, CAST($3 AS jsonb))
RETURNING entry_hash`, []string{"chain_id", "seq", "payload"}},
	}
	for _, c := range cases {
		got, err := Compile(c.src)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got.SQL != c.want {
			t.Errorf("%s: SQL = %q, want %q", c.name, got.SQL, c.want)
		}
		if strings.Join(got.Names, ",") != strings.Join(c.names, ",") {
			t.Errorf("%s: names = %v, want %v", c.name, got.Names, c.names)
		}
		if got.Src != c.src {
			t.Errorf("%s: Src not preserved", c.name)
		}
	}
}

func TestCompileUnclosedDollarQuote(t *testing.T) {
	if _, err := Compile("SELECT $tag$ :x"); err == nil {
		t.Fatal("expected error for unclosed dollar quote")
	}
}

func TestCompileUnchangedSQL(t *testing.T) {
	// 没有绑定时 SQL 原样（含空白与中文）
	src := "SELECT 1;\n-- 中文注释\n"
	got, err := Compile(src)
	if err != nil || got.SQL != src || len(got.Names) != 0 {
		t.Fatalf("got %q %v %v", got.SQL, got.Names, err)
	}
}

func TestArgsOrderAndErrors(t *testing.T) {
	s := MustCompile(":b, :a, :b")
	args, err := s.Args(map[string]any{"a": "A", "b": "B"})
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 2 || args[0] != "B" || args[1] != "A" {
		t.Fatalf("args = %v", args)
	}
	// 缺名字：只报名字，不报值
	_, err = s.Args(map[string]any{"a": "A"})
	if err == nil || !strings.Contains(err.Error(), "SQL 参数缺名字: b") {
		t.Fatalf("err = %v", err)
	}
	// 多名字：同样只报名字
	_, err = s.Args(map[string]any{"a": "A", "b": "B", "secret": "s3cr3t-canary"})
	if err == nil || !strings.Contains(err.Error(), "SQL 参数多了名字: secret") || strings.Contains(err.Error(), "s3cr3t-canary") {
		t.Fatalf("err = %v", err)
	}
	// 报错里带上语句的第一行内容：SQL 文本照 Python 的写法以换行开头，要跳过空行
	multi := MustCompile("\n    UPDATE workers\n    SET os = :os\n    WHERE worker_id = CAST(:worker_id AS uuid)\n")
	_, err = multi.Args(map[string]any{"os": "linux", "worker_id": "w", "hostname": "h"})
	if err == nil || !strings.Contains(err.Error(), "SQL 参数多了名字: hostname（语句: UPDATE workers）") {
		t.Fatalf("err = %v", err)
	}
	// nil 实参与 nil map：SQL 不带绑定时，空 map 才是合法的
	plain := MustCompile("SELECT 1")
	if args, err := plain.Args(map[string]any{}); err != nil || len(args) != 0 {
		t.Fatalf("plain: %v %v", args, err)
	}
	if _, err := plain.Args(nil); err != nil {
		t.Fatalf("nil map for no-bind statement: %v", err)
	}
	// 绑定的值可以是 NULL（nil）
	s = MustCompile("UPDATE t SET x = :x")
	if args, err := s.Args(map[string]any{"x": nil}); err != nil || args[0] != nil {
		t.Fatalf("nil arg: %v %v", args, err)
	}
}

func TestArgsOfReturnsCopy(t *testing.T) {
	s := MustCompile(":a, :b")
	names := s.ArgsOf()
	names[0] = "changed"
	if s.Names[0] != "a" {
		t.Fatal("ArgsOf must return a copy")
	}
}
