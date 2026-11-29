package toml

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseDocument(t *testing.T) {
	src := `
# top comment
title = "fw"   # trailing comment
count = 1_000
neg = -5
ratio = 0.5
on = true
off = false
lit = 'C:\path\n'
esc = "tab\there \"q\" \u00e9"

[vpn]
dns = "192.168.0.106"
locations = [
  "Germany",   # first
  "Poland",
  { name = "Home", code = "United States" },
]

[vpn.extra]
x = 1

[[preset]]
name = "Syncthing"
ports = ["22000/tcp", "22000/udp"]

[[preset]]
name = "Plex"
ports = [32400]

[listeners]
hide.loopback = true
`
	got, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"title": "fw", "count": int64(1000), "neg": int64(-5), "ratio": 0.5,
		"on": true, "off": false,
		"lit": `C:\path\n`,
		"esc": "tab\there \"q\" é",
		"vpn": map[string]any{
			"dns": "192.168.0.106",
			"locations": []any{"Germany", "Poland",
				map[string]any{"name": "Home", "code": "United States"}},
			"extra": map[string]any{"x": int64(1)},
		},
		"preset": []any{
			map[string]any{"name": "Syncthing", "ports": []any{"22000/tcp", "22000/udp"}},
			map[string]any{"name": "Plex", "ports": []any{int64(32400)}},
		},
		"listeners": map[string]any{"hide": map[string]any{"loopback": true}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
}

func TestParseEmpty(t *testing.T) {
	for _, src := range []string{"", "\n\n", "# only a comment", "   \t\n# x\n"} {
		got, err := Parse(src)
		if err != nil || len(got) != 0 {
			t.Errorf("Parse(%q) = %v, %v", src, got, err)
		}
	}
}

func TestParseCRLFAndNoTrailingNewline(t *testing.T) {
	got, err := Parse("a = 1\r\nb = \"x\"")
	if err != nil || got["a"] != int64(1) || got["b"] != "x" {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct{ src, wantSub string }{
		{"a", "expected '='"},
		{"a =", "expected a value"},
		{"a = \"unterminated", "unterminated"},
		{"a = hello", "can't parse value"},
		{"a = 1 2", "unexpected"},
		{"a = 1\na = 2", "duplicate key"},
		{"[t]\n[t.x]\ny=1\n[t.x.y]", "already defined as a value"},
		{"a = [1, 2", "expected"},
		{"a = [1 2]", "expected ','"},
		{"a = \"\"\"multi\"\"\"", "multi-line"},
		{"a = 1979-05-27", "can't parse value"},
		{"[a\nb=1", "to close the table header"},
		{"[[a]]\n[a]", "already"},
		{"x = { y = 1 z = 2 }", "expected ','"},
		{"a = \"bad \\q escape\"", "unknown escape"},
	}
	for _, tc := range tests {
		_, err := Parse(tc.src)
		if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("Parse(%q) error = %v, want substring %q", tc.src, err, tc.wantSub)
		}
	}
}

func TestErrorLineNumbers(t *testing.T) {
	_, err := Parse("a = 1\n\n# c\nb = oops\n")
	if err == nil || !strings.HasPrefix(err.Error(), "line 4:") {
		t.Errorf("want line 4, got %v", err)
	}
}
