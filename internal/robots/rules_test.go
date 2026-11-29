package robots

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		name, body string
		allowed    map[string]bool
	}{
		{
			name:    "specific group beats star",
			body:    "User-agent: *\nDisallow: /\n\nUser-agent: ExampleBot\nDisallow: /x\n",
			allowed: map[string]bool{"/a": true, "/x": false, "/x/y": false},
		},
		{
			name:    "star applies without a specific group",
			body:    "User-agent: OtherBot\nDisallow: /\n\nUser-agent: *\nDisallow: /x\n",
			allowed: map[string]bool{"/a": true, "/x": false},
		},
		{
			name:    "longest match wins",
			body:    "User-agent: ExampleBot\nDisallow: /private\nAllow: /private/ok\n",
			allowed: map[string]bool{"/private/ok": true, "/private/ok/deep": true, "/private/x": false, "/public": true},
		},
		{
			name:    "allow wins ties",
			body:    "User-agent: ExampleBot\nDisallow: /same\nAllow: /same\n",
			allowed: map[string]bool{"/same": true},
		},
		{
			name:    "wildcard and end anchor",
			body:    "User-agent: ExampleBot\nDisallow: /*.pdf$\n",
			allowed: map[string]bool{"/a.pdf": false, "/a.pdf?x": true, "/dir/b.pdf": false, "/a.html": true},
		},
		{
			name:    "agent token is case-insensitive",
			body:    "User-agent: examplebot\nDisallow: /\n",
			allowed: map[string]bool{"/": false, "/a": false},
		},
		{
			name:    "agent token ends at a digit or punctuation",
			body:    "User-agent: ExampleBot2\nDisallow: /a\nUser-agent: ExampleBot!\nDisallow: /b\nUser-agent: *\nAllow: /\n",
			allowed: map[string]bool{"/a": false, "/b": false, "/c": true},
		},
		{
			name:    "empty disallow allows everything",
			body:    "User-agent: ExampleBot\nDisallow:\n",
			allowed: map[string]bool{"/": true, "/a": true},
		},
		{
			name:    "empty file",
			body:    "",
			allowed: map[string]bool{"/": true, "/anything": true},
		},
		{
			name:    "leading BOM is ignored",
			body:    "\xEF\xBB\xBFUser-agent: ExampleBot\nDisallow: /x\n",
			allowed: map[string]bool{"/x": false, "/a": true},
		},
		{
			name:    "HTML page",
			body:    "<!doctype html><html><body>Not found</body></html>",
			allowed: map[string]bool{"/": true, "/a": true},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := Parse([]byte(c.body), agent)
			for path, want := range c.allowed {
				if got, _ := r.Allowed(path); got != want {
					t.Errorf("Allowed(%q) = %v, want %v", path, got, want)
				}
			}
		})
	}
}

// The deciding rule is reported, for a refusal to name it.
func TestAllowedPattern(t *testing.T) {
	r := Parse(
		[]byte(
			"User-agent: ExampleBot\nDisallow: /private\nAllow: /private/ok\nDisallow: /*.pdf$\n",
		),
		agent,
	)
	for path, want := range map[string]string{
		"/private/x":  "/private",
		"/private/ok": "/private/ok",
		"/a.pdf":      "/*.pdf$",
		"/public":     "",
	} {
		if _, got := r.Allowed(path); got != want {
			t.Errorf("Allowed(%q) pattern %q, want %q", path, got, want)
		}
	}
}

func TestParseCrawlDelay(t *testing.T) {
	for _, c := range []struct {
		name, body string
		want       time.Duration
	}{
		{"none", "User-agent: *\nDisallow: /x\n", 0},
		{"star group", "User-agent: *\nCrawl-delay: 5\n", 5 * time.Second},
		{"fraction", "User-agent: ExampleBot\ncrawl-delay: 0.5\n", 500 * time.Millisecond},
		{
			"specific group beats star",
			"User-agent: *\nCrawl-delay: 30\n\nUser-agent: ExampleBot\nCrawl-delay: 2\n",
			2 * time.Second,
		},
		{
			"specific group without delay has none",
			"User-agent: *\nCrawl-delay: 30\n\nUser-agent: ExampleBot\nDisallow: /x\n",
			0,
		},
		{"other agent's group", "User-agent: OtherBot\nCrawl-delay: 30\n", 0},
		{"largest of several", "User-agent: *\nCrawl-delay: 1\nCrawl-delay: 3\n", 3 * time.Second},
		{"negative", "User-agent: *\nCrawl-delay: -4\n", 0},
		{"not a number", "User-agent: *\nCrawl-delay: soon\n", 0},
		{"NaN", "User-agent: *\nCrawl-delay: NaN\n", 0},
		{"huge", "User-agent: *\nCrawl-delay: 1e300\n", delayLimit},
		{"infinite", "User-agent: *\nCrawl-delay: +Inf\n", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Parse([]byte(c.body), agent).Delay; got != c.want {
				t.Errorf("Delay = %v, want %v", got, c.want)
			}
		})
	}
}

func TestRulesSize(t *testing.T) {
	empty := Parse(nil, agent).Size()
	one := Parse([]byte("User-agent: *\nDisallow: /abc\n"), agent).Size()
	if empty <= 0 || one <= empty {
		t.Fatalf("Size: empty %d, one rule %d", empty, one)
	}
}

const agent = "ExampleBot"

// Guards: C1
// RFC 9309 2.2.2: paths and patterns are compared after percent-encoding
// normalisation, and a request path as the origin resolves it.
func TestNormalizedMatching(t *testing.T) {
	r := Parse([]byte("User-agent: *\n"+
		"Disallow: /private\nDisallow: /%7Euser\nDisallow: /%c3%a4\n"+
		"Disallow: /men\u00fc%20heute\nDisallow: /a%2fb\nDisallow: /dir/\nDisallow: /q?id=%41\n"+
		"Disallow: /tick%60\nDisallow: /quote\"\n"), agent)
	for path, want := range map[string]bool{
		"/%70rivate":          false,
		"/pub/../private":     false,
		"/pub/%2E%2E/private": false,
		"/./private":          false,
		"//private":           false,
		"/~user/a":            false,
		"/%7euser":            false,
		"/%C3%A4":             false,
		"/%c3%a4x":            false,
		"/\u00e4":             false,
		"/men%C3%BC%20heute":  false,
		"/a%2Fb":              false,
		"/a/b":                true,
		"/dir/./":             false,
		"/dir/.":              false,
		"/dir":                true,
		"/q?id=A":             false,
		"/tick`":              false,
		"/tick%60":            false,
		"/quote%22":           false,
		"/public":             true,
		"/":                   true,
	} {
		if got, _ := r.Allowed(path); got != want {
			t.Errorf("%q: allowed %v, want %v", path, got, want)
		}
	}
}

func TestNormalizePath(t *testing.T) {
	for in, want := range map[string]string{
		"":              "/",
		"/a/b/../c":     "/a/c",
		"/a/./b/":       "/a/b/",
		"/..":           "/",
		"/a//b///c":     "/a/b/c",
		"/%41%2f%7e%ff": "/A%2F~%FF",
		"/x?a=%7e&b=//": "/x?a=~&b=//",
	} {
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

// A group past maxRules disallows every path; repeated rules count once.
func TestRulesCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("User-agent: *\n")
	for range maxRules + 1 {
		b.WriteString("Disallow: /*a*\n")
	}
	r := Parse([]byte(b.String()), agent)
	if ok, _ := r.Allowed("/b"); !ok || len(r.rules) != 1 {
		t.Errorf("repeated rules: allowed %v, %d rules", ok, len(r.rules))
	}

	b.Reset()
	b.WriteString("User-agent: *\n")
	for i := range maxRules + 1 {
		fmt.Fprintf(&b, "Disallow: /x%d\n", i)
	}
	r = Parse([]byte(b.String()), agent)
	if ok, _ := r.Allowed("/anything"); ok {
		t.Error("a group over the cap allows a path")
	}
}

// A kept pattern doesn't hold on to the robots.txt it came from.
func TestRulesDontPinBody(t *testing.T) {
	body := []byte("User-agent: *\nDisallow: /a\n#" + strings.Repeat("x", 400<<10) + "\n")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	kept := make([]Rules, 50)
	for i := range kept {
		kept[i] = Parse(body, agent)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > 5<<20 {
		t.Errorf("50 parsed copies hold %d MiB", grown>>20)
	}
	runtime.KeepAlive(kept)
}
