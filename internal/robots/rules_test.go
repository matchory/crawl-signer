package robots

import (
	"fmt"
	"reflect"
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

func TestParseSignals(t *testing.T) {
	body := "Content-Signal: search=yes\n" + // outside a group: no one's
		"User-agent: *\nContent-Signal: search=yes, ai-train=no\nCONTENT-USAGE: train-ai=n\nAllow: /\n\n" +
		"User-agent: OtherBot\nContent-Signal: ai-input=no\n"
	r := Parse([]byte(body), agent)
	want := Signals{
		ContentSignal: []string{"search=yes, ai-train=no"},
		ContentUsage:  []string{"train-ai=n"},
	}
	if !reflect.DeepEqual(r.Signals, want) {
		t.Errorf("signals %+v, want %+v", r.Signals, want)
	}

	// A group for the bot replaces *, its signals included.
	r = Parse(
		[]byte(body+"\nUser-agent: ExampleBot\nContent-Signal: ai-train=yes\nDisallow: /x\n"),
		agent,
	)
	if !reflect.DeepEqual(r.Signals, Signals{ContentSignal: []string{"ai-train=yes"}}) {
		t.Errorf("specific group: %+v", r.Signals)
	}

	// Non-ASCII arrives percent-encoded from the parser; control characters
	// drop the line; only so many lines are kept.
	var b strings.Builder
	b.WriteString("User-agent: *\nContent-Signal: search=\u00e9\nContent-Signal: a\x01b\n")
	for i := range 20 {
		fmt.Fprintf(&b, "Content-Signal: n=%d\n", i)
	}
	r = Parse([]byte(b.String()), agent)
	if len(r.Signals.ContentSignal) != maxSignals ||
		r.Signals.ContentSignal[0] != "search=%C3%A9" ||
		r.Signals.ContentSignal[1] != "n=0" {
		t.Errorf("signals %q", r.Signals.ContentSignal)
	}
}
