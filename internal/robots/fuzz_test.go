package robots

import (
	"strings"
	"testing"

	"github.com/jimsmart/grobotstxt"
)

// Guards: C1
//
// FuzzParse: a robots.txt without a single Disallow line allows every path.
// The parser accepts misspellings such as "Disalow" and "Dissallow", as
// Google's does, so the oracle is the absence of "di" altogether.
func FuzzParse(f *testing.F) {
	f.Add("User-agent: *\nDisallow: /private\n", "/private/x")
	f.Add("User-agent: ExampleBot\nAllow: /a$\nDisallow: /*\n", "/a")
	f.Add("\xEF\xBB\xBFuser-agent: examplebot/2\ndisallow: /\n", "/")
	f.Add("User-agent: *\nAllow: /\n", "/%7E")

	f.Fuzz(func(t *testing.T, body, path string) {
		r := Parse([]byte(body), agent)
		allowed, pattern := r.Allowed(path)

		if !strings.Contains(strings.ToLower(body), "di") && !allowed {
			t.Fatalf("no Disallow line, yet %q is refused by\n%s", path, body)
		}

		if !allowed && pattern == "" && !r.tooMany {
			t.Fatalf("%q is refused by no pattern", path)
		}

		if r.Size() < rulesOverhead {
			t.Fatalf("size %d below the overhead", r.Size())
		}
	})
}

// FuzzDisallowAll: "Disallow: /" for the agent's group, or for every agent,
// refuses every path.
func FuzzDisallowAll(f *testing.F) {
	f.Add("/", "*")
	f.Add("/a?b", agent)

	f.Fuzz(func(t *testing.T, path, group string) {
		if group != "*" {
			group = agent
		}

		if !strings.HasPrefix(path, "/") {
			return
		}

		r := Parse([]byte("User-agent: "+group+"\nDisallow: /\n"), agent)
		if ok, _ := r.Allowed(path); ok {
			t.Fatalf("Disallow: / for %s, yet %q is allowed", group, path)
		}
	})
}

// FuzzMaxAge: any Cache-Control header gives a lifetime within the bounds
// the cache applies.
func FuzzMaxAge(f *testing.F) {
	for _, s := range []string{"max-age=3600", "public, max-age=\"60\"", "max-age=-1", "MAX-AGE=99999999999999999999"} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, v string) {
		d, ok := maxAge([]string{v})
		if d < 0 || d > maxTTL || !ok && d != 0 {
			t.Fatalf("%q: %v, %v", v, d, ok)
		}
	})
}

// FuzzMatches: the wildcard matcher answers as grobotstxt.Matches, whose
// algorithm it copies to reuse its buffer.
func FuzzMatches(f *testing.F) {
	f.Add("/a/b.php", "/*.php$")
	f.Add("/fish.html", "/fish*")
	f.Add("/x$y", "/x$y")

	f.Fuzz(func(t *testing.T, path, pattern string) {
		if got, want := matches(
			path,
			pattern,
			make([]int, len(path)+1),
		), grobotstxt.Matches(
			path,
			pattern,
		); got != want {
			t.Fatalf("matches(%q, %q) = %v, grobotstxt says %v", path, pattern, got, want)
		}
	})
}
