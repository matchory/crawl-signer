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

// Guards: C1
//
// FuzzGroups: the group Parse selects, and its rules, decide as Google's
// matcher does, of which grobotstxt is a port. Only where the two are meant
// to agree: a path and a file that percent-encoding normalisation, dot
// segments and merged slashes leave as they are, and a User-agent line whose
// product token both read alike: grobotstxt lets a token hold digits and
// punctuation, where Google's parser and Parse stop at them.
func FuzzGroups(f *testing.F) {
	f.Add("User-agent: *\nDisallow: /\nUser-agent: ExampleBot\nAllow: /\n", "/a")
	f.Add("User-agent: ExampleBot2\nDisallow: /a\nUser-agent: *\nAllow: /\n", "/a")
	f.Add(
		"User-agent: a\nUser-agent: examplebot/1.0\nDisallow: /a$\n\nUser-agent: *\nDisallow: /b\n",
		"/a",
	)
	f.Add("Disallow: /a\nUser-agent: * x\nDisallow: /b\nCrawl-delay: 1\nDisallow: /c\n", "/c")

	f.Fuzz(func(t *testing.T, body, path string) {
		if !strings.HasPrefix(path, "/") || !unchanged(path) || !unchanged(body) ||
			strings.ContainsAny(path, "?# \t\r\n") || widerToken(body) {
			return
		}

		r := Parse([]byte(body), agent)
		if r.tooMany {
			return
		}

		got, _ := r.Allowed(path)
		if want := grobotstxt.AgentAllowed(body, agent, "https://example.com"+path); got != want {
			t.Fatalf("%q is allowed: %v, grobotstxt says %v, by\n%s", path, got, want, body)
		}
	})
}

// unchanged reports whether normalisation leaves s alone, and grobotstxt's
// own escaping does too.
func unchanged(s string) bool {
	for i := range len(s) {
		if c := s[i]; c == '%' || c >= 0x7f || c < ' ' && c != '\n' && c != '\r' && c != '\t' ||
			strings.IndexByte("\"<>\\^`{|}", c) >= 0 {
			return false
		}
	}

	return !strings.Contains(s, "//") && !strings.Contains(s, "/.")
}

// widerToken reports whether a User-agent line of body, in any spelling the
// parser accepts, has a character only grobotstxt takes into a product token.
func widerToken(body string) bool {
	for line := range strings.FieldsFuncSeq(body, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "user") &&
			strings.ContainsAny(line, "0123456789!#$&'*+.^`|~") {
			return true
		}
	}

	return false
}
