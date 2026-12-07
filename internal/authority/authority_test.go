package authority

import (
	"strings"
	"testing"
)

func TestCanonical(t *testing.T) {
	for _, c := range []struct{ scheme, in, want string }{
		{"https", "Example.COM:443", "example.com"},
		{"http", "example.com:80", "example.com"},
		{"https", "example.com:8443", "example.com:8443"},
		{"https", "bücher.de", "xn--bcher-kva.de"},
		{"https", "Example.com.", "example.com"},
		// Hyphens where UTS 46's registration check would refuse them.
		{"https", "r3---sn-x.example", "r3---sn-x.example"},
		{"https", "-a.example", "-a.example"},
		{"https", "a-.example", "a-.example"},
		{"https", "xn--a.example", ""},
		{"https", "a b.com", ""},
		{"https", "[2001:DB8::1]:443", "[2001:db8::1]"},
		{"https", "[2001:db8:0::1]:8443", "[2001:db8::1]:8443"},
		{"https", "[fe80::1%eth0]", ""},
		{"https", "[example.com]", ""},
		{"https", "[1.2.3.4]", ""},
		// No host: nothing to sign for or cache under.
		{"https", ":8443", ""},
		{"https", ".:8443", ""},
		// Names DNS can't hold: an empty label, also one ToASCII makes of
		// "xn--", a label over 63 bytes, a name over 253.
		{"https", "a..b", ""},
		{"https", "0.Xn--", ""},
		{"https", "a.xn--.example.com", ""},
		{"https", strings.Repeat("a", 64) + ".com", ""},
		{"https", strings.Repeat("a", 63) + ".com", strings.Repeat("a", 63) + ".com"},
		{"https", strings.Repeat("a.", 125) + "com", strings.Repeat("a.", 125) + "com"},
		{"https", strings.Repeat("a.", 125) + "comx", ""},
		{"https", strings.Repeat("a.", 127) + "com", ""},
		{"https", "", ""},
	} {
		if got := Canonical(c.scheme, c.in); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.scheme, c.in, got, c.want)
		}
	}
}

// Guards: I3
func TestSignature(t *testing.T) {
	for _, c := range []struct{ scheme, in, want string }{
		{"https", "A.Example.:443", "a.example."},
		{"https", "Example.com", "example.com"},
		{"http", "example.com:80", "example.com"},
		{"https", "example.com:80", "example.com:80"},
		{"http", "example.com:443", "example.com:443"},
		{"https", "a b.com", ""},
		{"https", "[2001:DB8::1]:443", "[2001:db8::1]"},
		{"http", "[2001:db8::1]:443", "[2001:db8::1]:443"},
		{"https", "[example.com]", ""},
		{"https", "", ""},
		{"https", ":443", ""},
		{"https", "bücher.de", ""},
		{"https", "a.example\n", ""},
	} {
		if got := Signature(c.scheme, c.in); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.scheme, c.in, got, c.want)
		}
	}
}

// FuzzCanonical: canonicalising twice changes nothing, so one site
// has one cache entry however its name is spelt.
func FuzzCanonical(f *testing.F) {
	for _, s := range []string{"Example.com.:443", "bücher.de", "[2001:DB8::1]:8443", "a..b", "xn--bcher-kva.de"} {
		f.Add(s, true)
	}

	f.Fuzz(func(t *testing.T, authority string, https bool) {
		scheme := "http"
		if https {
			scheme = "https"
		}

		c := Canonical(scheme, authority)
		if c == "" {
			return
		}

		if again := Canonical(scheme, c); again != c {
			t.Fatalf("%q -> %q -> %q", authority, c, again)
		}
	})
}

// FuzzPlain: a name plain lets skip the conversion is one the conversion
// returns unchanged.
func FuzzPlain(f *testing.F) {
	for _, s := range []string{"example.com", "r3---sn-x.example", "-a.example", "a--b", "1.2"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, host string) {
		if !plain(host) {
			return
		}
		if a, err := lookup.ToASCII(host); err != nil || a != host {
			t.Fatalf("plain %q, but the conversion gives %q, %v", host, a, err)
		}
	})
}

func TestVisible(t *testing.T) {
	for in, want := range map[string]bool{
		"example.com": true,
		"/a?b=%41":    true,
		"":            true,
		"a b":         false,
		"a\nb":        false,
		"a\x7f":       false,
		"é":           false,
	} {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %v, want %v", in, got, want)
		}
	}
}
