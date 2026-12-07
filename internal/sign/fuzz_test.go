package sign

import (
	"strings"
	"testing"

	"github.com/matchory/crawl-signer/internal/authority"
)

// Guards: I3
//
// FuzzSignatureAuthority: whatever authority a caller sends, the
// signature base has exactly its three lines, so a caller can't make the
// signature cover anything but the authority the request goes to.
func FuzzSignatureAuthority(f *testing.F) {
	for _, s := range []string{
		"example.com", "Example.COM.:443", "[2001:db8::1]:443", "a b", "a\nb", "x\r\n\"@authority\": y",
		"bücher.de", ":443", "[::1",
	} {
		f.Add(s, true)
	}

	f.Fuzz(func(t *testing.T, auth string, https bool) {
		scheme := "http"
		if https {
			scheme = "https"
		}

		a := authority.Signature(scheme, auth)
		if a == "" {
			return
		}

		for _, r := range a {
			if r <= ' ' || r >= 0x7f {
				t.Fatalf("%q gives @authority %q, with %q", auth, a, r)
			}
		}

		if a != strings.ToLower(a) {
			t.Fatalf("%q gives @authority %q, not lowercase", auth, a)
		}

		base, _ := Base(req(a), Agent{URL: "https://bot.example.com"}, Cover{}, "K", "", 1, 2)
		if n := strings.Count(base, "\n"); n != 2 {
			t.Fatalf("%q gives a signature base of %d lines", auth, n+1)
		}
	})
}
