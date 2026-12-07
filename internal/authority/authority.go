// Package authority turns the authority of a request into the two forms
// crawl-signer needs: Canonical, which keys the caches, and Signature, the
// @authority a signature covers.
package authority

import (
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

// Canonical lowercases the authority, converts the host to its A-label form
// (a bracketed IPv6 literal to its RFC 5952 form), drops trailing dots and
// the scheme's default port, so one site maps to one cache entry regardless
// of spelling. It returns "" if there is no host, or it is not valid IDNA,
// or it doesn't fit DNS (an empty label, a label over 63 bytes, more than
// 253 in all); callers must refuse the request.
func Canonical(scheme, authority string) string {
	host, port := authority, ""
	if i := strings.LastIndex(authority, ":"); i >= 0 && !strings.HasSuffix(authority, "]") {
		host, port = authority[:i], authority[i+1:]
	}
	if strings.HasPrefix(host, "[") {
		addr, err := netip.ParseAddr(strings.TrimSuffix(host[1:], "]"))
		if !strings.HasSuffix(host, "]") || err != nil || !addr.Is6() || addr.Zone() != "" {
			return ""
		}
		host = "[" + addr.String() + "]"
	} else {
		host = strings.TrimRight(strings.ToLower(host), ".")
		if !plain(host) {
			a, err := lookup.ToASCII(host)
			if err != nil {
				return ""
			}
			host = a
		}
		if !resolvable(host) {
			return ""
		}
	}
	if defaultPort(scheme, port) {
		port = ""
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// Signature is the RFC 9421 @authority for the :authority Envoy forwards
// upstream: lowercased and without the scheme's default port, but with a
// trailing dot kept, since Envoy sends it as received. It returns "" for an
// authority Canonical refuses, or one with a byte outside visible ASCII.
func Signature(scheme, authority string) string {
	// The signature base is text: a byte outside visible ASCII would end a
	// line or fail to match what Envoy sends.
	if !Visible(authority) {
		return ""
	}

	a := strings.ToLower(authority)
	if i := strings.LastIndex(
		a,
		":",
	); i >= 0 && !strings.HasSuffix(a, "]") &&
		defaultPort(scheme, a[i+1:]) {
		a = a[:i]
	}
	if Canonical("", a) == "" {
		return ""
	}
	return a
}

func defaultPort(scheme, port string) bool {
	return (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
}

// lookup is idna.Lookup without CheckHyphens, as the WHATWG URL Standard has
// it: UTS 46 meant that check for registration, and names such as
// r3---sn-x.example or -a.example resolve and are crawled.
var lookup = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.CheckHyphens(false))

// plain reports whether host is lowercase letters, digits, hyphens and dots
// with no A-label: lookup returns such a name unchanged, so the conversion,
// most of the cost of Canonical, can be skipped.
func plain(host string) bool {
	for i := range len(host) {
		if c := host[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return !strings.HasPrefix(host, "xn--") && !strings.Contains(host, ".xn--")
}

// resolvable reports whether a, an A-label name, fits DNS: no empty label,
// none over 63 bytes, 253 in all. idna.Lookup checks none of it, and
// converting such a name again gives another or none, so it would not have
// one cache entry. ToASCII also empties "xn--": "a.xn--" becomes "a.".
func resolvable(a string) bool {
	if len(a) > 253 {
		return false
	}
	for l := range strings.SplitSeq(a, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
	}
	return true
}

// Visible reports whether every byte of s is visible ASCII, so s can be a
// line of a signature base as it is.
func Visible(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}

	return true
}
