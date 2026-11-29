package robots

import "strings"

// RFC 9309 2.2.2 compares paths after percent-encoding normalisation: an
// encoded unreserved character is decoded, every other escape has uppercase
// hex, and a byte outside ASCII is encoded. So is a byte a URI can't hold
// unencoded, such as a space, a quote or a backtick: a caller can send one
// raw, and the origin reads it as its escape. Patterns and request paths go
// through the same steps, so /%70rivate meets Disallow: /private. A request
// path also has its dot segments resolved and repeated slashes merged, as an
// origin would, so /pub/../private and //private meet it too.

// normalizePattern normalises a robots.txt pattern; * and $ keep their
// meaning.
func normalizePattern(p string) string {
	return mergeSlashes(normalizePercent(p))
}

// normalizePath normalises a request path with its query.
func normalizePath(p string) string {
	path, query, hasQuery := strings.Cut(p, "?")
	path = normalizePercent(path)
	if strings.HasPrefix(path, "/") {
		path = mergeSlashes(removeDotSegments(path))
	}
	if path == "" {
		path = "/"
	}
	if hasQuery {
		return path + "?" + normalizePercent(query)
	}
	return path
}

func normalizePercent(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			v := unhex(s[i+1])<<4 | unhex(s[i+2])
			if unreserved(v) {
				b.WriteByte(v)
			} else {
				writeEscape(&b, v)
			}
			i += 2
		case c <= ' ' || c >= 0x7f || strings.IndexByte("\"<>\\^`{|}", c) >= 0:
			writeEscape(&b, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// removeDotSegments resolves . and .. as RFC 3986 5.2.4 does, keeping a
// trailing slash: Disallow: /dir/ must still meet /dir/./.
func removeDotSegments(p string) string {
	segs := strings.Split(p[1:], "/")
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		switch s {
		case ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
		}
	}
	if last := segs[len(segs)-1]; last == "." || last == ".." {
		out = append(out, "")
	}
	return "/" + strings.Join(out, "/")
}

func mergeSlashes(p string) string {
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return p
}

// repairEscapes undoes a grobotstxt v1.0.3 bug: when it uppercases the hex of
// a pattern's escapes, it clears bit 0x20 of digits too, so %c3 arrives as
// %C\x13. No hex digit lies in 0x10-0x19, so the repair is exact.
func repairEscapes(p string) string {
	if !strings.Contains(p, "%") {
		return p
	}
	b := []byte(p)
	for i := 0; i+2 < len(b); i++ {
		if b[i] != '%' {
			continue
		}
		for k := i + 1; k <= i+2; k++ {
			if b[k] >= 0x10 && b[k] <= 0x19 {
				b[k] |= 0x20
			}
		}
	}
	return string(b)
}

func unreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func writeEscape(b *strings.Builder, c byte) {
	const hex = "0123456789ABCDEF"
	b.WriteByte('%')
	b.WriteByte(hex[c>>4])
	b.WriteByte(hex[c&0xf])
}
