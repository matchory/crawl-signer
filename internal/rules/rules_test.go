package rules

import "testing"

func req(method, scheme, authority string, hs ...Header) Request {
	return Request{Method: method, Scheme: scheme, Authority: authority, Path: "/", Headers: hs}
}

func TestMethod(t *testing.T) {
	for _, m := range []string{"GET", "HEAD"} {
		if v := Check(req(m, "https", "example.com")); !v.OK {
			t.Errorf("%s: got %+v, want OK", m, v)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "OPTIONS", "CONNECT"} {
		want := Verdict{false, 405, "method"}
		if v := Check(req(m, "https", "example.com")); v != want {
			t.Errorf("%s: got %+v, want %+v", m, v, want)
		}
	}
}

func TestBody(t *testing.T) {
	want := Verdict{false, 413, "body"}
	if v := Check(req("GET", "https", "example.com", Header{"Content-Length", "1"})); v != want {
		t.Errorf("content-length 1: got %+v", v)
	}
	if v := Check(req("GET", "https", "example.com", Header{"content-length", "0"})); !v.OK {
		t.Errorf("content-length 0: got %+v, want OK", v)
	}
	if v := Check(
		req("GET", "https", "example.com", Header{"transfer-encoding", "chunked"}),
	); v != want {
		t.Errorf("transfer-encoding: got %+v", v)
	}
	// An HTTP/2 request can send DATA frames without Content-Length.
	r := req("GET", "https", "example.com")
	r.Body = true
	if v := Check(r); v != want {
		t.Errorf("a body without headers: got %+v", v)
	}
}

func TestPort(t *testing.T) {
	if v := Check(req("GET", "https", "example.com:443")); !v.OK {
		t.Errorf("443/https: got %+v", v)
	}
	if v := Check(req("GET", "http", "example.com:80")); !v.OK {
		t.Errorf("80/http: got %+v", v)
	}
	want := Verdict{false, 403, "port"}
	if v := Check(req("GET", "https", "example.com:8443")); v != want {
		t.Errorf("8443: got %+v", v)
	}
}

func TestTarget(t *testing.T) {
	want := Verdict{false, 403, "target"}
	for _, a := range []string{
		"10.0.0.1", "[fd7a::1]", "169.254.169.254", "localhost", "foo.localhost:443", "[::1]:443",
		"evil@127.0.0.1", "example.com:", "127.1", "0x7f.0.0.1", "2130706433", "017700000001",
		":443", ".", "..", "127.1..", "localhost..", "::1:443",
		"[169.254.169.254].", "[::1].", "[::1]x:443", "[127.0.0.1]x", "[::1]:", "example.com:44a",
		"[::]", "[::]:443", " 127.0.0.1", "127.0.0.1 ", "127.0.0.1\t", "\t127.0.0.1", " localhost", "127.0.0.1\n",
		"10.0.0.1/", "127.0.0.1#", "%31%32%37.0.0.1", "under_score.example.com",
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "[2001:db8::1]", "[3fff::1]", "[5f00::1]", "[2001:2::1]",
		"[::127.0.0.1]", "[::a9fe:a9fe]", "[64:ff9b::7f00:1]", "[64:ff9b:1::a00:1]", "[2002:7f00:1::1]",
		"[::ffff:127.0.0.1]", "[::ffff:a9fe:a9fe]", "[fe80::1%25eth0]", "LOCALHOST", "foo.localhost.", "0.0.0.0",
		"[0:0:0:0:0:0:0:1]",
		"[::ffff:0:7f00:1]", "[2001:0:4136:e378:8000:63bf:3fff:fdd2]", "[fec0::1]", "[100::1]",
		"240.0.0.1", "255.255.255.255", "192.0.0.1", "198.18.0.1",
		// A zone has no meaning in an authority, even on a public address.
		"[2a00:1450::1%eth0]", "[fe10::8% 00000]",
	} {
		if v := Check(req("GET", "https", a)); v != want {
			t.Errorf("%s: got %+v, want %+v", a, v, want)
		}
	}
	if v := Check(req("GET", "https", "93.184.215.14")); !v.OK {
		t.Errorf("public ip: got %+v", v)
	}
}

func TestAllowedAuthorities(t *testing.T) {
	for _, a := range []string{
		"[2600::1]:443", "example.com.", "example.com.:443", "r3---sn-x.example", "-a.example",
		"xn--bcher-kva.de",
	} {
		if v := Check(req("GET", "https", a)); !v.OK {
			t.Errorf("%s: got %+v, want OK", a, v)
		}
	}
}

func TestSchemeCaseInsensitive(t *testing.T) {
	if v := Check(req("GET", "HTTPS", "example.com:443")); !v.OK {
		t.Errorf("HTTPS: got %+v, want OK", v)
	}
}

func TestNonHTTPSchemeIs403Scheme(t *testing.T) {
	want := Verdict{false, 403, "scheme"}
	for _, sc := range []string{"", "ftp", "file"} {
		if v := Check(req("GET", sc, "example.com")); v != want {
			t.Errorf("scheme %q: got %+v, want %+v", sc, v, want)
		}
	}
}

func TestAllowInternal(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.0.0.1", "[::1]", "localhost"} {
		r := req("GET", "https", a)
		if v := Check(r); v.OK {
			t.Errorf("%s allowed by default", a)
		}
		r.AllowInternal = true
		if v := Check(r); !v.OK {
			t.Errorf("%s refused with AllowInternal: %+v", a, v)
		}
	}

	// A malformed authority stays refused.
	r := req("GET", "https", "user@127.0.0.1")
	r.AllowInternal = true
	if v := Check(r); v.OK {
		t.Error("user information allowed")
	}
}
