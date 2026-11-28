package psl

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDomain(t *testing.T) {
	l, err := Load("testdata/psl.dat")
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		host, path, want string
	}{
		{"www.example.com", "/a", "example.com"},
		{"a.b.example.co.uk", "/", "example.co.uk"},
		// The private section makes a bucket its own domain.
		{"bucket.storage.example.net", "/a", "bucket.storage.example.net"},
		{"www.example.net", "/a", "example.net"},
		// Path-style: the suffix and the bucket.
		{"storage.example.net", "/bucket/key?x=1", "storage.example.net/bucket"},
		{"storage.example.net", "/bucket?x=1", "storage.example.net/bucket"},
		// Not in the list: the default rule.
		{"www.example.invalid", "/", "example.invalid"},
		{"192.0.2.1", "/", "192.0.2.1"},
		{"[2001:db8::1]", "/", "[2001:db8::1]"},
	} {
		got, err := l.Domain(c.host, c.path)
		if err != nil || got != c.want {
			t.Errorf("Domain(%q, %q) = %q, %v; want %q", c.host, c.path, got, err, c.want)
		}
	}

	for _, c := range []struct{ host, path string }{
		{"storage.example.net", "/"},
		{"storage.example.net", "/?x=1"},
		{"com", ""},
		{"", "/a"},
	} {
		if got, err := l.Domain(c.host, c.path); err == nil {
			t.Errorf("Domain(%q, %q) = %q, want an error", c.host, c.path, got)
		}
	}
}

func TestLoadRefusesBadFiles(t *testing.T) {
	src, err := os.ReadFile("testdata/psl.dat")
	if err != nil {
		t.Fatal(err)
	}

	before, _, _ := strings.Cut(string(src), "// ===BEGIN PRIVATE")
	dir := t.TempDir()

	for name, body := range map[string]string{"cut": before, "empty": ""} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := Load(p); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}

	if _, err := Load(filepath.Join(dir, "absent")); err == nil {
		t.Error("absent: loaded")
	}
}

func TestReloadOnChange(t *testing.T) {
	src, err := os.ReadFile("testdata/psl.dat")
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "psl.dat")
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}

	l, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if d, _ := l.Domain("a.example.org", "/"); d != "example.org" {
		t.Fatalf("before: %q", d)
	}

	// example.org becomes a suffix; the mtime moves even on a coarse clock.
	changed := strings.Replace(string(src), "\nnet\n", "\nnet\nexample.org\n", 1)
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}

	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Go(func() { l.Watch(ctx, time.Millisecond) })

	deadline := time.Now().Add(5 * time.Second)
	for {
		if d, _ := l.Domain("a.example.org", "/"); d == "a.example.org" {
			break
		}

		if time.Now().After(deadline) {
			t.Fatal("the changed list was not loaded")
		}

		time.Sleep(time.Millisecond)
	}

	// A file cut off mid-write keeps the list in use.
	before, _, _ := strings.Cut(changed, "// ===BEGIN PRIVATE")
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}

	later = later.Add(time.Minute)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}

	time.Sleep(50 * time.Millisecond)
	cancel()
	wg.Wait()

	if d, _ := l.Domain("bucket.storage.example.net", "/"); d != "bucket.storage.example.net" {
		t.Errorf("a cut-off file replaced the list: %q", d)
	}

	if d, _ := l.Domain("a.example.org", "/"); d != "a.example.org" {
		t.Errorf("a cut-off file replaced the list: %q", d)
	}
}
