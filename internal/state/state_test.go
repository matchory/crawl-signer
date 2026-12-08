package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/matchory/crawl-signer/internal/robots"
)

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

const big = 1 << 30

func open(t *testing.T, limit int64) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func sample() File {
	return File{
		Clean:         true,
		Written:       t0,
		MaxCrawlDelay: 30 * time.Second,
		RobotsAgent:   "ExampleBot",
		CrawlSigner:   "dev",
		Last:          map[string]time.Time{"example.com": t0.Add(-time.Second)},
		Holds:         map[string]time.Time{"example.com": t0.Add(time.Minute)},
		Copies: []robots.Copy{
			{
				Key:     "https://example.com",
				Good:    true,
				GoodAt:  t0,
				BodyAt:  t0,
				Expires: t0.Add(time.Hour),
			},
		},
	}
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

func TestRoundTrip(t *testing.T) {
	s, path := open(t, big)
	f := sample()
	if w, err := s.Write(f); err != nil || w.Dropped != 0 || len(w.Holds) != len(f.Holds) {
		t.Fatalf("Write = %+v, %v", w, err)
	}
	got, found, err := s.Read()
	if err != nil || !found {
		t.Fatalf("Read = found %v, %v", found, err)
	}
	f.Version = 1
	if !reflect.DeepEqual(got, f) {
		t.Errorf("got %+v, want %+v", got, f)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestReadMissing(t *testing.T) {
	s, _ := open(t, big)
	if _, found, err := s.Read(); found || err != nil {
		t.Errorf("Read = found %v, %v", found, err)
	}
}

func TestReadBad(t *testing.T) {
	for name, body := range map[string]string{
		"malformed": "{not json",
		"version":   `{"version":2}`,
		"size":      `{"version":1}` + strings.Repeat(" ", 12),
	} {
		t.Run(name, func(t *testing.T) {
			s, path := open(t, 24)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if name == "size" && len(body) != 25 {
				t.Fatalf("test body is %d bytes", len(body))
			}
			_, found, err := s.Read()
			if found || !errors.Is(err, ErrBad) {
				t.Fatalf("Read = found %v, %v; want ErrBad", found, err)
			}
			if name == "version" && !strings.Contains(err.Error(), "format version 2") {
				t.Errorf("message %q lacks the version", err)
			}
		})
	}
}

func TestReadUnreadable(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		s, path := open(t, big)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		_, _, err := s.Read()
		if err == nil || errors.Is(err, ErrBad) {
			t.Errorf("err = %v, want a non-ErrBad error", err)
		}
	})
	t.Run("mode 0000", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads anything")
		}
		s, path := open(t, big)
		if err := os.WriteFile(path, []byte(`{"version":1}`), 0o000); err != nil {
			t.Fatal(err)
		}
		_, _, err := s.Read()
		if err == nil || errors.Is(err, ErrBad) {
			t.Errorf("err = %v, want a non-ErrBad error", err)
		}
	})
}

func TestWriteKeepsTheOldFileOnFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	s, path := open(t, big)
	f := sample()
	if _, err := s.Write(f); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	g := sample()
	g.RobotsAgent = "Other"
	if _, err := s.Write(g); err == nil {
		t.Fatal("Write succeeded in a read-only directory")
	}
	got, found, err := s.Read()
	if err != nil || !found || got.RobotsAgent != "ExampleBot" {
		t.Errorf("Read = %+v, %v, %v; want the first file", got, found, err)
	}
}

func TestLock(t *testing.T) {
	s, path := open(t, big)
	if _, err := Open(path, big); err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("second Open = %v, want a lock error", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path, big)
	if err != nil {
		t.Fatalf("Open after Close: %v", err)
	}
	_ = s2.Close()
}

func TestStaleLockFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, big)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
}

func TestStaleTemporaryFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	stale := []string{path + ".tmp-1", path + ".tmp-2"}
	other := filepath.Join(dir, "other.tmp-1")
	for _, p := range append(stale, other) {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(path, big)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for _, p := range stale {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s survived Open: %v", p, err)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("another file was removed: %v", err)
	}
}

func TestWriteFits(t *testing.T) {
	mk := func() File {
		f := sample()
		f.Last = map[string]time.Time{"a.example": t0, "b.example": t0, "c.example": t0}
		f.Holds = map[string]time.Time{
			"a.example": t0.Add(3 * time.Minute),
			"b.example": t0.Add(1 * time.Minute),
			"c.example": t0.Add(2 * time.Minute),
		}
		f.Copies = nil
		for _, k := range []string{"1", "2", "3", "4"} {
			f.Copies = append(
				f.Copies,
				robots.Copy{
					Key:     "https://" + k + ".example",
					Good:    true,
					GoodAt:  t0,
					BodyAt:  t0,
					Expires: t0,
				},
			)
		}
		return f
	}
	sizeOf := func(f File) int64 {
		s, path := open(t, big)
		if _, err := s.Write(f); err != nil {
			t.Fatal(err)
		}
		return fileSize(t, path)
	}
	full := sizeOf(mk())
	noCopies := mk()
	noCopies.Copies = nil
	withoutCopies := sizeOf(noCopies)
	noLast := noCopies
	noLast.Last = nil
	noLast.Clean = false
	withoutLast := sizeOf(noLast)
	oneCopy := (full - withoutCopies) / 4

	check := func(name string, limit int64, wantDropped int, check func(File)) {
		t.Run(name, func(t *testing.T) {
			s, path := open(t, limit)
			in := mk()
			w, err := s.Write(in)
			if err != nil {
				t.Fatal(err)
			}
			if w.Dropped != wantDropped {
				t.Errorf("dropped = %d, want %d", w.Dropped, wantDropped)
			}
			if n := fileSize(t, path); n > limit {
				t.Errorf("file is %d bytes, limit %d", n, limit)
			}
			if !reflect.DeepEqual(in, mk()) {
				t.Error("Write changed the caller's File")
			}
			got, _, err := s.Read()
			if err != nil {
				t.Fatal(err)
			}
			// What Write says it kept is what the file has.
			if len(w.Holds) != len(got.Holds) {
				t.Errorf("Write kept holds %v, the file has %v", w.Holds, got.Holds)
			}
			for k, at := range got.Holds {
				if !w.Holds[k].Equal(at) {
					t.Errorf("Write kept holds %v, the file has %v", w.Holds, got.Holds)
				}
			}
			check(got)
		})
	}
	check("copies oldest first", full-oneCopy-1, 2, func(g File) {
		if !g.Clean || len(g.Copies) != 2 || g.Copies[0].Key != "https://3.example" ||
			len(g.Last) != 3 ||
			len(g.Holds) != 3 {
			t.Errorf("got %d copies (first %v), clean %v", len(g.Copies), g.Copies, g.Clean)
		}
	})
	check("last goes whole", withoutCopies-1, 4+3, func(g File) {
		if g.Clean || len(g.Last) != 0 || len(g.Copies) != 0 || len(g.Holds) != 3 {
			t.Errorf("got %+v", g)
		}
	})
	check("holds ending soonest first", withoutLast-1, 4+3+1, func(g File) {
		if _, ok := g.Holds["b.example"]; ok || len(g.Holds) != 2 || g.Clean {
			t.Errorf("holds %v, clean %v", g.Holds, g.Clean)
		}
	})
}

// Pacing that can't fit even without copies is left out first, so the copies
// that fit beside the rest are kept.
func TestWriteLastTooLargeKeepsCopies(t *testing.T) {
	mk := func() File {
		f := sample()
		f.Last = map[string]time.Time{}
		for i := range 50 {
			f.Last[fmt.Sprintf("https://%d.example", i)] = t0
		}
		f.Copies = nil
		for _, k := range []string{"1", "2", "3", "4"} {
			f.Copies = append(f.Copies, robots.Copy{
				Key: "https://" + k + ".example", Good: true, GoodAt: t0, BodyAt: t0, Expires: t0,
			})
		}
		return f
	}
	sizeOf := func(f File) int64 {
		s, path := open(t, big)
		if _, err := s.Write(f); err != nil {
			t.Fatal(err)
		}
		return fileSize(t, path)
	}
	twoCopies := mk()
	twoCopies.Last, twoCopies.Clean, twoCopies.Copies = nil, false, twoCopies.Copies[2:]
	limit := sizeOf(twoCopies)
	noCopies := mk()
	noCopies.Copies = nil
	if sizeOf(noCopies) <= limit {
		t.Fatal("the last requests fit without copies; the test needs more of them")
	}

	s, _ := open(t, limit)
	w, err := s.Write(mk())
	if err != nil {
		t.Fatal(err)
	}
	if w.Dropped != 50+2 {
		t.Errorf("dropped = %d, want %d", w.Dropped, 50+2)
	}
	got, _, err := s.Read()
	if err != nil {
		t.Fatal(err)
	}
	if got.Clean || len(got.Last) != 0 || len(got.Holds) != 1 || len(got.Copies) != 2 ||
		got.Copies[0].Key != "https://3.example" {
		t.Errorf("got clean %v, %d last, %d holds, copies %v",
			got.Clean, len(got.Last), len(got.Holds), got.Copies)
	}
}

// The file is what json.Marshal makes of the File, though written in parts.
func TestWriteEncoding(t *testing.T) {
	s, path := open(t, big)
	f := sample()
	f.Holds["b.example"] = t0.Add(time.Hour)
	f.Copies = append(
		f.Copies,
		robots.Copy{Key: "https://b.example", Rules: []robots.Rule{{Pattern: "/<x>&"}}},
	)
	if _, err := s.Write(f); err != nil {
		t.Fatal(err)
	}
	f.Version = Version
	want, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Errorf("file\n%s\nwant\n%s (%v)", got, want, err)
	}
}

// A limit the header alone exceeds can't be met by leaving anything out.
func TestWriteHeaderOverLimit(t *testing.T) {
	s, path := open(t, 10)
	if _, err := s.Write(sample()); err == nil {
		t.Fatal("Write succeeded")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a file was written: %v", err)
	}
}

// A limit of exactly the file's size leaves nothing out.
func TestWriteExactLimit(t *testing.T) {
	s, path := open(t, big)
	if _, err := s.Write(sample()); err != nil {
		t.Fatal(err)
	}
	size := fileSize(t, path)
	s2, path2 := open(t, size)
	if w, err := s2.Write(sample()); err != nil || w.Dropped != 0 {
		t.Fatalf("Write = %+v, %v", w, err)
	}
	if n := fileSize(t, path2); n != size {
		t.Errorf("file is %d bytes, want %d", n, size)
	}
}

// A write that fails after its temporary file was made removes it.
func TestWriteRemovesTemporaryFile(t *testing.T) {
	s, path := open(t, big)
	// The rename over a directory that isn't empty fails.
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(sample()); err == nil || errors.Is(err, ErrNotDurable) {
		t.Fatalf("Write = %v, want an error before the rename", err)
	}
	matches, err := filepath.Glob(path + ".tmp-*")
	if err != nil || len(matches) != 0 {
		t.Errorf("temporary files left: %v, %v", matches, err)
	}
}

// When only the directory sync fails the new file is in place, and the error
// says so.
func TestWriteNotDurable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads anything")
	}
	s, path := open(t, big)
	dir := filepath.Dir(path)
	// Writable and searchable, so the rename works; not readable, so the
	// directory can't be opened to be synced.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := s.Write(sample()); !errors.Is(err, ErrNotDurable) {
		t.Fatalf("Write = %v, want ErrNotDurable", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.Read(); !found || err != nil {
		t.Errorf("Read = found %v, %v; want the new file", found, err)
	}
}

// Read rejects what json.Unmarshal would, beside what the streaming
// decoder could take for a File.
func TestReadStreamBad(t *testing.T) {
	for name, body := range map[string]string{
		"trailing data":  `{"version":1} {}`,
		"copies object":  `{"version":1,"copies":{}}`,
		"holds array":    `{"version":1,"holds":[]}`,
		"truncated copy": `{"version":1,"copies":[{"origin":"https://a.example"`,
		"not an object":  `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			s, path := open(t, big)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, found, err := s.Read(); found || !errors.Is(err, ErrBad) {
				t.Errorf("Read = found %v, %v; want ErrBad", found, err)
			}
		})
	}
}

// Null sections and unknown fields read as json.Unmarshal reads them.
func TestReadNullsAndUnknown(t *testing.T) {
	s, path := open(t, big)
	body := `{"version":1,"later":{"a":[1]},"last":null,"holds":null,"copies":null,"clean":true}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.Read()
	if err != nil || !found {
		t.Fatalf("Read = found %v, %v", found, err)
	}
	if !reflect.DeepEqual(got, File{Version: 1, Clean: true}) {
		t.Errorf("got %+v", got)
	}
}
