// Package state owns crawl-signer's state file: the lock that keeps two
// processes off it, the encoding, the size bound, and the atomic write.
package state

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/matchory/crawl-signer/internal/robots"
)

// Version is the format version this crawl-signer reads and writes.
const Version = 1

// File is a snapshot.
type File struct {
	Version       int                  `json:"version"`
	Clean         bool                 `json:"clean"`
	Written       time.Time            `json:"written"`
	MaxCrawlDelay time.Duration        `json:"max_crawl_delay"`
	RobotsAgent   string               `json:"robots_agent"`
	CrawlSigner   string               `json:"crawl_signer_version"`
	Last          map[string]time.Time `json:"last,omitempty"`
	Holds         map[string]time.Time `json:"holds,omitempty"`
	Copies        []robots.Copy        `json:"copies,omitempty"`
}

// ErrBad wraps every reason a file's contents are ignored.
var ErrBad = errors.New("state file ignored")

// Limit is the size bound for a robots_cache_bytes: twice the cache, for
// JSON's overhead on its rules, and 16 MiB for holds and pacing.
func Limit(cacheBytes int64) int64 { return 2*cacheBytes + 16<<20 }

// Store reads and writes one state file under an exclusive lock.
type Store struct {
	path  string
	limit int64
	lock  *os.File
}

// Open locks path and removes the temporary files earlier writes left behind.
// The lock is on <path>.lock, not on the file, which every write replaces.
func Open(path string, limit int64) (*Store, error) {
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("state lock file: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("state lock %s.lock is held by another process", path)
		}
		return nil, fmt.Errorf("state lock %s.lock: %w", path, err)
	}
	// Only the lock holder may do this: a temporary file of a live writer is
	// indistinguishable from a stale one.
	dir, base := splitPath(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("state directory: %w", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), base+".tmp-") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return &Store{path: path, limit: limit, lock: lock}, nil
}

func splitPath(path string) (string, string) {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	return dir, base
}

// Close releases the lock.
func (s *Store) Close() error { return s.lock.Close() }

// Read returns the file, or found == false if there is none. An error wrapping
// ErrBad means the contents are to be ignored; any other error means the file
// could not be read at all.
func (s *Store) Read() (File, bool, error) {
	fh, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return File{}, false, nil
	}
	if err != nil {
		return File{}, false, err
	}
	defer func() { _ = fh.Close() }()
	r := &reader{r: io.LimitReader(fh, s.limit+1)}
	f, err := decode(r)
	switch {
	case r.err != nil:
		return File{}, false, r.err
	case r.n > s.limit:
		return File{}, false, fmt.Errorf("%w: larger than %d bytes", ErrBad, s.limit)
	case err != nil:
		return File{}, false, fmt.Errorf("%w: %w", ErrBad, err)
	}
	if f.Version != Version {
		return File{}, false, fmt.Errorf(
			"%w: format version %d, want %d",
			ErrBad,
			f.Version,
			Version,
		)
	}
	return f, true, nil
}

// reader counts what it reads and keeps the first read error, which the
// decoder would report as a syntax error: a file that can't be read is not
// a bad one.
type reader struct {
	r   io.Reader
	n   int64
	err error
}

func (r *reader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	if err != nil && !errors.Is(err, io.EOF) && r.err == nil {
		r.err = err
	}
	return n, err
}

// decode reads a File one entry at a time: json.Decoder.Decode would hold the
// whole encoding in memory beside what it decodes to.
func decode(r io.Reader) (File, error) {
	var f File
	dec := json.NewDecoder(r)
	if err := delim(dec, '{'); err != nil {
		return f, err
	}
	header := map[string]any{
		"version":              &f.Version,
		"clean":                &f.Clean,
		"written":              &f.Written,
		"max_crawl_delay":      &f.MaxCrawlDelay,
		"robots_agent":         &f.RobotsAgent,
		"crawl_signer_version": &f.CrawlSigner,
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return f, err
		}
		switch key, _ := t.(string); key {
		case "last":
			f.Last, err = decodeTimes(dec)
		case "holds":
			f.Holds, err = decodeTimes(dec)
		case "copies":
			f.Copies, err = decodeCopies(dec)
		default:
			v, ok := header[key]
			if !ok {
				v = &json.RawMessage{}
			}
			err = dec.Decode(v)
		}
		if err != nil {
			return f, err
		}
	}
	if err := delim(dec, '}'); err != nil {
		return f, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return f, errors.New("data after the snapshot")
	}
	return f, nil
}

// delim reads the delimiter want.
func delim(dec *json.Decoder, want json.Delim) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != want {
		return fmt.Errorf("%v where %v belongs", t, want)
	}
	return nil
}

// opened reads a section's opening delimiter, and false for a null section.
func opened(dec *json.Decoder, want json.Delim) (bool, error) {
	t, err := dec.Token()
	if err != nil || t == nil {
		return false, err
	}
	if t != want {
		return false, fmt.Errorf("%v where %v belongs", t, want)
	}
	return true, nil
}

func decodeTimes(dec *json.Decoder) (map[string]time.Time, error) {
	if ok, err := opened(dec, '{'); !ok {
		return nil, err
	}
	m := map[string]time.Time{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string)
		var v time.Time
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, delim(dec, '}')
}

func decodeCopies(dec *json.Decoder) ([]robots.Copy, error) {
	if ok, err := opened(dec, '['); !ok {
		return nil, err
	}
	var out []robots.Copy
	for dec.More() {
		var c robots.Copy
		if err := dec.Decode(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, delim(dec, ']')
}

// ErrNotDurable wraps an error after the new file was renamed into place:
// it is the file now, but a power loss may undo the rename.
var ErrNotDurable = errors.New("state file replaced, but its directory not synced")

// Write replaces the file with f, leaving out what does not fit the limit,
// and returns how many copies, last-request entries and holds it left out.
// f's maps and slices are not modified. An error wrapping ErrNotDurable leaves
// the new file in place; any other leaves the old one.
func (s *Store) Write(f File) (int, error) {
	f.Version = Version
	p, dropped, err := fit(f, s.limit)
	if err != nil {
		return dropped, err
	}
	return dropped, s.replace(p)
}

func (s *Store) replace(p plan) error {
	dir, base := splitPath(s.path)
	tmp, err := os.CreateTemp(dir, base+".tmp-*")
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	w := &counter{w: tmp}
	if err := p.encode(w); err != nil {
		return err
	}
	// The bound holds only if fit's sizes are the encoding's.
	if w.n != p.size {
		return fmt.Errorf("state file encoded to %d bytes, %d planned", w.n, p.size)
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	renamed = true
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	return nil
}

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// plan is what fit keeps of a File, to be encoded one entry at a time, as
// json.Marshal would encode the File: the header, then each section.
type plan struct {
	head        []byte
	last, holds []entry
	copies      []robots.Copy
	size        int64
}

func (p plan) encode(w io.Writer) error {
	bw := bufio.NewWriter(w)
	// Errors stick to bw until Flush.
	_, _ = bw.Write(p.head[:len(p.head)-1])
	if err := writeTimes(bw, "last", p.last); err != nil {
		return err
	}
	if err := writeTimes(bw, "holds", p.holds); err != nil {
		return err
	}
	if len(p.copies) > 0 {
		_, _ = bw.WriteString(`,"copies":[`)
		for i, c := range p.copies {
			if i > 0 {
				_ = bw.WriteByte(',')
			}
			b, err := json.Marshal(c)
			if err != nil {
				return err
			}
			_, _ = bw.Write(b)
		}
		_ = bw.WriteByte(']')
	}
	_ = bw.WriteByte('}')
	return bw.Flush()
}

// writeTimes writes a section of entries in key order, as json.Marshal
// writes a map.
func writeTimes(bw *bufio.Writer, name string, es []entry) error {
	if len(es) == 0 {
		return nil
	}
	slices.SortFunc(es, func(a, b entry) int { return strings.Compare(a.key, b.key) })
	_, _ = bw.WriteString(`,"` + name + `":{`)
	for i, e := range es {
		if i > 0 {
			_ = bw.WriteByte(',')
		}
		k, err := json.Marshal(e.key)
		if err != nil {
			return err
		}
		v, err := json.Marshal(e.at)
		if err != nil {
			return err
		}
		_, _ = bw.Write(k)
		_ = bw.WriteByte(':')
		_, _ = bw.Write(v)
	}
	_ = bw.WriteByte('}')
	return nil
}

// What a section adds around its entries in compact JSON.
const (
	lastWrap   = len(`,"last":{}`)
	holdsWrap  = len(`,"holds":{}`)
	copiesWrap = len(`,"copies":[]`)
)

type entry struct {
	key  string
	at   time.Time
	size int
}

func entries(m map[string]time.Time) ([]entry, int, error) {
	out := make([]entry, 0, len(m))
	total := 0
	for k, v := range m {
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, 0, err
		}
		vb, err := json.Marshal(v)
		if err != nil {
			return nil, 0, err
		}
		n := len(kb) + 1 + len(vb) + 1 // the colon, and the comma after the entry
		out = append(out, entry{k, v, n})
		total += n
	}
	return out, total, nil
}

func section(n, wrap, sum int) int {
	if n == 0 {
		return 0
	}
	return wrap + sum - 1 // the last entry has no comma
}

// fit leaves out what does not fit limit, and counts it. Each copy and entry is
// encoded once and the sizes summed, so fitting is one pass, not one encode per
// candidate. The sizes are exact, so nothing is left out needlessly.
func fit(f File, limit int64) (plan, int, error) {
	head := func(f File) ([]byte, error) {
		f.Last, f.Holds, f.Copies = nil, nil, nil
		return json.Marshal(f)
	}
	copySizes := make([]int, len(f.Copies))
	copiesSum := 0
	for i, c := range f.Copies {
		b, err := json.Marshal(c)
		if err != nil {
			return plan{}, 0, err
		}
		copySizes[i] = len(b) + 1
		copiesSum += copySizes[i]
	}
	last, lastSum, err := entries(f.Last)
	if err != nil {
		return plan{}, 0, err
	}
	holds, holdsSum, err := entries(f.Holds)
	if err != nil {
		return plan{}, 0, err
	}
	headBytes, err := head(f)
	if err != nil {
		return plan{}, 0, err
	}
	total := func(nCopies, nLast, nHolds int) int64 {
		return int64(len(headBytes) + section(nCopies, copiesWrap, copiesSum) +
			section(nLast, lastWrap, lastSum) + section(nHolds, holdsWrap, holdsSum))
	}

	dropped := 0
	all := len(f.Copies)
	nCopies := all
	for nCopies > 0 && total(nCopies, len(last), len(holds)) > limit {
		copiesSum -= copySizes[all-nCopies]
		nCopies--
		dropped++
	}

	// Pacing is trusted only whole, so it goes whole.
	if len(last) > 0 && total(nCopies, len(last), len(holds)) > limit {
		dropped += len(last)
		last, lastSum = nil, 0
		f.Last = nil
		f.Clean = false
		if headBytes, err = head(f); err != nil {
			return plan{}, dropped, err
		}
	}

	if len(holds) > 0 && total(nCopies, len(last), len(holds)) > limit {
		n := dropSoonest(holds, func(n int) bool {
			holdsSum -= holds[n].size
			return total(nCopies, len(last), len(holds)-n-1) > limit
		})
		dropped += n
		holds = holds[n:]
	}
	size := total(nCopies, len(last), len(holds))
	if size > limit {
		return plan{}, dropped, fmt.Errorf(
			"state file needs %d bytes without its sections, limit %d",
			size,
			limit,
		)
	}
	return plan{
		head: headBytes, last: last, holds: holds, copies: f.Copies[all-nCopies:], size: size,
	}, dropped, nil
}

// dropSoonest sorts holds by when they end and returns how many, from the
// soonest, to leave out: it calls more after leaving out each one and stops
// when more says no.
func dropSoonest(holds []entry, more func(n int) bool) int {
	sort.Slice(holds, func(i, j int) bool {
		if !holds[i].at.Equal(holds[j].at) {
			return holds[i].at.Before(holds[j].at)
		}
		return holds[i].key < holds[j].key
	})
	n := 0
	for n < len(holds) {
		n++
		if !more(n - 1) {
			break
		}
	}
	return n
}
