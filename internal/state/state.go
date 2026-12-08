// Package state owns crawl-signer's state file: the lock that keeps two
// processes off it, the encoding, the size bound, and the atomic write.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	data, err := io.ReadAll(io.LimitReader(fh, s.limit+1))
	if err != nil {
		return File{}, false, err
	}
	if int64(len(data)) > s.limit {
		return File{}, false, fmt.Errorf("%w: larger than %d bytes", ErrBad, s.limit)
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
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

// Write replaces the file with f, leaving out what does not fit the limit,
// and returns how many copies, last-request entries and holds it left out.
// f's maps and slices are not modified.
func (s *Store) Write(f File) (int, error) {
	f.Version = Version
	f, dropped, err := fit(f, s.limit)
	if err != nil {
		return dropped, err
	}
	data, err := json.Marshal(f)
	if err != nil {
		return dropped, err
	}
	if int64(len(data)) > s.limit {
		return dropped, fmt.Errorf(
			"state file needs %d bytes without its sections, limit %d",
			len(data),
			s.limit,
		)
	}
	return dropped, s.replace(data)
}

func (s *Store) replace(data []byte) error {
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
	if _, err := tmp.Write(data); err != nil {
		return err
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
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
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
func fit(f File, limit int64) (File, int, error) {
	head := func(f File) (int, error) {
		f.Last, f.Holds, f.Copies = nil, nil, nil
		b, err := json.Marshal(f)
		return len(b), err
	}
	copySizes := make([]int, len(f.Copies))
	copiesSum := 0
	for i, c := range f.Copies {
		b, err := json.Marshal(c)
		if err != nil {
			return f, 0, err
		}
		copySizes[i] = len(b) + 1
		copiesSum += copySizes[i]
	}
	last, lastSum, err := entries(f.Last)
	if err != nil {
		return f, 0, err
	}
	holds, holdsSum, err := entries(f.Holds)
	if err != nil {
		return f, 0, err
	}
	headSize, err := head(f)
	if err != nil {
		return f, 0, err
	}
	total := func(nCopies, nLast, nHolds int) int64 {
		return int64(headSize + section(nCopies, copiesWrap, copiesSum) +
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
	f.Copies = f.Copies[all-nCopies:]

	// Pacing is trusted only whole, so it goes whole.
	if len(last) > 0 && total(nCopies, len(last), len(holds)) > limit {
		dropped += len(last)
		last, lastSum = nil, 0
		f.Last = nil
		f.Clean = false
		if headSize, err = head(f); err != nil {
			return f, dropped, err
		}
	}

	if len(holds) > 0 && total(nCopies, len(last), len(holds)) > limit {
		n := dropSoonest(holds, func(n int) bool {
			holdsSum -= holds[n].size
			return total(nCopies, len(last), len(holds)-n-1) > limit
		})
		dropped += n
		f.Holds = keep(holds[n:])
	}
	return f, dropped, nil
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

func keep(holds []entry) map[string]time.Time {
	kept := make(map[string]time.Time, len(holds))
	for _, h := range holds {
		kept[h.key] = h.at
	}
	return kept
}
