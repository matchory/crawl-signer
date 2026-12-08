package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/matchory/crawl-signer/internal/config"
	"github.com/matchory/crawl-signer/internal/metrics"
	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/state"
)

// stateUnit is how often the state files are written while crawl-signer
// runs, at most.
const stateUnit = 10 * time.Second

// copiesEvery is the least time between two writes of the copies: with a
// large cache, a write every tick would be megabytes a second.
const copiesEvery = time.Minute

// copiesSuffix names the file beside state_file that keeps the robots.txt
// copies: state_file is written for every new hold, and the copies, much
// larger, needn't be written with it.
const copiesSuffix = ".robots"

// persister keeps the pacer's state in state_file, and the cache's copies in
// the file beside it.
type persister struct {
	pacing *state.Store
	copies *state.Store
	cache  *robots.Cache
	pacer  *robots.Pacer
	m      *metrics.Metrics
	path   string
	agent  string
	// What the state file's pacing is read against.
	maxDelay time.Duration
	// shared says that a pacing store keeps holds and pacing: state_file
	// is read for its holds, and not written.
	shared bool
	now    func() time.Time
	// What the last writes that replaced the files held, so a tick writes
	// only for a change.
	holds      map[string]time.Time
	generation uint64
	copiesAt   time.Time
}

// openState restores from cfg.StateFile and the copies file beside it, and
// writes the startup snapshot; nil, nil without a state_file. With a pacing
// store, holds and pacing are kept there, and state_file is only read, for
// the holds it had from before, which pacer takes up for the store; only the
// copies file is written.
func openState(
	cfg config.Config,
	cache *robots.Cache,
	pacer *robots.Pacer,
	m *metrics.Metrics,
	now func() time.Time,
) (*persister, error) {
	if cfg.StateFile == "" {
		return nil, nil //nolint:nilnil // without a state_file there is nothing to keep, and no error.
	}
	copiesPath := cfg.StateFile + copiesSuffix
	pacing, err := state.Open(cfg.StateFile, state.PacingLimit)
	if err != nil {
		return nil, fmt.Errorf("state_file %s: %w", cfg.StateFile, err)
	}
	copies, err := state.Open(copiesPath, state.CopiesLimit(cfg.RobotsCacheBytes))
	if err != nil {
		_ = pacing.Close()
		return nil, fmt.Errorf("state_file %s: %w", copiesPath, err)
	}
	p := &persister{
		pacing:   pacing,
		copies:   copies,
		cache:    cache,
		pacer:    pacer,
		m:        m,
		path:     cfg.StateFile,
		agent:    cfg.RobotsAgent,
		maxDelay: time.Duration(cfg.MaxCrawlDelaySeconds) * time.Second,
		now:      now,
	}

	pf, pFound, err := read(pacing, cfg.StateFile)
	if err != nil {
		p.release()
		return nil, err
	}
	if cfg.PacingStore != nil {
		// Read once, for its holds; the pacing store keeps them from now on.
		p.shared = true
		if err := pacing.Close(); err != nil {
			slog.Warn("state_file's lock not released", "path", cfg.StateFile, "err", err)
		}
		p.pacing = nil
	}
	cf, cFound, err := read(copies, copiesPath)
	if err != nil {
		p.release()
		return nil, err
	}
	if pFound || cFound {
		p.restore(pf, pFound, cf, cFound, now())
	}
	// What was restored is in the copies file already.
	p.generation, p.copiesAt = cache.Generation(), now()

	if p.pacing == nil {
		return p, nil
	}
	// Replaces a clean snapshot, so a crash before the next write can't
	// restore pacing older than this run's requests. Not durable is not
	// enough: a power loss could bring the clean snapshot back.
	if err := p.writePacing(now(), false); err != nil {
		p.release()
		return nil, fmt.Errorf("state_file %s: %w", cfg.StateFile, err)
	}
	return p, nil
}

// read reads a state file, as Store.Read does; a file whose contents are
// ignored is not found, with a warning.
func read(s *state.Store, path string) (state.File, bool, error) {
	f, found, err := s.Read()
	switch {
	case errors.Is(err, state.ErrBad):
		slog.Warn("state_file's contents are ignored", "path", path, "err", err)
		return state.File{}, false, nil
	case err != nil:
		return state.File{}, false, fmt.Errorf("state_file %s: %w", path, err)
	}
	return f, found, nil
}

// restore takes up the pacing file pf and the copies file cf, those found:
// holds always, as they only make crawl-signer more cautious; pacing only from
// a recent clean snapshot, which has every request let through, and from when
// its run paced the origins it has none for; copies only if parsed as this
// crawl-signer would parse them.
func (p *persister) restore(pf state.File, pFound bool, cf state.File, cFound bool, now time.Time) {
	clean, paced, holds, reason := false, 0, 0, ""
	switch {
	case pFound && p.shared:
		// The store keeps pacing; the holds go to it.
		holds = p.pacer.RestoreHolds(pf.Holds)
		reason = "kept in the pacing store"
	case pFound:
		clean = pf.Clean
		switch {
		case !pf.Clean:
			reason = "crash snapshot"
		case now.Sub(pf.Written) >= p.maxDelay:
			// It may predate a run without the file, whose requests it
			// lacks; and its last requests are past the cap anyway.
			reason = "older than max_crawl_delay_seconds"
		case pf.MaxCrawlDelay < p.maxDelay:
			// An origin the old cap forgot may be within the new one.
			paced = p.pacer.RestoreLast(pf.Last, time.Time{})
			reason = "written under a lower max_crawl_delay_seconds"
		default:
			paced = p.pacer.RestoreLast(pf.Last, pf.Unseen)
		}
		holds = p.pacer.RestoreHolds(pf.Holds)
	}

	copies := 0
	if cFound && cf.RobotsAgent == p.agent && cf.CrawlSigner == version {
		copies = p.cache.Restore(cf.Copies, cf.Written)
	}

	attrs := []any{"clean", clean, "paced", paced, "holds", holds, "copies", copies}
	if reason != "" {
		attrs = append(attrs, "pacing", reason)
	}
	slog.Info("state restored", attrs...)
}

// tick is the periodic write, when due: of the pacing for a new or longer
// hold at once, of the copies once copiesEvery has passed since they were
// last written. A hold that has only ended is no change: the file's copy of
// it has ended too.
func (p *persister) tick() {
	now := p.now()
	if p.cache.Generation() != p.generation && now.Sub(p.copiesAt) >= copiesEvery {
		logWrite(p.path+copiesSuffix, p.writeCopies(now))
	}
	if p.pacing != nil && newHold(p.pacer.Holds(), p.holds) {
		logWrite(p.path, p.writePacing(now, false))
	}
}

// logWrite logs how a periodic write went.
func logWrite(path string, err error) {
	switch {
	case errors.Is(err, state.ErrNotDurable):
		slog.Warn("state_file written, but a power loss may undo it", "path", path, "err", err)
	case err != nil:
		slog.Error("state_file not written; the next tick tries again", "path", path, "err", err)
	}
}

// newHold says whether holds has a hold that written lacks or ends earlier.
func newHold(holds, written map[string]time.Time) bool {
	for k, t := range holds {
		if w, ok := written[k]; !ok || !w.Equal(t) {
			return true
		}
	}
	return false
}

// start ticks every stateUnit from a goroutine of its own, off the request path,
// and returns what stops it: with clean, after the last tick, the shutdown
// writes follow; without, the locks are released and the files left as after
// a crash. Only the first call of what it returns does anything, so a
// deferred one may follow a graceful one. A nil p has nothing to start.
func (p *persister) start(ctx context.Context) func(clean bool) {
	if p == nil {
		return func(bool) {}
	}
	// Its own cancel: ticks go on while the servers stop after ctx ends.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(stateUnit)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				p.tick()
			}
		}
	}()
	stopped := false
	return func(clean bool) {
		if stopped {
			return
		}
		stopped = true
		cancel()
		<-done
		if clean {
			p.shutdown(p.now())
		} else {
			p.release()
		}
	}
}

// shutdown writes the copies if they changed, then closes the pacer and
// writes the clean pacing, unless a pacing store keeps it, and closes the
// stores.
func (p *persister) shutdown(now time.Time) {
	if p.cache.Generation() != p.generation {
		logShutdown(p.path+copiesSuffix, p.writeCopies(now), "older robots.txt copies")
	}
	if p.pacing != nil {
		// A handler still running after a forced stop can then let no
		// request out that the snapshot misses.
		p.pacer.Close()
		logShutdown(p.path, p.writePacing(now, true), "no pacing")
	}
	p.release()
}

// logShutdown logs how a shutdown write went; lost is what the next start
// restores when it failed.
func logShutdown(path string, err error, lost string) {
	switch {
	case errors.Is(err, state.ErrNotDurable):
		slog.Warn("state_file written at shutdown, but a power loss may undo it",
			"path", path, "err", err)
	case err != nil:
		slog.Error("state_file not written at shutdown; the next start restores "+lost,
			"path", path, "err", err)
	}
}

// release closes the stores without a write: the pacing file keeps its last
// snapshot, which is never clean, as after a crash. Call it, or shutdown,
// once.
func (p *persister) release() {
	for _, s := range []*state.Store{p.pacing, p.copies} {
		if s == nil {
			continue
		}
		if err := s.Close(); err != nil {
			slog.Warn("state_file's lock not released", "path", p.path, "err", err)
		}
	}
}

// writePacing replaces state_file with the pacer's holds; with its last
// requests only when clean, as only a clean one's pacing is read. An error
// wrapping state.ErrNotDurable has replaced the file all the same.
func (p *persister) writePacing(now time.Time, clean bool) error {
	f := state.File{
		Clean:         clean,
		Written:       now,
		MaxCrawlDelay: p.maxDelay,
		Holds:         p.pacer.Holds(),
	}
	if clean {
		f.Last, f.Unseen = p.pacer.Last(), p.pacer.Unseen()
	}
	w, err := p.write(p.pacing, f)
	if err != nil && !errors.Is(err, state.ErrNotDurable) {
		return err
	}
	// Only the holds the file has: one left out is written again at the
	// next tick.
	p.holds = w.Holds
	return err
}

// writeCopies replaces the copies file with a snapshot of the cache. An
// error wrapping state.ErrNotDurable has replaced the file all the same.
func (p *persister) writeCopies(now time.Time) error {
	// Before the copies are taken, so a change meanwhile is written next.
	generation := p.cache.Generation()
	_, err := p.write(p.copies, state.File{
		Written:     now,
		RobotsAgent: p.agent,
		CrawlSigner: version,
		Copies:      p.cache.Snapshot(),
	})
	if err != nil && !errors.Is(err, state.ErrNotDurable) {
		return err
	}
	p.generation, p.copiesAt = generation, now
	return err
}

// write writes f to s, and counts and logs what that left out.
func (p *persister) write(s *state.Store, f state.File) (state.Written, error) {
	w, err := s.Write(f)
	p.m.StateWrite(err == nil)
	if w.Dropped > 0 && (err == nil || errors.Is(err, state.ErrNotDurable)) {
		p.m.StateDropped(w.Dropped)
		slog.Warn("state_file left out entries to fit its size bound", "dropped", w.Dropped)
	}
	return w, err
}
