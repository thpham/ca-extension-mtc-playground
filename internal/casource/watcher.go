package casource

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/briantrzupek/ca-extension-merkle/internal/issuancelog"
	"github.com/briantrzupek/ca-extension-merkle/internal/revocation"
	"github.com/briantrzupek/ca-extension-merkle/internal/store"
)

// CheckpointCallback is called after each checkpoint is created.
type CheckpointCallback func(ctx context.Context, cpID int64, treeSize int64)

// WatcherConfig mirrors upstream watcher.Config.
type WatcherConfig struct {
	PollInterval           time.Duration
	CheckpointInterval     time.Duration
	BatchSize              int
	RevocationPollInterval time.Duration
}

// Watcher polls a CASource for new certificates and revocations,
// appends them to the issuance log, and creates periodic checkpoints.
// This is a thin reimplementation of the upstream watcher that accepts
// the CASource interface instead of *cadb.Adapter.
type Watcher struct {
	source CASource
	store  *store.Store
	log    *issuancelog.Log
	revMgr *revocation.Manager
	cfg    WatcherConfig
	logger *slog.Logger

	onCheckpoint    CheckpointCallback
	certsProcessed  atomic.Int64
	revocsProcessed atomic.Int64
}

// NewWatcher creates a generic watcher that works with any CASource.
func NewWatcher(
	source CASource,
	s *store.Store,
	ilog *issuancelog.Log,
	revMgr *revocation.Manager,
	cfg WatcherConfig,
	logger *slog.Logger,
) *Watcher {
	return &Watcher{
		source: source,
		store:  s,
		log:    ilog,
		revMgr: revMgr,
		cfg:    cfg,
		logger: logger,
	}
}

// OnCheckpoint registers a callback invoked after each checkpoint.
func (w *Watcher) OnCheckpoint(fn CheckpointCallback) {
	w.onCheckpoint = fn
}

// GetStats returns runtime statistics.
func (w *Watcher) GetStats() (certsProcessed, revocsProcessed int64) {
	return w.certsProcessed.Load(), w.revocsProcessed.Load()
}

// Run starts the polling loop. Blocks until ctx is cancelled.
func (w *Watcher) Run(ctx context.Context) error {
	certTicker := time.NewTicker(w.cfg.PollInterval)
	revocTicker := time.NewTicker(w.cfg.RevocationPollInterval)
	cpTicker := time.NewTicker(w.cfg.CheckpointInterval)
	defer certTicker.Stop()
	defer revocTicker.Stop()
	defer cpTicker.Stop()

	w.logger.Info("watcher started",
		"poll_interval", w.cfg.PollInterval,
		"checkpoint_interval", w.cfg.CheckpointInterval,
		"batch_size", w.cfg.BatchSize)

	for {
		select {
		case <-ctx.Done():
			w.logger.Info("watcher stopping")
			return ctx.Err()

		case <-certTicker.C:
			if err := w.pollCertificates(ctx); err != nil {
				w.logger.Error("poll certificates failed", "error", err)
			}

		case <-revocTicker.C:
			if err := w.pollRevocations(ctx); err != nil {
				w.logger.Error("poll revocations failed", "error", err)
			}

		case <-cpTicker.C:
			if err := w.createCheckpoint(ctx); err != nil {
				w.logger.Error("create checkpoint failed", "error", err)
			}
		}
	}
}

func (w *Watcher) pollCertificates(ctx context.Context) error {
	cursor, err := w.store.GetWatcherCursor(ctx)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			// First run — no cursor yet, start from epoch zero
			cursor = &store.WatcherCursor{
				LastCreatedAt: time.Time{},
				LastCertID:    "",
			}
		} else {
			return err
		}
	}

	certs, err := w.source.FetchNewCertificates(ctx, cursor.LastCreatedAt, cursor.LastCertID, w.cfg.BatchSize)
	if err != nil {
		return err
	}
	if len(certs) == 0 {
		return nil
	}

	count, newSize, err := w.log.AppendCertificates(ctx, certs)
	if err != nil {
		return err
	}

	last := certs[len(certs)-1]
	if err := w.store.UpdateWatcherCursor(ctx, last.CreatedDate, last.ID); err != nil {
		return err
	}

	w.certsProcessed.Add(int64(count))
	w.logger.Info("appended certificates", "count", count, "tree_size", newSize)
	return nil
}

func (w *Watcher) pollRevocations(ctx context.Context) error {
	events, err := w.source.FetchAllRevocations(ctx)
	if err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}

	count, err := w.revMgr.ProcessRevocations(ctx, events)
	if err != nil {
		return err
	}

	w.revocsProcessed.Add(int64(count))
	if count > 0 {
		w.logger.Info("processed revocations", "count", count)
	}
	return nil
}

func (w *Watcher) createCheckpoint(ctx context.Context) error {
	cp, err := w.log.CreateCheckpoint(ctx)
	if err != nil {
		return err
	}

	w.logger.Info("checkpoint created", "id", cp.ID, "tree_size", cp.TreeSize)

	if w.onCheckpoint != nil {
		w.onCheckpoint(ctx, cp.ID, cp.TreeSize)
	}
	return nil
}
