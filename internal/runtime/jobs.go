package runtime

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	maxJobHistory   = 32
	maxRequestIDLen = 128
	maxJobSourceLen = 64
)

// JobReporter lets a running worker emit structured progress updates.
type JobReporter interface {
	Progress(phase string, done, total int, message string)
}

type jobRecord struct {
	snap        v1.JobSnapshot
	cancel      context.CancelFunc
	doneCh      chan struct{}
	fingerprint string
}

// JobManager serializes active manual jobs, deduplicates retries by requestId,
// and coordinates graceful cancellation waiting for true worker termination.
type JobManager struct {
	bus  *EventBus
	logs *LogRing

	mu      sync.Mutex
	counter int64
	active  *jobRecord
	last    *v1.JobSnapshot
	history []v1.JobSnapshot
	byID    map[string]*jobRecord
	byReqID map[string]*jobRecord
}

// NewJobManager constructs a JobManager connected to bus.
func NewJobManager(bus *EventBus) *JobManager {
	return &JobManager{
		bus:     bus,
		byID:    make(map[string]*jobRecord),
		byReqID: make(map[string]*jobRecord),
	}
}

// SetLogs attaches a structured logger for job lifecycle diagnostics.
func (m *JobManager) SetLogs(l *LogRing) {
	m.mu.Lock()
	m.logs = l
	m.mu.Unlock()
}

// Start launches an async job. Identical requestId + fingerprint returns the existing job idempotently.
// Same requestId with different payload returns VERSION_CONFLICT/VALIDATION_FAILED.
func (m *JobManager) Start(
	kind, source, requestID, fingerprint string,
	worker func(ctx context.Context, rep JobReporter) (any, error),
) (v1.JobSnapshot, error) {
	return m.startWithAdmission(kind, source, requestID, fingerprint, nil, worker)
}

// admit runs under m.mu only for a new job. It must not block or call back into m.
// In particular a requestId replay never acquires the scheduled-task guard.
func (m *JobManager) startWithAdmission(
	kind, source, requestID, fingerprint string,
	admit func() error,
	worker func(ctx context.Context, rep JobReporter) (any, error),
) (v1.JobSnapshot, error) {
	m.mu.Lock()
	if len(requestID) > maxRequestIDLen {
		requestID = requestID[:maxRequestIDLen]
	}
	if len(source) > maxJobSourceLen {
		source = source[:maxJobSourceLen]
	}
	if requestID != "" {
		if existing, ok := m.byReqID[requestID]; ok {
			if existing.fingerprint != fingerprint {
				m.mu.Unlock()
				return v1.JobSnapshot{}, v1.NewAPIError(v1.ErrCodePlanConflict, "requestId reused with different request parameters", false, nil)
			}
			snap := existing.snap
			m.mu.Unlock()
			return snap, nil
		}
	}
	if m.active != nil {
		activeID := m.active.snap.JobID
		m.mu.Unlock()
		return v1.JobSnapshot{}, v1.NewAPIError(v1.ErrCodeJobBusy, "another job is already running", true, map[string]any{"activeJobId": activeID})
	}

	if admit != nil {
		if err := admit(); err != nil {
			m.mu.Unlock()
			return v1.JobSnapshot{}, err
		}
	}
	m.counter++
	jobID := fmt.Sprintf("job-%04d", m.counter)
	if source == "" {
		source = "api"
	}
	now := time.Now().UTC()
	ctx, cancel := context.WithCancel(context.Background())

	rec := &jobRecord{
		snap: v1.JobSnapshot{
			JobID:     jobID,
			RequestID: requestID,
			Kind:      kind,
			Source:    source,
			Status:    v1.JobRunning,
			Seq:       1,
			Phase:     "starting",
			StartedAt: now,
			UpdatedAt: now,
		},
		cancel:      cancel,
		doneCh:      make(chan struct{}),
		fingerprint: fingerprint,
	}
	m.active = rec
	m.byID[jobID] = rec
	if requestID != "" {
		m.byReqID[requestID] = rec
	}
	initial := rec.snap
	logs := m.logs
	m.mu.Unlock()

	if m.bus != nil {
		m.bus.Publish("job.started", jobID, initial)
	}
	if logs != nil {
		logs.Info("jobs", fmt.Sprintf("Started %s job %s", kind, jobID), map[string]any{
			"jobId":  jobID,
			"kind":   kind,
			"source": source,
		})
	}

	go m.runWorker(ctx, rec, worker)
	return initial, nil
}

func (m *JobManager) runWorker(ctx context.Context, rec *jobRecord, worker func(context.Context, JobReporter) (any, error)) {
	defer rec.cancel()
	rep := &jobReporter{mgr: m, rec: rec}
	var report any
	var err error
	func() {
		defer func() {
			if pv := recover(); pv != nil {
				err = fmt.Errorf("job worker panic: %v", pv)
			}
		}()
		report, err = worker(ctx, rep)
	}()

	m.mu.Lock()
	now := time.Now().UTC()
	rec.snap.Seq++
	rec.snap.UpdatedAt = now
	rec.snap.CompletedAt = now
	rec.snap.Report = report

	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			rec.snap.Status = v1.JobCanceled
			rec.snap.Phase = "canceled"
			rec.snap.Message = "Job canceled"
		} else {
			rec.snap.Status = v1.JobFailed
			rec.snap.Phase = "failed"
			var apiErr *v1.APIError
			if errors.As(err, &apiErr) {
				rec.snap.Error = apiErr
				rec.snap.Message = apiErr.Message
			} else {
				rec.snap.Error = v1.NewAPIError(v1.ErrCodeInternalError, err.Error(), false, nil)
				rec.snap.Message = err.Error()
			}
		}
	} else {
		rec.snap.Status = v1.JobCompleted
		rec.snap.Phase = "completed"
		rec.snap.Message = "Completed"
	}

	finalSnap := rec.snap
	if m.active == rec {
		m.active = nil
	}
	cp := finalSnap
	m.last = &cp
	m.history = append([]v1.JobSnapshot{finalSnap}, m.history...)
	if len(m.history) > maxJobHistory {
		m.history = m.history[:maxJobHistory]
	}
	// Prune lookup maps so completed JobSnapshots (and their Reports) never grow unboundedly.
	keepIDs := make(map[string]bool, len(m.history)+1)
	if m.active != nil {
		keepIDs[m.active.snap.JobID] = true
	}
	for _, h := range m.history {
		keepIDs[h.JobID] = true
	}
	for id, r := range m.byID {
		if !keepIDs[id] {
			delete(m.byID, id)
			if r.snap.RequestID != "" {
				delete(m.byReqID, r.snap.RequestID)
			}
		}
	}
	close(rec.doneCh)
	logs := m.logs
	m.mu.Unlock()

	if m.bus != nil {
		evType := "job." + string(finalSnap.Status)
		m.bus.Publish(evType, finalSnap.JobID, finalSnap)
	}
	if logs != nil {
		fields := map[string]any{
			"jobId":      finalSnap.JobID,
			"kind":       finalSnap.Kind,
			"source":     finalSnap.Source,
			"status":     string(finalSnap.Status),
			"durationMs": finalSnap.CompletedAt.Sub(finalSnap.StartedAt).Milliseconds(),
		}
		if finalSnap.Status == v1.JobFailed {
			fields["error"] = finalSnap.Message
			logs.Warn("jobs", fmt.Sprintf("Job %s (%s) failed: %s", finalSnap.JobID, finalSnap.Kind, finalSnap.Message), fields)
		} else {
			logs.Info("jobs", fmt.Sprintf("Job %s (%s) %s", finalSnap.JobID, finalSnap.Kind, finalSnap.Status), fields)
		}
	}
}

// Cancel requests graceful cancellation of jobID (or the active job if jobID is empty).
func (m *JobManager) Cancel(jobID string) (v1.JobSnapshot, error) {
	m.mu.Lock()
	var rec *jobRecord
	if jobID == "" {
		rec = m.active
	} else {
		rec = m.byID[jobID]
	}
	if rec == nil {
		m.mu.Unlock()
		return v1.JobSnapshot{}, v1.NewAPIError(v1.ErrCodeNotFound, "job not found", false, nil)
	}
	if rec.snap.Status == v1.JobRunning {
		rec.snap.Status = v1.JobCanceling
		rec.snap.Phase = "canceling"
		rec.snap.Seq++
		rec.snap.UpdatedAt = time.Now().UTC()
		rec.cancel()
		snap := rec.snap
		m.mu.Unlock()
		if m.bus != nil {
			m.bus.Publish("job.canceling", snap.JobID, snap)
		}
		return snap, nil
	}
	snap := rec.snap
	m.mu.Unlock()
	return snap, nil
}

// WaitAll cancels any active job and waits up to timeout for clean exit during daemon shutdown.
func (m *JobManager) WaitAll(timeout time.Duration) {
	m.mu.Lock()
	active := m.active
	if active != nil {
		active.cancel()
	}
	m.mu.Unlock()
	if active == nil {
		return
	}
	select {
	case <-active.doneCh:
	case <-time.After(timeout):
	}
}

// Get returns a snapshot of jobID.
func (m *JobManager) Get(jobID string) (v1.JobSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byID[jobID]
	if !ok {
		return v1.JobSnapshot{}, false
	}
	return rec.snap, true
}

// List returns active + recent jobs.
func (m *JobManager) List() []v1.JobSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []v1.JobSnapshot
	if m.active != nil {
		out = append(out, m.active.snap)
	}
	out = append(out, m.history...)
	return out
}

// CurrentState returns pointers to the active job (if any) and last completed job.
func (m *JobManager) CurrentState() (active *v1.JobSnapshot, last *v1.JobSnapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil {
		cp := m.active.snap
		active = &cp
	}
	if m.last != nil {
		cp := *m.last
		last = &cp
	}
	return active, last
}

type jobReporter struct {
	mgr *JobManager
	rec *jobRecord
}

func isTerminalJobStatus(st v1.JobStatus) bool {
	return st == v1.JobCompleted || st == v1.JobFailed || st == v1.JobCanceled
}

func (r *jobReporter) Progress(phase string, done, total int, message string) {
	r.mgr.mu.Lock()
	if isTerminalJobStatus(r.rec.snap.Status) || r.rec.snap.Status == v1.JobCanceling {
		r.mgr.mu.Unlock()
		return
	}
	r.rec.snap.Seq++
	r.rec.snap.Phase = phase
	r.rec.snap.Done = done
	r.rec.snap.Total = total
	r.rec.snap.Message = message
	r.rec.snap.UpdatedAt = time.Now().UTC()
	snap := r.rec.snap
	r.mgr.mu.Unlock()

	if r.mgr.bus != nil {
		r.mgr.bus.Publish("job.progress", snap.JobID, snap)
	}
}
