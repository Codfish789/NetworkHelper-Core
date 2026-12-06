package runtime

import (
	"context"
	"sync"
)

// MutationCoordinator serializes all hosts/probe/apply state mutations across manual jobs,
// background Scheduler ticks, IPAutoUpdate refreshes, and Cloud Subscription auto-applies
// so concurrent pipelines never collide on hosts digests or duplicate network probes.
type MutationCoordinator struct {
	mu     sync.Mutex
	sem    chan struct{}
	holder string
}

// NewMutationCoordinator creates a single-flight mutation coordinator.
func NewMutationCoordinator() *MutationCoordinator {
	return &MutationCoordinator{
		sem: make(chan struct{}, 1),
	}
}

// Do executes fn exclusively while honoring ctx cancellation if waiting for an active mutation.
func (c *MutationCoordinator) Do(ctx context.Context, source string, fn func() error) error {
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	c.mu.Lock()
	c.holder = source
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.holder = ""
		c.mu.Unlock()
		<-c.sem
	}()
	return fn()
}

// ActiveSource returns the source currently holding the mutation lock (or empty string if idle).
func (c *MutationCoordinator) ActiveSource() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.holder
}
