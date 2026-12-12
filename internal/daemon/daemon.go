// Package daemon runs periodic reconciliation passes. A failed pass is
// reported to onError and the loop continues on the next tick; only
// context cancellation (or a non-positive interval) stops it.
package daemon

import (
	"context"
	"fmt"
	"time"
)

func Run(ctx context.Context, interval time.Duration, reconcile func(context.Context) error, onError func(error)) error {
	if interval <= 0 {
		return fmt.Errorf("daemon interval must be positive")
	}
	if reconcile == nil {
		return fmt.Errorf("daemon reconcile function is required")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if e := reconcile(ctx); e != nil && ctx.Err() == nil && onError != nil {
			onError(e)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
