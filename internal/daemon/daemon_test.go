package daemon

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRunStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	e := Run(ctx, time.Millisecond, func(context.Context) error {
		calls++
		if calls >= 3 {
			cancel()
		}
		return nil
	}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if calls < 3 {
		t.Fatalf("calls=%d want >=3", calls)
	}
}

func TestRunReportsErrorsAndContinues(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	var errs []error
	e := Run(ctx, time.Millisecond, func(context.Context) error {
		calls++
		if calls <= 2 {
			return errors.New("provider down")
		}
		cancel()
		return nil
	}, func(err error) { errs = append(errs, err) })
	if e != nil {
		t.Fatal(e)
	}
	if len(errs) != 2 {
		t.Fatalf("onError got %d errors, want 2", len(errs))
	}
}

func TestRunRejectsBadArgs(t *testing.T) {
	if e := Run(context.Background(), 0, func(context.Context) error { return nil }, nil); e == nil {
		t.Fatal("expected error for zero interval")
	}
	if e := Run(context.Background(), time.Second, nil, nil); e == nil {
		t.Fatal("expected error for nil reconcile")
	}
}
