// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

type stubIntervals struct {
	pidCleanup time.Duration
}

func (s stubIntervals) MonitorInterval() time.Duration       { return time.Hour }
func (s stubIntervals) TracePollInterval() time.Duration     { return time.Hour }
func (s stubIntervals) PIDCleanupInterval() time.Duration    { return s.pidCleanup }
func (s stubIntervals) ExecutableUnloadDelay() time.Duration { return time.Hour }

func TestProcessPIDEventsRecoversPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tr := &Tracer{
		pidEvents: make(chan libpf.PIDTID, 4),
		intervals: stubIntervals{pidCleanup: time.Hour},
	}

	panicEvent := libpf.PIDTID(uint64(101)<<32 | 101)
	nextEvent := libpf.PIDTID(uint64(202)<<32 | 202)

	var (
		mu   sync.Mutex
		seen []libpf.PIDTID
	)
	doneNext := make(chan struct{})

	var wg sync.WaitGroup
	wg.Go(func() {
		tr.processPIDEventsWith(ctx, func(pidTid libpf.PIDTID) {
			mu.Lock()
			seen = append(seen, pidTid)
			mu.Unlock()
			if pidTid == panicEvent {
				panic("simulated parser panic")
			}
			if pidTid == nextEvent {
				close(doneNext)
			}
		}, func() {})
	})

	tr.pidEvents <- panicEvent
	tr.pidEvents <- nextEvent

	select {
	case <-doneNext:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for subsequent PID event after panic")
	}

	cancel()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []libpf.PIDTID{panicEvent, nextEvent}, seen)
}
