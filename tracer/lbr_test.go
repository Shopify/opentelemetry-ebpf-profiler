// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestEmbeddedUnwindStopLBRSeparation(t *testing.T) {
	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err)

	job := ProgLoaderHelper{ProgID: uint32(support.ProgUnwindStop), Name: "unwind_stop", Enable: true}
	perfSpec, err := progSpecForJob(coll, job, cebpf.PerfEvent, "perf")
	require.NoError(t, err)
	assert.Equal(t, cebpf.PerfEvent, perfSpec.Type)

	kprobeSpec, err := progSpecForJob(coll, job, cebpf.Kprobe, "kprobe")
	require.NoError(t, err)
	assert.Equal(t, cebpf.Kprobe, kprobeSpec.Type)

	hasReadBranchRecords := func(spec *cebpf.ProgramSpec) bool {
		for i := range spec.Instructions {
			ins := &spec.Instructions[i]
			if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnReadBranchRecords {
				return true
			}
		}
		return false
	}

	assert.True(t, hasReadBranchRecords(perfSpec), "perf_unwind_stop should call bpf_read_branch_records")
	assert.False(t, hasReadBranchRecords(kprobeSpec), "kprobe_unwind_stop must not call bpf_read_branch_records")
}
