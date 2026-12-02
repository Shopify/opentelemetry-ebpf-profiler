// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	pm "go.opentelemetry.io/ebpf-profiler/processmanager"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestLoadBpfTraceBranchRecords(t *testing.T) {
	newTestTracer := func(t *testing.T) (*Tracer, uint16) {
		t.Helper()
		tr := &Tracer{
			tracePool:      newTracePool(),
			origins:        &originRegistry{},
			processManager: &pm.ProcessManager{},
		}
		origin, err := tr.origins.Register(&OriginEntry{
			Meta: &samples.TypeMetadata{
				SampleTypes:  []samples.SampleType{{Type: "samples", Unit: "count"}},
				AppendValues: samples.AppendFirstContextValue,
			},
		})
		require.NoError(t, err)
		return tr, origin
	}

	t.Run("frames branch records and Go labels", func(t *testing.T) {
		tr, origin := newTestTracer(t)

		frames := []uint64{0xffffffff81001000, 0x555555554100}
		lbrEntries := []support.LBREntry{
			{From: 0x555555554100, To: 0x555555554200, Flags: 0x1},
			{From: 0xffffffff81002000, To: 0x555555554300, Flags: 0x2 | (17 << 4)},
		}
		label := support.GolangLabel{}
		copy(label.Key[:], "k")
		copy(label.Val[:], "v")

		var data []byte
		data = append(data, pfunsafe.FromSlice(frames[:1])...)
		kernelEnd := uint16(len(data))
		data = append(data, pfunsafe.FromSlice(frames[1:])...)
		frameEnd := uint16(len(data))
		data = append(data, pfunsafe.FromSlice(lbrEntries)...)
		lbrEnd := uint16(len(data))
		data = append(data, pfunsafe.FromPointer(&label)...)
		goLabelEnd := uint16(len(data))

		header := support.Trace{
			Pid:               123,
			Origin:            origin,
			Kernel_frame_end:  kernelEnd,
			Frame_data_end:    frameEnd,
			Branch_record_end: lbrEnd,
			Golang_label_end:  goLabelEnd,
			Variable_data_end: uint16(len(data)),
			Num_frames:        1,
		}
		raw := append(pfunsafe.FromPointer(&header), data...)
		trace, err := tr.loadBpfTrace(raw)
		require.NoError(t, err)
		assert.Equal(t, frames[:1], trace.KernelFrames)
		assert.Equal(t, frames[1:], trace.FrameData)
		assert.Equal(t, lbrEntries, trace.LBR)
		assert.Equal(t, "v", trace.CustomLabels[libpf.Intern("k")].String())
	})

	t.Run("LBR-only AMD BRS trace", func(t *testing.T) {
		tr, origin := newTestTracer(t)

		lbrEntries := []support.LBREntry{
			{From: 0x7f0000001000, To: 0x7f0000001050, Flags: 0x1},
		}
		data := append([]byte(nil), pfunsafe.FromSlice(lbrEntries)...)
		header := support.Trace{
			Pid:               456,
			Origin:            origin,
			Branch_record_end: uint16(len(data)),
			Variable_data_end: uint16(len(data)),
		}
		raw := append(pfunsafe.FromPointer(&header), data...)
		trace, err := tr.loadBpfTrace(raw)
		require.NoError(t, err)
		assert.Empty(t, trace.KernelFrames)
		assert.Empty(t, trace.FrameData)
		assert.Equal(t, lbrEntries, trace.LBR)
	})

	t.Run("misaligned branch record section rejected", func(t *testing.T) {
		tr, origin := newTestTracer(t)

		data := make([]byte, 16) // not a multiple of sizeof(LBREntry) == 24
		header := support.Trace{
			Pid:               789,
			Origin:            origin,
			Branch_record_end: uint16(len(data)),
			Variable_data_end: uint16(len(data)),
		}
		raw := append(pfunsafe.FromPointer(&header), data...)
		_, err := tr.loadBpfTrace(raw)
		require.ErrorIs(t, err, errRecordUnexpectedSize)
	})
}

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
