// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

import (
	"testing"

	lru "github.com/elastic/go-freelru"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/support"
)

func newTestProcessManagerWithMappings(
	t *testing.T,
	pid libpf.PID,
	meta process.Meta,
	mappings []Mapping,
	handler LBRHandler,
) (*ProcessManager, *traceCapture) {
	t.Helper()

	frameCache, err := lru.New[frameCacheKey, libpf.Frames](1024, hashFrameCacheKey)
	require.NoError(t, err)

	// Build mappingsByVaddr sorted by runtime Vaddr, matching SynchronizeProcess.
	byVaddr := make([]int, len(mappings))
	for i := range byVaddr {
		byVaddr[i] = i
	}
	for i := 1; i < len(byVaddr); i++ {
		for j := i; j > 0 && mappings[byVaddr[j-1]].Vaddr > mappings[byVaddr[j]].Vaddr; j-- {
			byVaddr[j-1], byVaddr[j] = byVaddr[j], byVaddr[j-1]
		}
	}

	capture := &traceCapture{}
	pm := &ProcessManager{
		frameCache:    frameCache,
		traceReporter: capture,
		lbrHandler:    handler,
		pidToProcessInfo: map[libpf.PID]*processInfo{
			pid: {
				meta:            meta,
				mappings:        mappings,
				mappingsByVaddr: byVaddr,
			},
		},
	}
	return pm, capture
}

func makeTestMapping(fileName string, fileIDByte byte, vaddr, elfStart libpf.Address, length uint64) Mapping {
	fid := libpf.NewFileID(uint64(fileIDByte), uint64(fileIDByte))
	fmf := libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
		FileID:   fid,
		FileName: libpf.Intern(fileName),
	})
	fm := libpf.NewFrameMapping(libpf.FrameMappingData{
		File:  fmf,
		Start: elfStart,
		End:   elfStart + libpf.Address(length),
	})
	return Mapping{
		Vaddr:        vaddr,
		Length:       length,
		FrameMapping: fm,
	}
}

func TestHandleTraceLBRHandlerNilPreservesUpstreamFrames(t *testing.T) {
	const pid = libpf.PID(4242)

	appMap := makeTestMapping("/usr/bin/app", 0x11, 0x555555554000, 0x1000, 0x4000)
	libMap := makeTestMapping("/usr/lib/libfoo.so", 0x22, 0x7f0000000000, 0x2000, 0x8000)

	pm, capture := newTestProcessManagerWithMappings(
		t, pid, process.Meta{Executable: libpf.Intern("/usr/bin/app")},
		[]Mapping{libMap, appMap}, nil,
	)

	ev := &traceEvent{
		PID:  pid,
		Comm: libpf.NewCommFromString("worker"),
		BranchRecords: []support.LBREntry{
			// Kernel -> user: skipped by upstream appendLBRFrames (both must be valid user).
			{From: 0xffffffff81001234, To: 0x555555554100, Flags: 0x1},
			// User -> user (app -> libfoo): kept as [from, to] LBRFrame pair.
			{From: 0x555555554200, To: 0x7f0000000500, Flags: 0x2},
			// User -> unmapped: skipped.
			{From: 0x555555554300, To: 0x00000000deadbeef, Flags: 0x1},
			// User -> user (within libfoo): kept in capture order.
			{From: 0x7f0000000600, To: 0x7f0000000700, Flags: 0x0},
		},
	}

	trace := pm.handleDecodedTrace(ev, nil)
	require.Len(t, capture.traces, 1)
	require.Same(t, trace, capture.traces[0])

	// Expect 2 valid pairs -> 4 LBRFrame entries in exact capture order.
	require.Len(t, trace.Frames, 4)

	f0 := trace.Frames[0].Value()
	assert.Equal(t, libpf.LBRFrame, f0.Type)
	assert.Equal(t, libpf.AddressOrLineno(0x1200), f0.AddressOrLineno)
	assert.Equal(t, appMap.FrameMapping, f0.Mapping)

	f1 := trace.Frames[1].Value()
	assert.Equal(t, libpf.LBRFrame, f1.Type)
	assert.Equal(t, libpf.AddressOrLineno(0x2500), f1.AddressOrLineno)
	assert.Equal(t, libMap.FrameMapping, f1.Mapping)

	f2 := trace.Frames[2].Value()
	assert.Equal(t, libpf.LBRFrame, f2.Type)
	assert.Equal(t, libpf.AddressOrLineno(0x2600), f2.AddressOrLineno)
	assert.Equal(t, libMap.FrameMapping, f2.Mapping)

	f3 := trace.Frames[3].Value()
	assert.Equal(t, libpf.LBRFrame, f3.Type)
	assert.Equal(t, libpf.AddressOrLineno(0x2700), f3.AddressOrLineno)
	assert.Equal(t, libMap.FrameMapping, f3.Mapping)
}

func TestHandleTraceLBRHandlerPreservesFlagsAndSkipsTraceFrames(t *testing.T) {
	const pid = libpf.PID(9001)
	const (
		flagMispred   uint64 = 1 << 0
		flagPredicted uint64 = 1 << 1
		flagCycles42  uint64 = 42 << 4
	)

	appMap := makeTestMapping("/usr/bin/ruby", 0x33, 0x555555554000, 0x1000, 0x4000)
	libMap := makeTestMapping("/usr/lib/libruby.so", 0x44, 0x7f1000000000, 0x3000, 0x8000)

	wantMeta := process.Meta{
		Executable:  libpf.Intern("/usr/bin/ruby"),
		ContainerID: libpf.Intern("ctr-1234"),
		ExtraMeta: map[libpf.String]string{
			libpf.Intern("k8s.pod.name"): "web-0",
		},
	}

	var gotPID libpf.PID
	var gotComm libpf.String
	var gotMeta process.Meta
	var gotEntries []ResolvedLBREntry
	calls := 0

	handler := func(p libpf.PID, comm libpf.String, meta process.Meta, entries []ResolvedLBREntry) {
		calls++
		gotPID = p
		gotComm = comm
		gotMeta = meta
		gotEntries = append([]ResolvedLBREntry(nil), entries...)
	}

	pm, capture := newTestProcessManagerWithMappings(
		t, pid, wantMeta, []Mapping{libMap, appMap}, handler,
	)

	ev := &traceEvent{
		PID:  pid,
		Comm: libpf.NewCommFromString("ruby-worker"),
		BranchRecords: []support.LBREntry{
			// 0: Kernel -> user (external source -> internal target): KEPT with invalid FromMapping.
			{From: 0xffffffff8100abcd, To: 0x555555554150, Flags: flagMispred | flagCycles42},
			// 1: Unmapped user -> valid user (external source -> internal target): KEPT with invalid FromMapping.
			{From: 0x0000000012340000, To: 0x7f1000000400, Flags: flagPredicted},
			// 2: Valid user -> valid user (cross-mapping): KEPT with both ELF VAs and mappings.
			{From: 0x555555554220, To: 0x7f1000000880, Flags: flagMispred},
			// 3: Valid user -> kernel: SKIPPED.
			{From: 0x555555554300, To: 0xffffffff81009999, Flags: flagPredicted},
			// 4: Kernel -> kernel: SKIPPED.
			{From: 0xffffffff81001000, To: 0xffffffff81002000, Flags: flagMispred},
			// 5: Valid user -> unmapped: SKIPPED.
			{From: 0x7f1000000100, To: 0x00000000bad00000, Flags: flagPredicted},
			// 6: Unmapped -> unmapped: SKIPPED.
			{From: 0x00000000bad00001, To: 0x00000000bad00002, Flags: 0},
			// 7: Valid user -> valid user (same mapping): KEPT last, preserving capture order.
			{From: 0x7f1000001000, To: 0x7f1000001040, Flags: flagPredicted | (100 << 4)},
		},
	}

	trace := pm.handleDecodedTrace(ev, nil)
	require.Len(t, capture.traces, 1)
	require.Same(t, trace, capture.traces[0])

	// Zero LBRFrame entries must be added to trace.Frames when LBRHandler is set.
	assert.Empty(t, trace.Frames)

	require.Equal(t, 1, calls)
	assert.Equal(t, pid, gotPID)
	assert.Equal(t, libpf.Intern("ruby-worker"), gotComm)
	assert.Equal(t, wantMeta, gotMeta)

	require.Len(t, gotEntries, 4)

	// Entry 0: kernel -> app (external source -> internal target).
	assert.False(t, gotEntries[0].FromMapping.Valid())
	assert.Equal(t, libpf.Address(0), gotEntries[0].FromELFVA)
	assert.True(t, gotEntries[0].ToMapping.Valid())
	assert.Equal(t, appMap.FrameMapping, gotEntries[0].ToMapping)
	assert.Equal(t, libpf.Address(0x1150), gotEntries[0].ToELFVA)
	assert.Equal(t, flagMispred|flagCycles42, gotEntries[0].Flags)

	// Entry 1: unmapped -> libfoo (external source -> internal target).
	assert.False(t, gotEntries[1].FromMapping.Valid())
	assert.Equal(t, libpf.Address(0), gotEntries[1].FromELFVA)
	assert.True(t, gotEntries[1].ToMapping.Valid())
	assert.Equal(t, libMap.FrameMapping, gotEntries[1].ToMapping)
	assert.Equal(t, libpf.Address(0x3400), gotEntries[1].ToELFVA)
	assert.Equal(t, flagPredicted, gotEntries[1].Flags)

	// Entry 2: app -> libfoo.
	assert.True(t, gotEntries[2].FromMapping.Valid())
	assert.Equal(t, appMap.FrameMapping, gotEntries[2].FromMapping)
	assert.Equal(t, libpf.Address(0x1220), gotEntries[2].FromELFVA)
	assert.True(t, gotEntries[2].ToMapping.Valid())
	assert.Equal(t, libMap.FrameMapping, gotEntries[2].ToMapping)
	assert.Equal(t, libpf.Address(0x3880), gotEntries[2].ToELFVA)
	assert.Equal(t, flagMispred, gotEntries[2].Flags)

	// Entry 3: libfoo -> libfoo.
	assert.True(t, gotEntries[3].FromMapping.Valid())
	assert.Equal(t, libMap.FrameMapping, gotEntries[3].FromMapping)
	assert.Equal(t, libpf.Address(0x4000), gotEntries[3].FromELFVA)
	assert.True(t, gotEntries[3].ToMapping.Valid())
	assert.Equal(t, libMap.FrameMapping, gotEntries[3].ToMapping)
	assert.Equal(t, libpf.Address(0x4040), gotEntries[3].ToELFVA)
	assert.Equal(t, flagPredicted|(100<<4), gotEntries[3].Flags)
}

func TestHandleTraceLBRHandlerNotCalledWhenAllFiltered(t *testing.T) {
	const pid = libpf.PID(777)
	appMap := makeTestMapping("/usr/bin/app", 0x55, 0x555555554000, 0x1000, 0x4000)

	calls := 0
	pm, _ := newTestProcessManagerWithMappings(
		t, pid, process.Meta{}, []Mapping{appMap},
		func(_ libpf.PID, _ libpf.String, _ process.Meta, _ []ResolvedLBREntry) {
			calls++
		},
	)

	trace := pm.handleDecodedTrace(&traceEvent{
		PID:  pid,
		Comm: libpf.NewCommFromString("app"),
		BranchRecords: []support.LBREntry{
			{From: 0xffffffff81001000, To: 0xffffffff81002000, Flags: 0x1},
			{From: 0x555555554100, To: 0xffffffff81003000, Flags: 0x2},
			{From: 0x555555554200, To: 0x0000000012345678, Flags: 0x0},
		},
	}, nil)

	assert.Equal(t, 0, calls)
	assert.Empty(t, trace.Frames)
}
