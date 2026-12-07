// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pfelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func encodeSlice[T any](t *testing.T, items []T) []byte {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, items))
	return buf.Bytes()
}

type syntheticSection struct {
	name  string
	typ   elf.SectionType
	flags elf.SectionFlag
	link  uint32
	data  []byte
}

func buildSyntheticRelocELF(t *testing.T, machine elf.Machine,
	sections []syntheticSection,
) *File {
	t.Helper()

	var shstrtab bytes.Buffer
	shstrtab.WriteByte(0)
	nameOffs := make([]uint32, len(sections))
	for i, s := range sections {
		nameOffs[i] = uint32(shstrtab.Len())
		shstrtab.WriteString(s.name)
		shstrtab.WriteByte(0)
	}
	shstrtabNameOff := uint32(shstrtab.Len())
	shstrtab.WriteString(".shstrtab")
	shstrtab.WriteByte(0)

	// Section 0 is SHT_NULL; user sections occupy 1..len(sections); .shstrtab is last.
	shdrs := make([]elf.Section64, 0, len(sections)+2)
	shdrs = append(shdrs, elf.Section64{})

	var img bytes.Buffer
	for i, s := range sections {
		off := uint64(img.Len())
		img.Write(s.data)
		shdrs = append(shdrs, elf.Section64{
			Name:  nameOffs[i],
			Type:  uint32(s.typ),
			Flags: uint64(s.flags),
			Off:   off,
			Size:  uint64(len(s.data)),
			Link:  s.link,
		})
	}

	shstrBytes := shstrtab.Bytes()
	shstrOff := uint64(img.Len())
	img.Write(shstrBytes)
	shdrs = append(shdrs, elf.Section64{
		Name: shstrtabNameOff,
		Type: uint32(elf.SHT_STRTAB),
		Off:  shstrOff,
		Size: uint64(len(shstrBytes)),
	})

	shoff := uint64(img.Len())
	img.Write(encodeSlice(t, shdrs))

	return &File{
		elfReader: libpf.NewBytesView(img.Bytes()),
		Machine:   machine,
		elfHeader: elf.Header64{
			Machine:  uint16(machine),
			Shoff:    shoff,
			Shnum:    uint16(len(shdrs)),
			Shstrndx: uint16(len(shdrs) - 1),
		},
	}
}

func TestVisitRelocationsSkipsNonAllocSections(t *testing.T) {
	type visitedReloc struct {
		off     uint64
		symName string
		relType RelocType
	}

	archs := []struct {
		name      string
		machine   elf.Machine
		relRel    uint64
		relTPOFF  uint64
		relDesc   uint64
		relDTPMod uint64
	}{
		{
			name:      "x86_64",
			machine:   elf.EM_X86_64,
			relRel:    uint64(elf.R_X86_64_RELATIVE),
			relTPOFF:  uint64(elf.R_X86_64_TPOFF64),
			relDesc:   uint64(elf.R_X86_64_TLSDESC),
			relDTPMod: uint64(elf.R_X86_64_DTPMOD64),
		},
		{
			name:      "aarch64",
			machine:   elf.EM_AARCH64,
			relRel:    uint64(elf.R_AARCH64_RELATIVE),
			relTPOFF:  uint64(elf.R_AARCH64_TLS_TPREL64),
			relDesc:   uint64(elf.R_AARCH64_TLSDESC),
			relDTPMod: uint64(elf.R_AARCH64_TLS_DTPMOD64),
		},
	}

	for _, arch := range archs {
		t.Run(arch.name, func(t *testing.T) {
			dynstr := []byte("\x00otel_thread_ctx_v1\x00other_tls\x00")
			dynsym := encodeSlice(t, []elf.Sym64{
				{}, // STN_UNDEF
				{Name: 1, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS), Size: 8},
				{
					Name: uint32(len("\x00otel_thread_ctx_v1\x00")),
					Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS),
					Size: 8,
				},
			})
			relaDyn := encodeSlice(t, []elf.Rela64{
				{Off: 0x1000, Info: arch.relRel},
				{Off: 0x3f80, Info: (1 << 32) | arch.relTPOFF},
				{Off: 0x3f90, Info: arch.relDesc, Addend: 0x10},
			})
			relaPlt := encodeSlice(t, []elf.Rela64{
				{Off: 0x4000, Info: (2 << 32) | arch.relDTPMod},
			})

			// Non-SHF_ALLOC static relocation sections (as emitted by
			// -Wl,--emit-relocs), placed BEFORE .rela.dyn. Neither should
			// be visited or parsed.
			staticStrtab := []byte("\x00otel_thread_ctx_v1\x00")
			staticSymtab := encodeSlice(t, []elf.Sym64{
				{},
				{Name: 1, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS), Size: 8},
			})
			relaText := encodeSlice(t, []elf.Rela64{
				{Off: 0x1234, Info: (1 << 32) | arch.relTPOFF},
			})

			// Section indices (1-based because index 0 is SHT_NULL):
			// 1: .strtab, 2: .symtab, 3: .rela.text (non-SHF_ALLOC),
			// 4: .rela.debug_info (non-SHF_ALLOC, invalid Link),
			// 5: .dynstr, 6: .dynsym, 7: .rela.dyn (SHF_ALLOC),
			// 8: .rela.plt (SHF_ALLOC|SHF_INFO_LINK).
			ef := buildSyntheticRelocELF(t, arch.machine, []syntheticSection{
				{
					name: ".strtab",
					typ:  elf.SHT_STRTAB,
					data: staticStrtab,
				},
				{
					name: ".symtab",
					typ:  elf.SHT_SYMTAB,
					link: 1,
					data: staticSymtab,
				},
				{
					name: ".rela.text",
					typ:  elf.SHT_RELA,
					link: 2,
					data: relaText,
				},
				{
					name: ".rela.debug_info",
					typ:  elf.SHT_RELA,
					link: 99,
					data: []byte{1, 2, 3},
				},
				{
					name:  ".dynstr",
					typ:   elf.SHT_STRTAB,
					flags: elf.SHF_ALLOC,
					data:  dynstr,
				},
				{
					name:  ".dynsym",
					typ:   elf.SHT_DYNSYM,
					flags: elf.SHF_ALLOC,
					link:  5,
					data:  dynsym,
				},
				{
					name:  ".rela.dyn",
					typ:   elf.SHT_RELA,
					flags: elf.SHF_ALLOC,
					link:  6,
					data:  relaDyn,
				},
				{
					name:  ".rela.plt",
					typ:   elf.SHT_RELA,
					flags: elf.SHF_ALLOC | elf.SHF_INFO_LINK,
					link:  6,
					data:  relaPlt,
				},
			})

			var got []visitedReloc
			err := ef.VisitRelocations(func(r ElfReloc, sym string, rt RelocType) bool {
				got = append(got, visitedReloc{off: r.Off, symName: sym, relType: rt})
				return true
			}, RelTLSDESC|RelDTPMOD64|RelTPOFF64)
			require.NoError(t, err)

			assert.Equal(t, []visitedReloc{
				{off: 0x3f80, symName: "otel_thread_ctx_v1", relType: RelTPOFF64},
				{off: 0x3f90, symName: "", relType: RelTLSDESC},
				{off: 0x4000, symName: "other_tls", relType: RelDTPMOD64},
			}, got)
		})
	}
}
