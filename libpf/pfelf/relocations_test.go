// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pfelf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sparseReaderAt overlays small byte chunks at arbitrary offsets over a virtual
// zero-filled file of size totalSize, letting tests exercise >16 MiB sections
// without allocating megabytes of memory.
type sparseReaderAt struct {
	totalSize int64
	chunks    []sparseChunk
}

type sparseChunk struct {
	off  int64
	data []byte
}

func (s *sparseReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= s.totalSize {
		return 0, io.EOF
	}
	n := len(p)
	var err error
	if off+int64(n) > s.totalSize {
		n = int(s.totalSize - off)
		err = io.EOF
	}
	clear(p[:n])
	reqEnd := off + int64(n)
	for _, c := range s.chunks {
		cEnd := c.off + int64(len(c.data))
		if cEnd <= off || c.off >= reqEnd {
			continue
		}
		start := max(off, c.off)
		end := min(reqEnd, cEnd)
		copy(p[start-off:end-off], c.data[start-c.off:end-c.off])
	}
	return n, err
}

func encodeSlice[T any](t *testing.T, items []T) []byte {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, items))
	return buf.Bytes()
}

type syntheticSection struct {
	name      string
	typ       elf.SectionType
	flags     elf.SectionFlag
	link      uint32
	size      uint64 // if > uint64(len(data)), tail is zero-filled via sparseReaderAt
	data      []byte
	extraData []sparseChunk // section-relative chunks placed within [0, size)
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

	var chunks []sparseChunk
	var curOff uint64 = 64 // leave room for a nominal ELF header

	for i, s := range sections {
		sz := max(s.size, uint64(len(s.data)))
		if len(s.data) > 0 {
			chunks = append(chunks, sparseChunk{off: int64(curOff), data: s.data})
		}
		for _, ec := range s.extraData {
			chunks = append(chunks, sparseChunk{
				off:  int64(curOff) + ec.off,
				data: ec.data,
			})
		}
		shdrs = append(shdrs, elf.Section64{
			Name:  nameOffs[i],
			Type:  uint32(s.typ),
			Flags: uint64(s.flags),
			Off:   curOff,
			Size:  sz,
			Link:  s.link,
		})
		curOff += sz
	}

	shstrBytes := shstrtab.Bytes()
	shstrOff := curOff
	chunks = append(chunks, sparseChunk{off: int64(shstrOff), data: shstrBytes})
	shdrs = append(shdrs, elf.Section64{
		Name: shstrtabNameOff,
		Type: uint32(elf.SHT_STRTAB),
		Off:  shstrOff,
		Size: uint64(len(shstrBytes)),
	})
	curOff += uint64(len(shstrBytes))

	shdrBytes := encodeSlice(t, shdrs)
	shoff := curOff
	chunks = append(chunks, sparseChunk{off: int64(shoff), data: shdrBytes})
	curOff += uint64(len(shdrBytes))

	reader := &sparseReaderAt{
		totalSize: int64(curOff),
		chunks:    chunks,
	}

	return &File{
		elfReader: reader,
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
		for _, strtabSize := range []uint64{64, 21592672} {
			t.Run(arch.name+"/strtab="+stringFromSize(strtabSize), func(t *testing.T) {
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

				// Static symbol/string table + non-SHF_ALLOC .rela.text (as emitted by
				// -Wl,--emit-relocs). Placed BEFORE .rela.dyn so any attempt to scan it
				// would either fail on the >16 MiB .strtab or yield bogus relocations.
				staticStrtab := []byte("\x00static_bogus_tls\x00")
				staticSymtab := encodeSlice(t, []elf.Sym64{
					{},
					{Name: 1, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS), Size: 8},
				})
				relaText := encodeSlice(t, []elf.Rela64{
					{Off: 0x1234, Info: (1 << 32) | arch.relTPOFF},
				})

				// Section indices (1-based because index 0 is SHT_NULL):
				// 1: .strtab, 2: .symtab, 3: .rela.text (non-SHF_ALLOC),
				// 4: .dynstr, 5: .dynsym, 6: .rela.dyn (SHF_ALLOC),
				// 7: .rela.plt (SHF_ALLOC|SHF_INFO_LINK)
				ef := buildSyntheticRelocELF(t, arch.machine, []syntheticSection{
					{
						name: ".strtab",
						typ:  elf.SHT_STRTAB,
						size: strtabSize,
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
						name:  ".dynstr",
						typ:   elf.SHT_STRTAB,
						flags: elf.SHF_ALLOC,
						data:  dynstr,
					},
					{
						name:  ".dynsym",
						typ:   elf.SHT_DYNSYM,
						flags: elf.SHF_ALLOC,
						link:  4,
						data:  dynsym,
					},
					{
						name:  ".rela.dyn",
						typ:   elf.SHT_RELA,
						flags: elf.SHF_ALLOC,
						link:  5,
						data:  relaDyn,
					},
					{
						name:  ".rela.plt",
						typ:   elf.SHT_RELA,
						flags: elf.SHF_ALLOC | elf.SHF_INFO_LINK,
						link:  5,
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
}
func stringFromSize(sz uint64) string {
	if sz > maxBytesLargeSection {
		return "over_16MiB"
	}
	return "small"
}

func TestVisitRelocationsLargeDynstr(t *testing.T) {
	// Place symbols past maxBytesLargeSection (16 MiB) in .dynstr, including
	// a long symbol name spanning multiple read chunks (>256 bytes).
	const dynstrSize = maxBytesLargeSection + 4*1024*1024
	const otelOff = maxBytesLargeSection + 1024
	const longOff = maxBytesLargeSection + 4096
	longName := strings.Repeat("rust_mangled_sym_", 30) // 510 bytes

	dynsym := encodeSlice(t, []elf.Sym64{
		{},
		{Name: otelOff, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS), Size: 8},
		{Name: longOff, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS), Size: 8},
	})
	relaDyn := encodeSlice(t, []elf.Rela64{
		{Off: 0x5000, Info: (1 << 32) | uint64(elf.R_X86_64_TPOFF64)},
		{Off: 0x5008, Info: (2 << 32) | uint64(elf.R_X86_64_TLSDESC)},
	})

	ef := buildSyntheticRelocELF(t, elf.EM_X86_64, []syntheticSection{
		{
			name:  ".dynstr",
			typ:   elf.SHT_STRTAB,
			flags: elf.SHF_ALLOC,
			size:  dynstrSize,
			extraData: []sparseChunk{
				{off: otelOff, data: []byte("otel_thread_ctx_v1\x00")},
				{off: longOff, data: append([]byte(longName), 0)},
			},
		},
		{
			name:  ".dynsym",
			typ:   elf.SHT_DYNSYM,
			flags: elf.SHF_ALLOC,
			link:  1,
			data:  dynsym,
		},
		{
			name:  ".rela.dyn",
			typ:   elf.SHT_RELA,
			flags: elf.SHF_ALLOC,
			link:  2,
			data:  relaDyn,
		},
	})

	visited := map[uint64]string{}
	err := ef.VisitRelocations(func(r ElfReloc, sym string, _ RelocType) bool {
		visited[r.Off] = sym
		return true
	}, RelTLSDESC|RelDTPMOD64|RelTPOFF64)
	require.NoError(t, err)
	assert.Equal(t, map[uint64]string{
		0x5000: "otel_thread_ctx_v1",
		0x5008: longName,
	}, visited)
}

func TestSectionReadStringAt(t *testing.T) {
	exact256 := strings.Repeat("a", 256)
	longName := strings.Repeat("b", 600)
	buf := bytes.NewBuffer(nil)
	buf.WriteByte(0)
	shortOff := uint64(buf.Len())
	buf.WriteString("otel_thread_ctx_v1\x00")
	exact256Off := uint64(buf.Len())
	buf.WriteString(exact256 + "\x00")
	longOff := uint64(buf.Len())
	buf.WriteString(longName + "\x00")
	tailOff := uint64(buf.Len())
	buf.WriteString("at_eof\x00")

	data := buf.Bytes()
	sh := &Section{
		SectionHeader: elf.SectionHeader{
			Offset:   0,
			Size:     uint64(len(data)),
			FileSize: uint64(len(data)),
		},
		elfReader: bytes.NewReader(data),
	}

	s, err := sh.readStringAt(0)
	require.NoError(t, err)
	assert.Empty(t, s)

	s, err = sh.readStringAt(shortOff)
	require.NoError(t, err)
	assert.Equal(t, "otel_thread_ctx_v1", s)

	s, err = sh.readStringAt(exact256Off)
	require.NoError(t, err)
	assert.Equal(t, exact256, s)

	s, err = sh.readStringAt(longOff)
	require.NoError(t, err)
	assert.Equal(t, longName, s)

	s, err = sh.readStringAt(tailOff)
	require.NoError(t, err)
	assert.Equal(t, "at_eof", s)

	_, err = sh.readStringAt(uint64(len(data)))
	require.Error(t, err)

	// Unterminated string at end of section.
	unterm := []byte("no_nul_here")
	untermSh := &Section{
		SectionHeader: elf.SectionHeader{
			Size:     uint64(len(unterm)),
			FileSize: uint64(len(unterm)),
		},
		elfReader: bytes.NewReader(unterm),
	}
	_, err = untermSh.readStringAt(0)
	require.Error(t, err)

	// String exceeding maxSymbolNameLen.
	tooLong := bytes.Repeat([]byte("x"), maxSymbolNameLen+10)
	tooLong = append(tooLong, 0)
	tooLongSh := &Section{
		SectionHeader: elf.SectionHeader{
			Size:     uint64(len(tooLong)),
			FileSize: uint64(len(tooLong)),
		},
		elfReader: bytes.NewReader(tooLong),
	}
	_, err = tooLongSh.readStringAt(0)
	require.Error(t, err)

	// Compressed section is rejected.
	compSh := &Section{
		SectionHeader: elf.SectionHeader{
			Flags:    elf.SHF_COMPRESSED,
			Size:     uint64(len(data)),
			FileSize: uint64(len(data)),
		},
		elfReader: bytes.NewReader(data),
	}
	_, err = compSh.readStringAt(0)
	require.Error(t, err)
}
