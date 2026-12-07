// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
)

// Invalid symbols are rejected before the file is looked at, hence the zero File.
func TestResolveRejectsNonThreadLocal(t *testing.T) {
	tests := map[string]*libpf.Symbol{
		"nil symbol":      nil,
		"undefined entry": {Name: "tls_var", Info: uint8(elf.STT_TLS)},
		"undefined entry with nonzero value and size": {Name: "tls_var", Address: 0x20,
			Size: 8, Info: uint8(elf.STT_TLS)},
		"another type by the same name": {Name: "tls_var", Address: 0x20, Size: 8,
			Info: uint8(elf.STT_OBJECT), Shndx: 1},
	}

	for name, sym := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Resolve(&pfelf.File{}, sym)
			require.ErrorIs(t, err, ErrNotThreadLocal)
		})
	}
}

func TestResolveDefinedZeroValueAndSize(t *testing.T) {
	sym := libpf.Symbol{Name: "tls_var", Info: uint8(elf.STT_TLS), Shndx: 1}
	ef := &pfelf.File{Machine: elf.EM_X86_64}

	// A defined symbol at offset zero with size zero passes validation; this
	// empty file simply has no supported access model for it.
	_, err := Resolve(ef, &sym)
	require.ErrorIs(t, err, ErrUnsupportedModel)
}

func TestResolveIgnoresNonAllocRelocations(t *testing.T) {
	encode := func(v any) []byte {
		var buf bytes.Buffer
		require.NoError(t, binary.Write(&buf, binary.LittleEndian, v))
		return buf.Bytes()
	}

	buildPIE := func(withTPOFFReloc bool) *pfelf.File {
		const (
			ehdrSize = 64
			phdrSize = 56
			phnum    = 3 // PT_LOAD, PT_INTERP, PT_TLS
		)

		dynstr := []byte("\x00otel_thread_ctx_v1\x00")
		dynsym := encode([]elf.Sym64{
			{},
			{
				Name:  1,
				Info:  elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS),
				Shndx: 1,
				Value: 0x8,
				Size:  8,
			},
		})
		var relaDynEntries []elf.Rela64
		if withTPOFFReloc {
			relaDynEntries = append(relaDynEntries, elf.Rela64{
				Off:  0x3f80,
				Info: (1 << 32) | uint64(elf.R_X86_64_TPOFF64),
			})
		}
		relaDyn := encode(relaDynEntries)

		// Static .rela.text (non-SHF_ALLOC, as emitted by -Wl,--emit-relocs)
		// placed before .rela.dyn with a section-relative offset that must not
		// be mistaken for a dynamic GOT slot.
		staticStrtab := []byte("\x00otel_thread_ctx_v1\x00")
		staticSymtab := encode([]elf.Sym64{
			{},
			{Name: 1, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS), Size: 8},
		})
		relaText := encode([]elf.Rela64{
			{Off: 0x100, Info: (1 << 32) | uint64(elf.R_X86_64_TPOFF64)},
		})

		shstrtab := []byte(
			"\x00.strtab\x00.symtab\x00.rela.text\x00" +
				".dynstr\x00.dynsym\x00.rela.dyn\x00.shstrtab\x00",
		)

		var img bytes.Buffer
		img.Write(make([]byte, ehdrSize+phnum*phdrSize))

		appendData := func(b []byte) uint64 {
			off := uint64(img.Len())
			img.Write(b)
			return off
		}

		strtabOff := appendData(staticStrtab)
		symtabOff := appendData(staticSymtab)
		relaTextOff := appendData(relaText)
		dynstrOff := appendData(dynstr)
		dynsymOff := appendData(dynsym)
		relaDynOff := appendData(relaDyn)
		shstrOff := appendData(shstrtab)

		shdrs := []elf.Section64{
			{},
			{
				Name: 1,
				Type: uint32(elf.SHT_STRTAB),
				Off:  strtabOff,
				Size: uint64(len(staticStrtab)),
			},
			{
				Name: 9,
				Type: uint32(elf.SHT_SYMTAB),
				Off:  symtabOff,
				Size: uint64(len(staticSymtab)),
				Link: 1,
			},
			{
				Name: 17,
				Type: uint32(elf.SHT_RELA),
				Off:  relaTextOff,
				Size: uint64(len(relaText)),
				Link: 2,
			},
			{
				Name:  28,
				Type:  uint32(elf.SHT_STRTAB),
				Flags: uint64(elf.SHF_ALLOC),
				Off:   dynstrOff,
				Size:  uint64(len(dynstr)),
			},
			{
				Name:  36,
				Type:  uint32(elf.SHT_DYNSYM),
				Flags: uint64(elf.SHF_ALLOC),
				Off:   dynsymOff,
				Size:  uint64(len(dynsym)),
				Link:  4,
			},
			{
				Name:  44,
				Type:  uint32(elf.SHT_RELA),
				Flags: uint64(elf.SHF_ALLOC),
				Off:   relaDynOff,
				Size:  uint64(len(relaDyn)),
				Link:  5,
			},
			{
				Name: 54,
				Type: uint32(elf.SHT_STRTAB),
				Off:  shstrOff,
				Size: uint64(len(shstrtab)),
			},
		}
		shoff := appendData(encode(shdrs))

		data := img.Bytes()
		progs := []elf.Prog64{
			{
				Type:   uint32(elf.PT_LOAD),
				Flags:  uint32(elf.PF_R),
				Filesz: uint64(len(data)),
				Memsz:  uint64(len(data)),
			},
			{Type: uint32(elf.PT_INTERP), Flags: uint32(elf.PF_R), Filesz: 1, Memsz: 1},
			{Type: uint32(elf.PT_TLS), Flags: uint32(elf.PF_R), Filesz: 16, Memsz: 16, Align: 8},
		}
		ehdr := elf.Header64{
			Ident: [elf.EI_NIDENT]byte{
				0x7f, 'E', 'L', 'F',
				byte(elf.ELFCLASS64),
				byte(elf.ELFDATA2LSB),
				byte(elf.EV_CURRENT),
			},
			Type:      uint16(elf.ET_DYN),
			Machine:   uint16(elf.EM_X86_64),
			Version:   uint32(elf.EV_CURRENT),
			Phoff:     ehdrSize,
			Shoff:     shoff,
			Ehsize:    ehdrSize,
			Phentsize: phdrSize,
			Phnum:     phnum,
			Shentsize: 64,
			Shnum:     uint16(len(shdrs)),
			Shstrndx:  uint16(len(shdrs) - 1),
		}
		copy(data[0:], encode(ehdr))
		copy(data[ehdrSize:], encode(progs))

		ef, err := pfelf.NewFile(bytes.NewReader(data), 0, false)
		require.NoError(t, err)
		t.Cleanup(func() { _ = ef.Close() })
		return ef
	}

	sym := &libpf.Symbol{
		Name:    "otel_thread_ctx_v1",
		Address: 0x8,
		Size:    8,
		Info:    elf.ST_INFO(elf.STB_GLOBAL, elf.STT_TLS),
		Shndx:   1,
	}

	t.Run("initial-exec in .rela.dyn", func(t *testing.T) {
		v, err := Resolve(buildPIE(true), sym)
		require.NoError(t, err)
		assert.Equal(t, accessInitialExec, v.access)
		assert.Equal(t, libpf.Address(0x3f80), v.elfAddr)
	})

	t.Run("local-exec PIE fallback", func(t *testing.T) {
		v, err := Resolve(buildPIE(false), sym)
		require.NoError(t, err)
		assert.Equal(t, accessLocalExec, v.access)
		// Variant II (x86-64): sym.Address (0x8) - roundUp(PT_TLS.Memsz=16, 8) = -8.
		assert.Equal(t, uint64(sym.Address)-16, v.addend)
	})
}
