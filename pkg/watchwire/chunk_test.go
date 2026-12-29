package watchwire

import (
	"bytes"
	"errors"
	"testing"

	"pgregory.net/rapid"
)

// A batch at MaxBatchBytes (and at MaxPages) round-trips through chunks that each fit a tunnel message.
func TestChunkAtTheBounds(t *testing.T) {
	for name, pages := range map[string][][]byte{
		"max bytes": {bytes.Repeat([]byte{1}, MaxPageBytes), bytes.Repeat([]byte{2}, MaxPageBytes),
			bytes.Repeat([]byte{3}, MaxPageBytes), bytes.Repeat([]byte{4}, MaxPageBytes)},
		"max pages": func() [][]byte {
			p := make([][]byte, MaxPages)
			for i := range p {
				p[i] = bytes.Repeat([]byte{byte(i)}, MaxBatchBytes/MaxPages)
			}
			return p
		}(),
		"empty": {},
	} {
		enc, err := EncodePages(pages)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		chunks := Split(enc)
		if len(chunks) > MaxChunks {
			t.Fatalf("%s: %d chunks", name, len(chunks))
		}
		a, err := NewAssembly(uint32(len(chunks)))
		if err != nil {
			t.Fatal(err)
		}
		var got [][]byte
		for i, c := range chunks {
			if len(c) > ChunkBytes {
				t.Fatalf("%s: chunk of %d bytes", name, len(c))
			}
			p, done, err := a.Add(uint32(i), c)
			if err != nil || done != (i == len(chunks)-1) {
				t.Fatalf("%s: chunk %d: %v %v", name, i, done, err)
			}
			got = p
		}
		if len(got) != len(pages) {
			t.Fatalf("%s: %d pages", name, len(got))
		}
		for i := range pages {
			if !bytes.Equal(got[i], pages[i]) {
				t.Fatalf("%s: page %d differs", name, i)
			}
		}
	}
	if _, err := EncodePages([][]byte{make([]byte, MaxPageBytes+1)}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize page: %v", err)
	}
}

func TestAssemblyRefuses(t *testing.T) {
	enc, _ := EncodePages([][]byte{bytes.Repeat([]byte{1}, 3*ChunkBytes)})
	chunks := Split(enc)
	for name, f := range map[string]func(a *Assembly) error{
		"out of order": func(a *Assembly) error { _, _, err := a.Add(1, chunks[1]); return err },
		"short middle": func(a *Assembly) error { _, _, err := a.Add(0, chunks[0][:10]); return err },
		"past the end": func(a *Assembly) error {
			for i := range chunks {
				if _, _, err := a.Add(uint32(i), chunks[i]); err != nil {
					return err
				}
			}
			_, _, err := a.Add(uint32(len(chunks)), chunks[0])
			return err
		},
	} {
		a, _ := NewAssembly(uint32(len(chunks)))
		if f(a) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, n := range []uint32{0, MaxChunks + 1} {
		if _, err := NewAssembly(n); err == nil {
			t.Errorf("NewAssembly(%d) accepted", n)
		}
	}
	// The last chunk ends the batch: a wrong chunk count shows as broken encoding.
	a, _ := NewAssembly(uint32(len(chunks) - 1))
	for i := range len(chunks) - 1 {
		if _, done, err := a.Add(uint32(i), chunks[i]); i == len(chunks)-2 && (done || err == nil) {
			t.Fatal("a truncated batch decoded")
		}
	}
}

// FuzzDecodePages: no input panics; what decodes re-encodes identically.
func FuzzDecodePages(f *testing.F) {
	enc, _ := EncodePages([][]byte{[]byte("a"), {}, []byte("bc")})
	f.Add(enc)
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := DecodePages(in)
		if err != nil {
			return
		}
		again, err := EncodePages(p)
		if err != nil || !bytes.Equal(again, in) {
			t.Fatal("re-encoding differs")
		}
	})
}

func TestEncodeProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		pages := rapid.SliceOfN(rapid.SliceOfN(rapid.Byte(), 0, 3*ChunkBytes), 0, 8).Draw(rt, "pages")
		enc, err := EncodePages(pages)
		if err != nil {
			rt.Fatal(err)
		}
		chunks := Split(enc)
		a, _ := NewAssembly(uint32(len(chunks)))
		var got [][]byte
		for i, c := range chunks {
			got, _, err = a.Add(uint32(i), c)
			if err != nil {
				rt.Fatal(err)
			}
		}
		if len(got) != len(pages) {
			rt.Fatalf("pages %d != %d", len(got), len(pages))
		}
		for i := range pages {
			if !bytes.Equal(got[i], pages[i]) {
				rt.Fatal("page differs")
			}
		}
	})
}
