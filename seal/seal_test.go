package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/mod/sumdb/note"
)

func chainOf(t *testing.T, school uuid.UUID, n int) []Entry {
	t.Helper()
	prev := ZeroHash
	var out []Entry
	for i := 1; i <= n; i++ {
		c := sha256.Sum256([]byte{byte(i)})
		e := Entry{TenantID: school, Seq: int64(i), Kind: KindCreated, RecordTable: "ledger_entries", RecordID: uuid.NewString(),
			Commitment: c[:], Personal: ZeroHash, SealedAt: time.Date(2026, 12, 6, 10, 0, i, 123456000, time.UTC), PrevHash: prev}
		e.EntryHash = EntryHash(e)
		prev = e.EntryHash
		out = append(out, e)
	}
	return out
}

// The bytes behind an entry hash are fixed: this vector is what the SQL
// function progresso_seal_entry_hash must also produce (seal_pg_test.go).
func TestEntryHash_Vector(t *testing.T) {
	e := Entry{
		TenantID: uuid.MustParse("11111111-2222-3333-4444-555555555555"), Seq: 7, Kind: "created",
		RecordTable: "ledger_entries", RecordID: "abc", Commitment: bytes.Repeat([]byte{1}, 32), Personal: bytes.Repeat([]byte{2}, 32),
		SealedAt: time.Date(2026, 1, 2, 3, 4, 5, 678901000, time.UTC), PrevHash: bytes.Repeat([]byte{3}, 32),
	}
	got := hex.EncodeToString(EntryHash(e))
	if len(got) != 64 {
		t.Fatal(got)
	}
	e.SealedAt = e.SealedAt.Add(time.Microsecond)
	if hex.EncodeToString(EntryHash(e)) == got {
		t.Fatal("a microsecond must change the hash")
	}
}

func TestVerifyChain(t *testing.T) {
	school := uuid.New()
	chain := chainOf(t, school, 5)
	if err := VerifyChain(chain, nil); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(c []Entry) []Entry{
		"edited commitment": func(c []Entry) []Entry { c[2].Commitment = ZeroHash; return c },
		"dropped entry":     func(c []Entry) []Entry { return append(c[:2], c[3:]...) },
		"reordered":         func(c []Entry) []Entry { c[1], c[2] = c[2], c[1]; return c },
		"rehashed one only": func(c []Entry) []Entry { c[2].Kind = KindDeleted; c[2].EntryHash = EntryHash(c[2]); return c },
		"other school":      func(c []Entry) []Entry { c[3].TenantID = uuid.New(); return c },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := mutate(append([]Entry(nil), chainOf(t, school, 5)...))
			if err := VerifyChain(c, nil); err == nil {
				t.Fatal("tampering went unnoticed")
			}
		})
	}
	// A segment checks against the hash before it.
	if err := VerifyChain(chain[2:], chain[1].EntryHash); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChain(chain[2:], nil); err == nil {
		t.Fatal("a segment without its previous hash must not verify")
	}
}

func TestTreeAndInclusion(t *testing.T) {
	for _, n := range []int{1, 2, 3, 7, 16, 33} {
		var heads []Head
		for i := 0; i < n; i++ {
			h := sha256.Sum256([]byte{byte(i), byte(n)})
			heads = append(heads, Head{School: uuid.New(), Seq: int64(i + 1), Hash: h[:]})
		}
		SortHeads(heads)
		tree, err := NewTree(heads)
		if err != nil {
			t.Fatal(err)
		}
		root, err := tree.Root()
		if err != nil {
			t.Fatal(err)
		}
		for i, h := range heads {
			proof, err := tree.Prove(int64(i))
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckInclusion(h, int64(i), int64(n), root, proof); err != nil {
				t.Fatalf("n=%d leaf %d: %v", n, i, err)
			}
			wrong := h
			wrong.Seq++
			if err := CheckInclusion(wrong, int64(i), int64(n), root, proof); err == nil {
				t.Fatalf("n=%d leaf %d: a changed head verified", n, i)
			}
		}
	}
	if _, err := NewTree([]Head{{School: uuid.MustParse("22222222-0000-0000-0000-000000000000")}, {School: uuid.MustParse("11111111-0000-0000-0000-000000000000")}}); err == nil {
		t.Fatal("unsorted heads must be refused")
	}
}

func TestCheckpointSignAndOpen(t *testing.T) {
	private, public, err := GenerateKey(bytes.NewReader(bytes.Repeat([]byte{9}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(private)
	if err != nil {
		t.Fatal(err)
	}
	root := sha256.Sum256([]byte("root"))
	guards := sha256.Sum256([]byte("guards"))
	c := Checkpoint{ID: 3, Size: 12, Root: root[:], Time: time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC), Guards: guards[:]}
	signed, err := c.Sign(signer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenCheckpoint(signed, public)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 3 || got.Size != 12 || !bytes.Equal(got.Root, root[:]) || got.Previous != nil {
		t.Fatalf("%+v", got)
	}
	tampered := bytes.Replace(signed, []byte("\n12\n"), []byte("\n13\n"), 1)
	if _, err := OpenCheckpoint(tampered, public); err == nil {
		t.Fatal("a changed checkpoint must not open")
	}
	_, other, _ := GenerateKey(bytes.NewReader(bytes.Repeat([]byte{8}, 64)))
	if _, err := OpenCheckpoint(signed, other); err == nil {
		t.Fatal("another key must not open it")
	}
	if !strings.HasPrefix(string(signed), Origin+"\n12\n") {
		t.Fatal(string(signed))
	}
}
