package seal_test

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/Dillion101/progresso-verify/seal"
	"github.com/Dillion101/progresso-verify/seal/sealtest"
)

// v2World is world() with version 2 leaves.
func v2World(t *testing.T) (*sealtest.World, []*sealtest.Made) {
	t.Helper()
	w, err := sealtest.NewWorld()
	if err != nil {
		t.Fatal(err)
	}
	w.Leaves = 2
	var cps []*sealtest.Made
	for i := 1; i <= 3; i++ {
		w.AddCreated(2)
		m, err := w.Checkpoint(sealtest.Start.Add(time.Duration(i)*time.Hour), int64(2*i))
		if err != nil {
			t.Fatal(err)
		}
		cps = append(cps, m)
	}
	return w, cps
}

func TestVerify_V2Leaves(t *testing.T) {
	w, cps := v2World(t)
	b := mustBundle(t, w, cps[2], cps[0], cps[1])
	if b.Left != nil && b.Left.Head.School == w.Others[0] {
		t.Fatal("a v2 neighbour must not name another school")
	}
	r, err := seal.Verify(b, w.Options())
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() || r.Links != 2 || r.Main.Checkpoint.LeafVersion() != 2 {
		t.Fatalf("%+v", r)
	}
	// A neighbour whose key does not sort is refused.
	if b.Right != nil {
		b.Right.Key = make([]byte, 32)
		if _, err := seal.Verify(b, w.Options()); err == nil || !strings.Contains(err.Error(), "one leaf per school") {
			t.Fatalf("want the order refused, got %v", err)
		}
	}
}

// The published v2 leaf list proves one leaf per school across the whole
// tree: a second leaf for the school anywhere is seen.
func TestPublishedLeaves_GlobalOrder(t *testing.T) {
	_, cps := v2World(t)
	m := cps[2]
	w, _ := v2World(t)
	head := sealtest.HeadOf(m, w.School)
	cp, err := seal.ParseCheckpoint(strings.SplitN(m.Note, "\n\n", 2)[0] + "\n")
	if err != nil {
		t.Fatal(err)
	}
	idx := int64(-1)
	for i, h := range m.Heads {
		if h.School == w.School {
			idx = int64(i)
		}
	}
	list := seal.PublishedLeaves(m.Heads)
	if err := seal.CheckPublishedLeaves(list, cp, head, idx); err != nil {
		t.Fatal(err)
	}
	// Swap two keys: the list no longer increases.
	bad := append([]seal.PublishedLeaf(nil), list...)
	bad[0], bad[1] = bad[1], bad[0]
	if err := seal.CheckPublishedLeaves(bad, cp, head, idx); err == nil {
		t.Fatal("an unordered list must fail")
	}
	// A list with the school's key twice is refused.
	dup := append([]seal.PublishedLeaf(nil), list...)
	dup = append(dup, seal.PublishedLeaf{Key: list[idx].Key, Inner: hex.EncodeToString(make([]byte, 32))})
	cp2 := cp
	cp2.Size = int64(len(dup))
	if err := seal.CheckPublishedLeaves(dup, cp2, head, idx); err == nil {
		t.Fatal("a second leaf for the school must fail")
	}
}

func TestVerify_KeyRotation(t *testing.T) {
	w, cps := world(t)
	if _, err := w.RotateKey(8, sealtest.Start.Add(3*time.Hour+30*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	w.AddCreated(2)
	m, err := w.Checkpoint(sealtest.Start.Add(4*time.Hour), 8)
	if err != nil {
		t.Fatal(err)
	}
	b := mustBundle(t, w, m, cps[0], cps[1], cps[2])
	r, err := seal.Verify(b, w.Options())
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() || len(r.KeyChanges) != 1 || len(r.KeyChanges[0].Witnesses) != 2 || r.Links != 3 {
		t.Fatalf("%+v", r)
	}
	// Without the key change the new key's checkpoint is refused.
	b.KeyChanges = nil
	if _, err := seal.Verify(b, w.Options()); err == nil {
		t.Fatal("a checkpoint by an unannounced key must fail")
	}
}

// A key change must be signed by the key before it: a forger with only a
// new key of their own cannot announce it.
func TestVerify_KeyChangeNeedsTheOldKey(t *testing.T) {
	w, cps := world(t)
	forger, err := sealtest.NewWorldKey(9)
	if err != nil {
		t.Fatal(err)
	}
	// The forger signs a key change with their own key, naming it as the
	// world's key.
	forger.Public = w.Public
	if _, err := forger.RotateKey(8, sealtest.Start.Add(4*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	b := mustBundle(t, w, cps[2], cps[0], cps[1])
	b.KeyChanges = forger.KeyChanges
	if _, err := seal.Verify(b, w.Options()); err == nil || !strings.Contains(err.Error(), "not signed by the current key") {
		t.Fatalf("a key change not signed by the current key must fail, got %v", err)
	}
}

// After a revocation, checkpoints the old key signed count only if a
// time-stamp shows they were signed before it.
func TestVerify_Revocation(t *testing.T) {
	w, cps := world(t)
	revoked := sealtest.Start.Add(2*time.Hour + 30*time.Minute) // after cps[1], before cps[2]
	if _, err := w.RotateKey(8, sealtest.Start.Add(3*time.Hour+30*time.Minute), &revoked); err != nil {
		t.Fatal(err)
	}
	w.AddCreated(2)
	m, err := w.Checkpoint(sealtest.Start.Add(4*time.Hour), 8)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seal.Verify(mustBundle(t, w, m, cps[0], cps[1]), w.Options()); err != nil {
		t.Fatalf("checkpoints stamped before the revocation still count: %v", err)
	}
	_, err = seal.Verify(mustBundle(t, w, m, cps[0], cps[1], cps[2]), w.Options())
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("a checkpoint stamped after the revocation must fail, got %v", err)
	}
}

// A declared restore is reported in plain words, links to the checkpoint it
// went back to, and a seal from the lost window still fails.
func TestVerify_DeclaredRestore(t *testing.T) {
	w, cps := world(t)
	lost := w.Entries[4] // seal 5, covered only by checkpoint 3
	w.Restore(cps[1])    // back to checkpoint 2 (seal 4)
	w.AddCreated(3)
	m, err := w.Checkpoint(sealtest.Start.Add(5*time.Hour), 7)
	if err != nil {
		t.Fatal(err)
	}
	b := mustBundle(t, w, m, cps[0], cps[1])
	r, err := seal.Verify(b, w.Options())
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() || len(r.Restores) != 1 || !strings.Contains(r.Restores[0], "checkpoints 3 to 3") {
		t.Fatalf("%+v", r)
	}
	opts := w.Options()
	opts.Expect = []seal.Pin{{Seq: lost.Seq, Hash: lost.EntryHash[:8]}}
	if _, err := seal.Verify(b, opts); err == nil {
		t.Fatal("a seal from the lost window must not match")
	}
	// The lost checkpoint cannot be slipped back in.
	if _, err := seal.Verify(mustBundle(t, w, m, cps[0], cps[1], cps[2]), w.Options()); err == nil {
		t.Fatal("a lost checkpoint must not fit the restored chain")
	}
	// The restore must link to the checkpoint before it in the bundle.
	if _, err := seal.Verify(mustBundle(t, w, m, cps[0]), w.Options()); err == nil {
		t.Fatal("a restore without its checkpoint must fail")
	}
}

func TestParseCheckpoint_RestoreLine(t *testing.T) {
	c := seal.Checkpoint{ID: 9, Size: 1, Root: make([]byte, 32), Time: sealtest.Start, Guards: make([]byte, 32), Previous: make([]byte, 32),
		Leaves: 2, Restored: &seal.Restore{From: 5, Lost: 8}}
	got, err := seal.ParseCheckpoint(c.Text())
	if err != nil || got.Restored == nil || got.Restored.From != 5 || got.Restored.Lost != 8 || got.LeafVersion() != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	c.Restored = &seal.Restore{From: 5, Lost: 9} // the lost range cannot include itself
	if _, err := seal.ParseCheckpoint(c.Text()); err == nil {
		t.Fatal("want refused")
	}
}
