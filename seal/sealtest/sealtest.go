// Package sealtest builds real proof bundles for tests: a school's chain,
// signed checkpoints over it and other schools, and witness receipts from
// throwaway time-stamp authorities. Nothing here is trusted outside tests.
package sealtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/mod/sumdb/note"

	"github.com/Dillion101/progresso-verify/seal"
	"github.com/Dillion101/progresso-verify/seal/anchor"
	"github.com/Dillion101/progresso-verify/seal/anchor/anchortest"
)

// Start is when the test chains begin.
var Start = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

// Made is one signed checkpoint.
type Made struct {
	ID      int64
	Time    time.Time
	Heads   []seal.Head
	Note    string
	Anchors []seal.BundleAnchor
}

// World is a platform with one school under test and a few others.
type World struct {
	Private, Public string
	Signer          note.Signer
	School          uuid.UUID
	Others          []uuid.UUID
	Entries         []seal.Entry
	TSAs            []*anchortest.TSA
	Checkpoints     []*Made
	// Leaves is the leaf version new checkpoints use (1 unless set to 2).
	Leaves int
	// First is the public key the auditor holds; Public is the current one.
	First string
	// KeyChanges are the key changes made, in order.
	KeyChanges []seal.BundleKeyChange
	// restored is set for the next checkpoint Sign makes.
	restored     *seal.Restore
	restoredPrev []byte
}

func (w *World) leaves() int {
	if w.Leaves == 2 {
		return 2
	}
	return 1
}

// RotateKey moves signing to a key made from seed, with a key change signed
// by both keys and stamped by both authorities. revoked marks the old key
// untrusted from that time.
func (w *World) RotateKey(seed byte, at time.Time, revoked *time.Time) (seal.KeyChange, error) {
	private, public, err := seal.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 64)))
	if err != nil {
		return seal.KeyChange{}, err
	}
	signer, err := note.NewSigner(private)
	if err != nil {
		return seal.KeyChange{}, err
	}
	k := seal.KeyChange{Old: w.Public, New: public, From: int64(len(w.Checkpoints) + 1), Time: at, Revoked: revoked}
	signed, err := k.Sign(w.Signer, signer)
	if err != nil {
		return k, err
	}
	bk := seal.BundleKeyChange{Note: string(signed)}
	for _, a := range w.TSAs {
		gen := at.Add(time.Minute)
		bk.Anchors = append(bk.Anchors, seal.BundleAnchor{Provider: "https://tsa.example/" + a.Organisation, Kind: anchor.KindRFC3161,
			Token: a.Token(seal.Digest(signed), gen), Complete: true, StampedAt: gen})
	}
	w.KeyChanges = append(w.KeyChanges, bk)
	w.Private, w.Public, w.Signer = private, public, signer
	return k, nil
}

// Restore goes back to checkpoint from, as a backup restore would: the
// school's seals after from's head are lost, and the next checkpoint Sign
// makes declares the restore.
func (w *World) Restore(from *Made) {
	var seq int64
	for _, h := range from.Heads {
		if h.School == w.School {
			seq = h.Seq
		}
	}
	w.Entries = w.Entries[:seq]
	d := seal.Digest([]byte(from.Note))
	w.restored = &seal.Restore{From: from.ID, Lost: int64(len(w.Checkpoints))}
	w.restoredPrev = d[:]
}

// NewWorld makes keys, two time-stamp authorities and a school sorting
// between two others.
func NewWorld() (*World, error) { return NewWorldKey(5) }

// NewWorldKey is NewWorld with a signing key made from seed: another seed
// stands for a forger's key.
func NewWorldKey(seed byte) (*World, error) {
	private, public, err := seal.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 64)))
	if err != nil {
		return nil, err
	}
	signer, err := note.NewSigner(private)
	if err != nil {
		return nil, err
	}
	w := &World{Private: private, Public: public, First: public, Signer: signer,
		School: uuid.MustParse("55555555-0000-0000-0000-000000000000"),
		Others: []uuid.UUID{uuid.MustParse("11111111-0000-0000-0000-000000000000"), uuid.MustParse("99999999-0000-0000-0000-000000000000")}}
	for _, org := range []string{"Alpha Timestamps", "Beta Trust"} {
		a, err := anchortest.NewTSA(org)
		if err != nil {
			return nil, err
		}
		w.TSAs = append(w.TSAs, a)
	}
	return w, nil
}

// Add appends a seal to the school's chain, sealed a minute after the one
// before.
func (w *World) Add(kind, table, record string, commitment []byte) seal.Entry {
	at := Start
	if n := len(w.Entries); n > 0 {
		at = w.Entries[n-1].SealedAt.Add(time.Minute)
	}
	return w.AddAt(kind, table, record, commitment, at)
}

// AddAt appends a seal made at a given time.
func (w *World) AddAt(kind, table, record string, commitment []byte, at time.Time) seal.Entry {
	prev := seal.ZeroHash
	if n := len(w.Entries); n > 0 {
		prev = w.Entries[n-1].EntryHash
	}
	if commitment == nil {
		c := sha256.Sum256([]byte(table + "/" + record))
		commitment = c[:]
	}
	e := seal.Entry{TenantID: w.School, Seq: int64(len(w.Entries) + 1), Kind: kind, RecordTable: table, RecordID: record,
		Commitment: commitment, Personal: seal.ZeroHash, SealedAt: at, PrevHash: prev}
	e.EntryHash = seal.EntryHash(e)
	w.Entries = append(w.Entries, e)
	return e
}

// Rewrite changes seal seq's commitment and rehashes the chain from there,
// as someone rewriting history with database access would.
func (w *World) Rewrite(seq int64, commitment []byte) {
	w.Entries[seq-1].Commitment = commitment
	prev := seal.ZeroHash
	if seq > 1 {
		prev = w.Entries[seq-2].EntryHash
	}
	for i := seq - 1; i < int64(len(w.Entries)); i++ {
		w.Entries[i].PrevHash = prev
		w.Entries[i].EntryHash = seal.EntryHash(w.Entries[i])
		prev = w.Entries[i].EntryHash
	}
}

// AddCreated appends n created ledger seals.
func (w *World) AddCreated(n int) {
	for i := 0; i < n; i++ {
		w.Add(seal.KindCreated, "ledger_entries", uuid.NewString(), nil)
	}
}

// Heads are the heads of a checkpoint over the school's chain at seq, with
// the other schools'.
func (w *World) Heads(seq int64) []seal.Head {
	heads := []seal.Head{{School: w.School, Seq: seq, Hash: w.Entries[seq-1].EntryHash}}
	for i, o := range w.Others {
		h := sha256.Sum256([]byte(fmt.Sprintf("other %d %d", i, len(w.Checkpoints))))
		heads = append(heads, seal.Head{School: o, Seq: int64(10 + len(w.Checkpoints)), Hash: h[:]})
	}
	seal.SortHeadsFor(heads, w.leaves())
	return heads
}

// Sign signs a checkpoint over heads at t, linked to the one before, and
// has both authorities stamp it a minute later.
func (w *World) Sign(t time.Time, heads []seal.Head) (*Made, error) {
	tree, err := w.newTree(heads)
	if err != nil {
		return nil, err
	}
	root, err := tree.Root()
	if err != nil {
		return nil, err
	}
	guards := sha256.Sum256([]byte("guards"))
	cp := seal.Checkpoint{ID: int64(len(w.Checkpoints) + 1), Size: tree.Size(), Root: root, Time: t, Guards: guards[:], Leaves: w.leaves()}
	if n := len(w.Checkpoints); n > 0 {
		d := seal.Digest([]byte(w.Checkpoints[n-1].Note))
		cp.Previous = d[:]
	}
	if w.restored != nil {
		cp.Restored, cp.Previous = w.restored, w.restoredPrev
		w.restored, w.restoredPrev = nil, nil
	}
	signed, err := cp.Sign(w.Signer)
	if err != nil {
		return nil, err
	}
	m := &Made{ID: cp.ID, Time: t, Heads: heads, Note: string(signed)}
	for _, a := range w.TSAs {
		m.Anchors = append(m.Anchors, w.TSAReceipt(a, m, t.Add(time.Minute)))
	}
	w.Checkpoints = append(w.Checkpoints, m)
	return m, nil
}

// newTree builds the world's tree, unchecked for v1 so tests can make bad
// trees.
func (w *World) newTree(heads []seal.Head) (*seal.Tree, error) {
	if w.leaves() == 2 {
		return seal.NewTreeFor(heads, 2)
	}
	return newTree(heads)
}

// newTree builds without the sorted check, so tests can make bad trees.
func newTree(heads []seal.Head) (*seal.Tree, error) {
	sorted := true
	for i := 1; i < len(heads); i++ {
		if bytes.Compare(heads[i-1].School[:], heads[i].School[:]) >= 0 {
			sorted = false
		}
	}
	if sorted {
		return seal.NewTree(heads)
	}
	return seal.NewTreeUnchecked(heads)
}

// Checkpoint signs a checkpoint over the school's chain at seq.
func (w *World) Checkpoint(t time.Time, seq int64) (*Made, error) {
	return w.Sign(t, w.Heads(seq))
}

// TSAReceipt is a time-stamp of m by a at gen.
func (w *World) TSAReceipt(a *anchortest.TSA, m *Made, gen time.Time) seal.BundleAnchor {
	return seal.BundleAnchor{Provider: "https://tsa.example/" + a.Organisation, Kind: anchor.KindRFC3161,
		Token: a.Token(seal.Digest([]byte(m.Note)), gen), Complete: true, StampedAt: gen}
}

// Options are verify options trusting the world's key and authorities.
func (w *World) Options() seal.VerifyOptions {
	key := w.First
	if key == "" {
		key = w.Public
	}
	return seal.VerifyOptions{PublicKey: key, TSARoots: anchortest.Pool(w.TSAs...)}
}

// Place is the school's leaf in m: its index, proof and neighbours.
func (w *World) Place(m *Made) (seal.BundleCheckpoint, error) {
	var out seal.BundleCheckpoint
	cp, err := seal.ParseCheckpoint(noteText(m.Note))
	if err != nil {
		return out, err
	}
	v := cp.LeafVersion()
	var tree *seal.Tree
	if v == 2 {
		tree, err = seal.NewTreeFor(m.Heads, 2)
	} else {
		tree, err = newTree(m.Heads)
	}
	if err != nil {
		return out, err
	}
	idx := int64(-1)
	for i, h := range m.Heads {
		if h.School == w.School {
			idx = int64(i)
			out.HeadSeq = h.Seq
		}
	}
	if idx < 0 {
		return out, fmt.Errorf("the school is not in checkpoint %d", m.ID)
	}
	out.Checkpoint, out.HeadIndex, out.Anchors = m.Note, idx, m.Anchors
	if out.Proof, err = tree.Prove(idx); err != nil {
		return out, err
	}
	if idx > 0 {
		p, _ := tree.Prove(idx - 1)
		out.Left = seal.NeighbourOf(m.Heads[idx-1], p, v)
	}
	if idx < int64(len(m.Heads))-1 {
		p, _ := tree.Prove(idx + 1)
		out.Right = seal.NeighbourOf(m.Heads[idx+1], p, v)
	}
	return out, nil
}

// Bundle is a version 2 bundle with main as its checkpoint and history
// before it.
func (w *World) Bundle(main *Made, history ...*Made) (seal.Bundle, error) {
	p, err := w.Place(main)
	if err != nil {
		return seal.Bundle{}, err
	}
	b := seal.Bundle{Version: seal.BundleVersion, School: w.School, Entries: append([]seal.Entry(nil), w.Entries[:p.HeadSeq]...),
		Checkpoint: p.Checkpoint, HeadIndex: p.HeadIndex, Proof: p.Proof, Left: p.Left, Right: p.Right, PublicKey: w.Public, Anchors: p.Anchors,
		KeyChanges: append([]seal.BundleKeyChange(nil), w.KeyChanges...)}
	for _, h := range history {
		hp, err := w.Place(h)
		if err != nil {
			return b, err
		}
		b.History = append(b.History, hp)
	}
	return b, nil
}

// LeafJSON is a checkpoint's leaves/<id>.json body, in its leaf version's
// format.
func LeafJSON(m *Made) []byte {
	var raw []byte
	if strings.HasPrefix(m.Note, seal.OriginV2+"\n") {
		raw, _ = json.Marshal(seal.PublishedLeaves(m.Heads))
	} else {
		raw, _ = json.Marshal(LeafList(m))
	}
	return raw
}

// LeafList is a checkpoint's leaves/<id>.json body.
func LeafList(m *Made) []string { return seal.LeafHashes(m.Heads) }

// HeadOf is a school's head in m.
func HeadOf(m *Made, school uuid.UUID) seal.Head {
	for _, h := range m.Heads {
		if h.School == school {
			return h
		}
	}
	return seal.Head{}
}

// Digest is a stand-in fingerprint.
func Digest(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

// noteText is a signed note's body, up to the blank line before the
// signatures.
func noteText(signed string) string {
	i := bytes.Index([]byte(signed), []byte("\n\n"))
	if i < 0 {
		return signed
	}
	return signed[:i+1]
}
