package seal

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/google/uuid"
	"golang.org/x/mod/sumdb/tlog"
)

// Head is a chain's latest entry when a checkpoint is made.
type Head struct {
	School uuid.UUID `json:"school_id"`
	Seq    int64     `json:"seq"`
	Hash   []byte    `json:"entry_hash"`
}

// LeafData is a head as a Merkle leaf: school(16) seq(8, big-endian)
// entry_hash(32). The leaf hash is RFC 6962's sha256(0x00 || data).
func LeafData(h Head) []byte {
	var buf bytes.Buffer
	buf.Write(h.School[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(h.Seq))
	buf.Write(n[:])
	buf.Write(h.Hash)
	return buf.Bytes()
}

// SortHeads orders heads by school id bytes, the order of a checkpoint's
// leaves.
func SortHeads(heads []Head) {
	sort.Slice(heads, func(i, j int) bool { return bytes.Compare(heads[i].School[:], heads[j].School[:]) < 0 })
}

// Tree is an RFC 6962 Merkle tree over a checkpoint's heads, kept in memory.
type Tree struct {
	stored []tlog.Hash
	size   int64
}

// NewTree builds the tree over heads, which must already be sorted.
func NewTree(heads []Head) (*Tree, error) {
	t := &Tree{}
	for i, h := range heads {
		if i > 0 && bytes.Compare(heads[i-1].School[:], h.School[:]) >= 0 {
			return nil, fmt.Errorf("heads are not sorted by school")
		}
		hashes, err := tlog.StoredHashes(t.size, LeafData(h), t)
		if err != nil {
			return nil, err
		}
		t.stored = append(t.stored, hashes...)
		t.size++
	}
	return t, nil
}

// NewTreeUnchecked builds the tree over heads in the order given, sorted or
// not. Checkpoints never use it: tests do, to build the tree a dishonest
// signer could (two leaves for one school).
func NewTreeUnchecked(heads []Head) (*Tree, error) {
	t := &Tree{}
	for _, h := range heads {
		hashes, err := tlog.StoredHashes(t.size, LeafData(h), t)
		if err != nil {
			return nil, err
		}
		t.stored = append(t.stored, hashes...)
		t.size++
	}
	return t, nil
}

// ReadHashes serves the tlog package.
func (t *Tree) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, idx := range indexes {
		if idx < 0 || idx >= int64(len(t.stored)) {
			return nil, fmt.Errorf("hash %d is outside the tree", idx)
		}
		out[i] = t.stored[idx]
	}
	return out, nil
}

// Size is the number of leaves.
func (t *Tree) Size() int64 { return t.size }

// Root is the tree hash.
func (t *Tree) Root() ([]byte, error) {
	if t.size == 0 {
		return nil, ErrEmpty
	}
	h, err := tlog.TreeHash(t.size, t)
	if err != nil {
		return nil, err
	}
	return h[:], nil
}

// Prove returns the inclusion proof of leaf idx.
func (t *Tree) Prove(idx int64) ([][]byte, error) {
	p, err := tlog.ProveRecord(t.size, idx, t)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, len(p))
	for i := range p {
		out[i] = append([]byte(nil), p[i][:]...)
	}
	return out, nil
}

// CheckInclusion verifies that head is leaf idx of the tree of size with
// root.
func CheckInclusion(head Head, idx, size int64, root []byte, proof [][]byte) error {
	if len(root) != tlog.HashSize {
		return fmt.Errorf("root has the wrong length")
	}
	p := make(tlog.RecordProof, len(proof))
	for i, h := range proof {
		if len(h) != tlog.HashSize {
			return fmt.Errorf("proof hash %d has the wrong length", i)
		}
		copy(p[i][:], h)
	}
	var th tlog.Hash
	copy(th[:], root)
	return tlog.CheckRecord(p, size, th, idx, tlog.RecordHash(LeafData(head)))
}

// LeafHash is a head's leaf hash in the checkpoint tree: RFC 6962's
// sha256(0x00 || LeafData(h)). The public bucket lists these, in order, for
// every checkpoint (leaves/<id>.json), without the school ids behind them.
func LeafHash(h Head) []byte {
	lh := tlog.RecordHash(LeafData(h))
	return lh[:]
}

// LeafHashes lists the leaf hashes of a checkpoint's heads, as hex, in tree
// order: the body of leaves/<id>.json.
func LeafHashes(heads []Head) []string {
	out := make([]string, len(heads))
	for i, h := range heads {
		out[i] = hex.EncodeToString(LeafHash(h))
	}
	return out
}

// RootOfLeafHashes recomputes a checkpoint's root from its published leaf
// hashes.
func RootOfLeafHashes(leaves [][]byte) ([]byte, error) {
	if len(leaves) == 0 {
		return nil, ErrEmpty
	}
	t := &Tree{}
	for i, l := range leaves {
		if len(l) != tlog.HashSize {
			return nil, fmt.Errorf("leaf %d has the wrong length", i)
		}
		var h tlog.Hash
		copy(h[:], l)
		hashes, err := tlog.StoredHashesForRecordHash(t.size, h, t)
		if err != nil {
			return nil, err
		}
		t.stored = append(t.stored, hashes...)
		t.size++
	}
	return t.Root()
}
