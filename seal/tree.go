package seal

import (
	"bytes"
	"crypto/sha256"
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

// Version 2 leaves (checkpoints whose origin is OriginV2). A leaf is keyed
// by a hash of its school, and the public bucket lists every leaf's key and
// inner hash: anyone can then see that the keys strictly increase (so no
// school has two leaves) and recompute the root, without learning which
// school is which or how many seals it has.

// SchoolKey is a school's leaf key: sha256("progresso-records/school" 0x00 id).
func SchoolKey(school uuid.UUID) []byte {
	h := sha256.Sum256(append([]byte("progresso-records/school\x00"), school[:]...))
	return h[:]
}

// HeadInner hides a head's seal number: sha256(seq(8, big-endian) entry_hash).
func HeadInner(h Head) []byte {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(h.Seq))
	s := sha256.Sum256(append(n[:], h.Hash...))
	return s[:]
}

// LeafDataV2 is key(32) inner(32).
func LeafDataV2(h Head) []byte {
	return append(SchoolKey(h.School), HeadInner(h)...)
}

// LeafDataFor is a head's leaf data in a checkpoint of the given leaf version.
func LeafDataFor(h Head, version int) []byte {
	if version == 2 {
		return LeafDataV2(h)
	}
	return LeafData(h)
}

// LeafOrderKey is what leaves are sorted by: the school id (v1) or its key (v2).
func LeafOrderKey(h Head, version int) []byte {
	if version == 2 {
		return SchoolKey(h.School)
	}
	return h.School[:]
}

// SortHeadsFor orders heads as a checkpoint of the given leaf version does.
func SortHeadsFor(heads []Head, version int) {
	if version != 2 {
		SortHeads(heads)
		return
	}
	keys := make(map[uuid.UUID][]byte, len(heads))
	for _, h := range heads {
		keys[h.School] = SchoolKey(h.School)
	}
	sort.Slice(heads, func(i, j int) bool { return bytes.Compare(keys[heads[i].School], keys[heads[j].School]) < 0 })
}

// NewTreeFor builds the tree over heads, sorted for the leaf version.
func NewTreeFor(heads []Head, version int) (*Tree, error) {
	if version != 2 {
		return NewTree(heads)
	}
	t := &Tree{}
	var prev []byte
	for _, h := range heads {
		k := SchoolKey(h.School)
		if prev != nil && bytes.Compare(prev, k) >= 0 {
			return nil, fmt.Errorf("heads are not sorted by school key")
		}
		prev = k
		hashes, err := tlog.StoredHashes(t.size, LeafDataV2(h), t)
		if err != nil {
			return nil, err
		}
		t.stored = append(t.stored, hashes...)
		t.size++
	}
	return t, nil
}

// CheckInclusionFor is CheckInclusion for a checkpoint of the given leaf
// version.
func CheckInclusionFor(head Head, idx, size int64, root []byte, proof [][]byte, version int) error {
	return checkLeafInclusion(LeafDataFor(head, version), idx, size, root, proof)
}

func checkLeafInclusion(data []byte, idx, size int64, root []byte, proof [][]byte) error {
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
	return tlog.CheckRecord(p, size, th, idx, tlog.RecordHash(data))
}

// PublishedLeaf is one entry of a v2 checkpoint's public leaf list.
type PublishedLeaf struct {
	Key   string `json:"key"`
	Inner string `json:"inner"`
}

// PublishedLeaves is the body of leaves/<id>.json for a v2 checkpoint.
func PublishedLeaves(heads []Head) []PublishedLeaf {
	out := make([]PublishedLeaf, len(heads))
	for i, h := range heads {
		out[i] = PublishedLeaf{Key: hex.EncodeToString(SchoolKey(h.School)), Inner: hex.EncodeToString(HeadInner(h))}
	}
	return out
}

// CheckPublishedLeaves checks a v2 checkpoint's public leaf list: every key
// strictly greater than the one before (one leaf per school, across the
// whole tree), the root they give, and the school's own leaf, once, at idx.
func CheckPublishedLeaves(list []PublishedLeaf, cp Checkpoint, head Head, idx int64) error {
	if int64(len(list)) != cp.Size {
		return fmt.Errorf("%d leaves, but the checkpoint has %d", len(list), cp.Size)
	}
	leaves := make([][]byte, len(list))
	mine := SchoolKey(head.School)
	var prev []byte
	for i, l := range list {
		k, err := hex.DecodeString(l.Key)
		if err != nil || len(k) != sha256.Size {
			return fmt.Errorf("leaf %d has a bad key", i)
		}
		in, err := hex.DecodeString(l.Inner)
		if err != nil || len(in) != sha256.Size {
			return fmt.Errorf("leaf %d has a bad inner hash", i)
		}
		if prev != nil && bytes.Compare(prev, k) >= 0 {
			return fmt.Errorf("leaf %d's key does not come after the one before it: the tree could hold two leaves for one school", i)
		}
		prev = k
		if bytes.Equal(k, mine) && int64(i) != idx {
			return fmt.Errorf("the school's key is at leaf %d, not at its own leaf %d", i, idx)
		}
		h := tlog.RecordHash(append(k, in...))
		leaves[i] = h[:]
	}
	if idx < 0 || idx >= int64(len(list)) {
		return fmt.Errorf("the school's leaf %d is outside the list", idx)
	}
	if list[idx].Key != hex.EncodeToString(mine) || list[idx].Inner != hex.EncodeToString(HeadInner(head)) {
		return fmt.Errorf("the published leaf %d is not the school's head", idx)
	}
	root, err := RootOfLeafHashes(leaves)
	if err != nil {
		return err
	}
	if !bytes.Equal(root, cp.Root) {
		return fmt.Errorf("the published leaves do not give the checkpoint's root")
	}
	return nil
}
