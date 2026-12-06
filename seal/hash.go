// Package seal holds the parts of records integrity that need no database:
// the hash of a chain entry (which must equal what PostgreSQL computes in
// progresso_seal_entry_hash, migration 000119), the Merkle tree over chain
// heads, the signed checkpoint note and the offline check of a proof bundle.
//
// Everything here is deterministic and documented byte for byte, so an
// auditor can reimplement it from this file alone.
package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// PlatformChain is the chain for actions outside any school: super admin
// actions with no school, and the record that a school was purged.
var PlatformChain = uuid.Nil

// Kinds of seal entry.
const (
	KindGenesis  = "genesis"
	KindCreated  = "created"
	KindChanged  = "changed"
	KindDeleted  = "deleted"
	KindRedacted = "redacted"
	KindPurged   = "purged"
)

// Entry is one linked seal in a school's chain.
type Entry struct {
	TenantID    uuid.UUID `json:"school_id"`
	Seq         int64     `json:"seq"`
	Kind        string    `json:"kind"`
	RecordTable string    `json:"record_table"`
	RecordID    string    `json:"record_id"`
	Commitment  []byte    `json:"commitment"`
	Personal    []byte    `json:"personal"`
	SealedAt    time.Time `json:"sealed_at"`
	PrevHash    []byte    `json:"prev_hash"`
	EntryHash   []byte    `json:"entry_hash"`
}

// ZeroHash is the previous hash of a chain's first entry.
var ZeroHash = make([]byte, sha256.Size)

func lp(buf *bytes.Buffer, s string) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	buf.Write(n[:])
	buf.WriteString(s)
}

// EntryHash is
//
//	sha256("progresso/v1/seal" 0x00 school(16) seq(8, big-endian)
//	       lp(kind) lp(table) lp(record) commitment(32) personal(32)
//	       sealed_at as microseconds since 1970 UTC (8, big-endian) prev(32))
//
// where lp(s) is the 4-byte big-endian length of s's UTF-8 bytes, then the
// bytes.
func EntryHash(e Entry) []byte {
	var buf bytes.Buffer
	buf.WriteString("progresso/v1/seal")
	buf.WriteByte(0)
	buf.Write(e.TenantID[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(e.Seq))
	buf.Write(n[:])
	lp(&buf, e.Kind)
	lp(&buf, e.RecordTable)
	lp(&buf, e.RecordID)
	buf.Write(e.Commitment)
	buf.Write(e.Personal)
	binary.BigEndian.PutUint64(n[:], uint64(e.SealedAt.UnixMicro()))
	buf.Write(n[:])
	buf.Write(e.PrevHash)
	sum := sha256.Sum256(buf.Bytes())
	return sum[:]
}

// ChainProblem names the first entry where a chain stops adding up.
type ChainProblem struct {
	Seq    int64
	Reason string
}

func (p *ChainProblem) Error() string {
	return fmt.Sprintf("seal %d: %s", p.Seq, p.Reason)
}

// VerifyChain checks that entries are consecutive, each links to the one
// before and each hash is what its contents give. prev is the hash before
// the first entry (ZeroHash when entries start at seq 1).
func VerifyChain(entries []Entry, prev []byte) error {
	if len(entries) == 0 {
		return nil
	}
	if prev == nil {
		if entries[0].Seq != 1 {
			return &ChainProblem{Seq: entries[0].Seq, Reason: "the chain does not start at 1 and no earlier hash was given"}
		}
		prev = ZeroHash
	}
	school := entries[0].TenantID
	for i, e := range entries {
		if e.TenantID != school {
			return &ChainProblem{Seq: e.Seq, Reason: "belongs to another chain"}
		}
		if i > 0 && e.Seq != entries[i-1].Seq+1 {
			return &ChainProblem{Seq: e.Seq, Reason: fmt.Sprintf("follows seal %d: a seal is missing", entries[i-1].Seq)}
		}
		if len(e.Commitment) != sha256.Size || len(e.Personal) != sha256.Size {
			return &ChainProblem{Seq: e.Seq, Reason: "a fingerprint has the wrong length"}
		}
		if !bytes.Equal(e.PrevHash, prev) {
			return &ChainProblem{Seq: e.Seq, Reason: "does not link to the seal before it"}
		}
		if !bytes.Equal(EntryHash(e), e.EntryHash) {
			return &ChainProblem{Seq: e.Seq, Reason: "its contents do not give its hash"}
		}
		prev = e.EntryHash
	}
	return nil
}

// ErrEmpty is returned for a checkpoint with no chains.
var ErrEmpty = errors.New("no chains to checkpoint")
