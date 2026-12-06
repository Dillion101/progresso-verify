package seal

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Dillion101/progresso-verify/seal/anchor"
	"github.com/google/uuid"
)

// BundleVersion is the proof bundle format. Version 2 added the school's
// earlier checkpoints (History) and the neighbouring leaves that show the
// school has one leaf per checkpoint; version 3 the key changes. Versions 1
// and 2 are still read.
const BundleVersion = 3

// Bundle is everything a school or its auditor needs to check, without
// Progresso, that its records' seals are intact up to a timestamped
// checkpoint, and that the history before it was never rewritten.
type Bundle struct {
	Version int       `json:"version"`
	School  uuid.UUID `json:"school_id"`
	// Entries is the school's chain from seal 1 to the head in the
	// checkpoint.
	Entries []Entry `json:"entries"`
	// Checkpoint is the signed checkpoint note, as text: the latest one
	// with an outside witness.
	Checkpoint string `json:"checkpoint"`
	// HeadIndex is the school's leaf in the checkpoint's tree, and Proof its
	// inclusion proof.
	HeadIndex int64    `json:"head_index"`
	Proof     [][]byte `json:"proof"`
	// Left and Right are the leaves either side of the school's (absent at
	// the tree's edges): their schools sort just before and after this
	// one, so the tree holds no second leaf for it.
	Left  *Neighbour `json:"left,omitempty"`
	Right *Neighbour `json:"right,omitempty"`
	// PublicKey is the checkpoint key Progresso publishes. It is not
	// trusted: Verify needs the key from somewhere else.
	PublicKey string `json:"public_key"`
	// Anchors are the outside witnesses' receipts for the checkpoint.
	Anchors []BundleAnchor `json:"anchors"`
	// History are earlier checkpoints covering the school, oldest first: the
	// last of every UTC day its head moved, and every one of the last seven
	// days in which it moved. Each must agree with the chain.
	History []BundleCheckpoint `json:"history,omitempty"`
	// KeyChanges are every key change since the first checkpoint key, in
	// order (version 3). The auditor gives the first key; each change is
	// signed by the key before it and the key after.
	KeyChanges []BundleKeyChange `json:"key_changes,omitempty"`
}

// BundleKeyChange is a signed key change and its witnesses' receipts.
type BundleKeyChange struct {
	Note    string         `json:"note"`
	Anchors []BundleAnchor `json:"anchors"`
}

// Neighbour is a leaf next to the school's, with its inclusion proof. In a
// v1 checkpoint it names the head; in a v2 one only its key and inner hash,
// so no other school is named.
type Neighbour struct {
	Head  Head     `json:"head"`
	Key   []byte   `json:"key,omitempty"`
	Inner []byte   `json:"inner,omitempty"`
	Proof [][]byte `json:"proof"`
}

// NeighbourOf is the neighbour entry for head in a checkpoint of the given
// leaf version.
func NeighbourOf(head Head, proof [][]byte, version int) *Neighbour {
	if version == 2 {
		return &Neighbour{Key: SchoolKey(head.School), Inner: HeadInner(head), Proof: proof}
	}
	return &Neighbour{Head: head, Proof: proof}
}

// BundleCheckpoint is an earlier checkpoint and the school's place in it.
type BundleCheckpoint struct {
	Checkpoint string         `json:"checkpoint"`
	HeadIndex  int64          `json:"head_index"`
	HeadSeq    int64          `json:"head_seq"`
	Proof      [][]byte       `json:"proof"`
	Left       *Neighbour     `json:"left,omitempty"`
	Right      *Neighbour     `json:"right,omitempty"`
	Anchors    []BundleAnchor `json:"anchors"`
}

// BundleAnchor is one witness's receipt. Provider is what Progresso calls
// the witness; Verify names a TSA from its certificate instead.
type BundleAnchor struct {
	Provider  string    `json:"provider"`
	Kind      string    `json:"kind"`
	Token     []byte    `json:"token"`
	Complete  bool      `json:"complete"`
	StampedAt time.Time `json:"stamped_at"`
}

// Witness time limits: an RFC 3161 time-stamp counts only when its time is
// within these bounds of the checkpoint's signed time (a stamp much later
// would also fit a checkpoint forged after the fact).
const (
	TSABefore = 5 * time.Minute
	TSAAfter  = 3 * time.Hour
	// A Bitcoin block whose time is given must be within these bounds:
	// calendars commit within hours, and block times may be two hours off.
	BlockBefore = 2 * time.Hour
	BlockAfter  = 24 * time.Hour
)

// DefaultMinWitnesses is how many distinct witnesses the main checkpoint
// needs.
const DefaultMinWitnesses = 2

// AnchorResult is what one receipt proves.
type AnchorResult struct {
	// Provider is the bundle's label; Witness is who actually vouches, read
	// from the receipt itself ("TSA: <certificate organisation>" or
	// "Bitcoin"), set only when the receipt counts.
	Provider string
	Kind     string
	Witness  string
	// Time is the TSA's time, for an RFC 3161 token that checks out.
	Time time.Time
	// BitcoinHeights are the blocks an OpenTimestamps proof reaches, and
	// BitcoinRoots the Merkle roots it claims for them (explorer byte
	// order). Empty while pending.
	BitcoinHeights []uint64
	BitcoinRoots   []string
	// Unconfirmed is true when the proof reaches Bitcoin but no block
	// header was given to compare with: it does not count yet.
	Unconfirmed bool
	Pending     bool
	Err         error
}

// CheckpointResult is one checkpoint that checked out.
type CheckpointResult struct {
	Checkpoint Checkpoint
	Note       string
	HeadIndex  int64
	Head       Head
	Left       *Neighbour
	Right      *Neighbour
	Anchors    []AnchorResult
	// Witnesses are the distinct witnesses that fix the checkpoint in time.
	Witnesses []string
	// Unconfirmed counts the extra witnesses block headers would confirm.
	Unconfirmed int
}

// Report is the outcome of Verify.
type Report struct {
	School     uuid.UUID
	Seals      int64
	Version    int
	Checkpoint Checkpoint
	Anchors    []AnchorResult
	Main       CheckpointResult
	History    []CheckpointResult
	// Witnesses are the main checkpoint's distinct witnesses. Witnessed is
	// true when there are at least MinWitnesses of them; Unconfirmable when
	// there are not, but Bitcoin block headers could make up the shortfall.
	Witnesses     []string
	MinWitnesses  int
	Witnessed     bool
	Unconfirmable bool
	// Unwitnessed lists the earlier checkpoints no outside witness confirms.
	Unwitnessed []int64
	// Links counts the previous-checkpoint links checked between included
	// checkpoints with consecutive ids.
	Links int
	// Gaps name seals whose first checkpoint in the bundle is much later
	// than the seal: the checkpoints that would show that part of the
	// history were left out, so it cannot be confirmed.
	Gaps      []string
	Semantics SemanticReport
	Warnings  []string
	// KeyChanges are the key changes followed, and Restores the restores
	// Progresso declared (checkpoints and seals lost, in plain words).
	KeyChanges []KeyChangeResult
	Restores   []string
}

// KeyChangeResult is a key change that checked out, and who witnessed it.
type KeyChangeResult struct {
	Change    KeyChange
	Note      string
	Witnesses []string
}

// OK reports a bundle that fully checks out: witnessed, with its history
// complete and no impossible seal.
func (r Report) OK() bool { return r.Witnessed && len(r.Gaps) == 0 && len(r.Semantics.Problems) == 0 }

// BitcoinHeader is what the auditor supplies, from their own node or an
// explorer, for a block an OpenTimestamps proof claims.
type BitcoinHeader struct {
	// MerkleRoot is in the byte order explorers display.
	MerkleRoot []byte
	// Time is the block's time, when known.
	Time time.Time
}

// VerifyOptions tunes Verify.
type VerifyOptions struct {
	// PublicKey is required: the checkpoint key obtained from somewhere other
	// than the bundle itself.
	PublicKey string
	// TSARoots are trusted roots for RFC 3161 tokens; nil uses the system's.
	TSARoots *x509.CertPool
	// Expect are seals the school holds a copy of (from its termly records
	// statements, receipts or report cards): each must still be in the
	// chain, unchanged.
	Expect []Pin
	// BitcoinHeaders confirm OpenTimestamps proofs: block height to header.
	// Without them a Bitcoin attestation does not count.
	BitcoinHeaders map[uint64]BitcoinHeader
	// MinWitnesses is how many distinct witnesses the main checkpoint needs
	// (0 means DefaultMinWitnesses).
	MinWitnesses int

	keyring *Keyring
}

// ErrNoKey means Verify was not given the checkpoint key.
var ErrNoKey = errors.New("the checkpoint public key is required: a key read from the bundle itself proves nothing")

// Pin is a seal the school wrote down: its number and its hash, or the
// first 8 or more bytes of it as printed on a receipt or report card.
type Pin struct {
	Seq  int64
	Hash []byte
}

// ParsePin reads a seal as a statement, receipt or report card prints it:
// "4812:3fa9c1d2...", "Seal 4812: 3fa9..." or "Seal 4812 (middle dot) 3fa9...". The
// fingerprint may be cut short to 16 hexadecimal characters.
func ParsePin(s string) (Pin, error) {
	t := strings.TrimSpace(s)
	if len(t) > 4 && strings.EqualFold(t[:4], "seal") {
		t = t[4:]
	}
	t = strings.ReplaceAll(t, "\u00b7", ":")
	seq, hash, ok := strings.Cut(t, ":")
	if !ok {
		f := strings.Fields(t)
		if len(f) != 2 {
			return Pin{}, fmt.Errorf("%q: write it as SEAL:FINGERPRINT, as printed", s)
		}
		seq, hash = f[0], f[1]
	}
	n, err := strconv.ParseInt(strings.ReplaceAll(strings.TrimSpace(seq), ",", ""), 10, 64)
	if err != nil || n < 1 {
		return Pin{}, fmt.Errorf("%q: the seal number is not a whole number", s)
	}
	hx := strings.TrimSpace(hash)
	h, err := hex.DecodeString(hx)
	if err != nil || len(hx) < 16 || len(h) > sha256.Size {
		return Pin{}, fmt.Errorf("%q: the fingerprint is not 16 to 64 hexadecimal characters", s)
	}
	return Pin{Seq: n, Hash: h}, nil
}

// checkPins confirms every seal the school holds is still in the chain as
// it was. entries start at seal 1 (VerifyChain has checked that).
func checkPins(entries []Entry, pins []Pin) error {
	for _, p := range pins {
		if p.Seq > int64(len(entries)) {
			return fmt.Errorf("seal %d, which you hold, is missing: the chain now ends at seal %d", p.Seq, len(entries))
		}
		if len(p.Hash) < 8 || !bytes.HasPrefix(entries[p.Seq-1].EntryHash, p.Hash) {
			return fmt.Errorf("seal %d is not the one you hold: the records up to it were rewritten after you received it", p.Seq)
		}
	}
	return nil
}

// HeadPins are the heads of every checkpoint in a verified bundle, as pins:
// a later bundle must still contain them (progresso-verify -previous).
func HeadPins(r Report) []Pin {
	var out []Pin
	for _, c := range append(append([]CheckpointResult{}, r.History...), r.Main) {
		out = append(out, Pin{Seq: c.Head.Seq, Hash: c.Head.Hash})
	}
	return out
}

// Verify checks a bundle offline: the chain adds up; its head is the
// school's only leaf in the signed checkpoint; every earlier checkpoint in
// the bundle is signed, holds the chain's seal at its head and is linked to
// the ones next to it; each witness's receipt is for its checkpoint and
// close to its time; and no seal says something impossible. It returns an
// error when the chain or a checkpoint fails. Receipts that fail, too few
// witnesses and impossible seals are in the Report (see Report.OK).
func Verify(b Bundle, opts VerifyOptions) (Report, error) {
	r := Report{Version: b.Version, MinWitnesses: opts.MinWitnesses}
	if r.MinWitnesses <= 0 {
		r.MinWitnesses = DefaultMinWitnesses
	}
	switch b.Version {
	case 1:
		r.Warnings = append(r.Warnings, "this is a version 1 bundle: earlier checkpoints are not in it, so the history before its checkpoint is not checked, nor that the school has one leaf in it")
	case 2, BundleVersion:
	default:
		return r, fmt.Errorf("bundle version %d is not supported", b.Version)
	}
	if opts.PublicKey == "" {
		return r, ErrNoKey
	}
	if b.Version < 3 && len(b.KeyChanges) > 0 {
		return r, fmt.Errorf("a version %d bundle has no key changes", b.Version)
	}
	notes := make([]string, len(b.KeyChanges))
	for i, k := range b.KeyChanges {
		notes[i] = k.Note
	}
	ring, changes, err := NewKeyring(opts.PublicKey, notes)
	if err != nil {
		return r, err
	}
	for i, k := range changes {
		kr := KeyChangeResult{Change: k, Note: b.KeyChanges[i].Note}
		digest := Digest([]byte(b.KeyChanges[i].Note))
		for _, a := range b.KeyChanges[i].Anchors {
			if ar := checkAnchor(a, digest, k.Time, opts); ar.Witness != "" {
				kr.Witnesses = append(kr.Witnesses, ar.Witness)
			}
		}
		if len(kr.Witnesses) == 0 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("the key change to %s (from checkpoint %d) has no outside witness", k.New, k.From))
		}
		r.KeyChanges = append(r.KeyChanges, kr)
	}
	opts.keyring = ring
	if b.PublicKey != "" && !ring.Has(b.PublicKey) {
		return r, fmt.Errorf("the bundle's checkpoint key is not the key you gave, nor one it was changed to")
	}
	r.School = b.School
	if len(b.Entries) == 0 {
		return r, fmt.Errorf("the bundle has no seals")
	}
	for _, e := range b.Entries {
		if e.TenantID != b.School {
			return r, fmt.Errorf("seal %d belongs to another school", e.Seq)
		}
	}
	if err := VerifyChain(b.Entries, nil); err != nil {
		return r, err
	}
	if err := checkPins(b.Entries, opts.Expect); err != nil {
		return r, err
	}
	last := b.Entries[len(b.Entries)-1]
	r.Seals = last.Seq
	v2 := b.Version >= 2

	main, err := openCheckpoint(b.School, b.Checkpoint, Head{School: b.School, Seq: last.Seq, Hash: last.EntryHash},
		b.HeadIndex, b.Proof, b.Left, b.Right, b.Anchors, v2, opts)
	if err != nil {
		return r, fmt.Errorf("the chain's last seal is not in the checkpoint: %w", err)
	}
	r.Main, r.Checkpoint, r.Anchors, r.Witnesses = main, main.Checkpoint, main.Anchors, main.Witnesses
	r.Witnessed = len(main.Witnesses) >= r.MinWitnesses
	r.Unconfirmable = !r.Witnessed && len(main.Witnesses)+main.Unconfirmed >= r.MinWitnesses

	if !v2 && len(b.History) > 0 {
		return r, fmt.Errorf("a version 1 bundle has no history")
	}
	var prevID int64
	for i, h := range b.History {
		if h.HeadSeq < 1 || h.HeadSeq > last.Seq {
			return r, fmt.Errorf("earlier checkpoint %d names seal %d, which is not in the chain", i+1, h.HeadSeq)
		}
		e := b.Entries[h.HeadSeq-1]
		c, err := openCheckpoint(b.School, h.Checkpoint, Head{School: b.School, Seq: e.Seq, Hash: e.EntryHash},
			h.HeadIndex, h.Proof, h.Left, h.Right, h.Anchors, true, opts)
		if err != nil {
			return r, fmt.Errorf("earlier checkpoint %d does not hold seal %d of this chain: the history was rewritten after it was signed: %w", checkpointID(h.Checkpoint), h.HeadSeq, err)
		}
		if c.Checkpoint.ID <= prevID || c.Checkpoint.ID >= main.Checkpoint.ID {
			return r, fmt.Errorf("earlier checkpoint %d is out of order", c.Checkpoint.ID)
		}
		if i > 0 {
			p := r.History[i-1]
			if c.Head.Seq < p.Head.Seq {
				return r, fmt.Errorf("checkpoint %d has the chain shorter (seal %d) than checkpoint %d before it (seal %d)", c.Checkpoint.ID, c.Head.Seq, p.Checkpoint.ID, p.Head.Seq)
			}
			if !c.Checkpoint.Time.After(p.Checkpoint.Time) {
				return r, fmt.Errorf("checkpoint %d is not signed after checkpoint %d", c.Checkpoint.ID, p.Checkpoint.ID)
			}
		}
		prevID = c.Checkpoint.ID
		r.History = append(r.History, c)
		if len(c.Witnesses) == 0 {
			r.Unwitnessed = append(r.Unwitnessed, c.Checkpoint.ID)
		}
	}
	if n := len(r.History); n > 0 {
		p := r.History[n-1]
		if main.Head.Seq < p.Head.Seq || !main.Checkpoint.Time.After(p.Checkpoint.Time) {
			return r, fmt.Errorf("checkpoint %d does not come after checkpoint %d", main.Checkpoint.ID, p.Checkpoint.ID)
		}
	}
	all := append(append([]CheckpointResult{}, r.History...), main)
	for i := 1; i < len(all); i++ {
		if rs := all[i].Checkpoint.Restored; rs != nil {
			// A declared restore links to the checkpoint it went back to,
			// which the bundle must hold, and nothing may have been kept from
			// the lost range.
			if all[i-1].Checkpoint.ID != rs.From {
				return r, fmt.Errorf("checkpoint %d declares a restore from checkpoint %d, which is not the checkpoint before it in the bundle", all[i].Checkpoint.ID, rs.From)
			}
			d := Digest([]byte(all[i-1].Note))
			if !bytes.Equal(all[i].Checkpoint.Previous, d[:]) {
				return r, fmt.Errorf("checkpoint %d does not link to checkpoint %d it declares it was restored from", all[i].Checkpoint.ID, rs.From)
			}
			r.Links++
			r.Restores = append(r.Restores, restoreText(all[i].Checkpoint))
			continue
		}
		if all[i].Checkpoint.ID != all[i-1].Checkpoint.ID+1 {
			continue
		}
		d := Digest([]byte(all[i-1].Note))
		if !bytes.Equal(all[i].Checkpoint.Previous, d[:]) {
			return r, fmt.Errorf("checkpoint %d does not link to checkpoint %d before it", all[i].Checkpoint.ID, all[i-1].Checkpoint.ID)
		}
		r.Links++
	}
	if v2 {
		r.Gaps = historyGaps(b.Entries, all)
	}
	covers := make([]Cover, len(all))
	for i, c := range all {
		covers[i] = Cover{Checkpoint: c.Checkpoint.ID, Seq: c.Head.Seq, Time: c.Checkpoint.Time}
	}
	r.Semantics = CheckSemantics(b.Entries, covers)
	return r, nil
}

// HistoryGap is how long after a seal the bundle must hold a checkpoint
// covering it: the last checkpoint of the seal's day, at most a day and an
// hour (checkpoints are hourly) after it.
const HistoryGap = 26 * time.Hour

// historyGaps finds seals whose first covering checkpoint in the bundle is
// too late: the bundle left out the history around them.
func historyGaps(entries []Entry, cps []CheckpointResult) []string {
	var out []string
	ci := 0
	reported := map[int64]bool{}
	for _, e := range entries {
		for ci < len(cps) && cps[ci].Head.Seq < e.Seq {
			ci++
		}
		if ci == len(cps) {
			break
		}
		c := cps[ci]
		if c.Checkpoint.Time.Sub(e.SealedAt) > HistoryGap && !reported[c.Checkpoint.ID] {
			reported[c.Checkpoint.ID] = true
			out = append(out, fmt.Sprintf("seal %d (%s) is first covered by checkpoint %d (%s): the checkpoints between are not in the bundle",
				e.Seq, e.SealedAt.UTC().Format(time.RFC3339), c.Checkpoint.ID, c.Checkpoint.Time.UTC().Format(time.RFC3339)))
		}
	}
	return out
}

// restoreText says a declared restore in plain words.
func restoreText(c Checkpoint) string {
	rs := c.Restored
	if rs.Lost == rs.From {
		return fmt.Sprintf("Progresso restored a backup on %s, back to checkpoint %d; nothing after it had been checkpointed, so nothing was lost", c.Time.UTC().Format("2 January 2006"), rs.From)
	}
	return fmt.Sprintf("Progresso restored a backup on %s, back to checkpoint %d: checkpoints %d to %d, and every change they covered, were lost, as Progresso declared. A seal you hold from that time will not match", c.Time.UTC().Format("2 January 2006"), rs.From, rs.From+1, rs.Lost)
}

// checkpointID reads a note's id for a message, without trusting it.
func checkpointID(note string) int64 {
	for _, line := range strings.Split(note, "\n") {
		if v, ok := strings.CutPrefix(line, "checkpoint "); ok {
			n, _ := strconv.ParseInt(v, 10, 64)
			return n
		}
	}
	return 0
}

// openCheckpoint checks one signed checkpoint: the signature, the head's
// inclusion, the neighbours (unique) and the receipts.
func openCheckpoint(school uuid.UUID, note string, head Head, idx int64, proof [][]byte, left, right *Neighbour, anchors []BundleAnchor, unique bool, opts VerifyOptions) (CheckpointResult, error) {
	res := CheckpointResult{Note: note, HeadIndex: idx, Head: head, Left: left, Right: right}
	key, revoked := opts.PublicKey, (*time.Time)(nil)
	if opts.keyring != nil {
		key, revoked = opts.keyring.For(checkpointID(note))
	}
	cp, err := OpenCheckpoint([]byte(note), key)
	if err != nil {
		return res, err
	}
	if opts.keyring != nil {
		if k, _ := opts.keyring.For(cp.ID); k != key {
			return res, fmt.Errorf("checkpoint %d is signed with a key that was not in use for it", cp.ID)
		}
	}
	res.Checkpoint = cp
	if err := CheckInclusionFor(head, idx, cp.Size, cp.Root, proof, cp.LeafVersion()); err != nil {
		return res, err
	}
	if unique {
		if err := checkUnique(school, idx, cp, left, right); err != nil {
			return res, fmt.Errorf("checkpoint %d: %w", cp.ID, err)
		}
	}
	digest := Digest([]byte(note))
	seen := map[string]bool{}
	unconfirmed := false
	for _, a := range anchors {
		ar := checkAnchor(a, digest, cp.Time, opts)
		if ar.Witness != "" && !seen[ar.Witness] {
			seen[ar.Witness] = true
			res.Witnesses = append(res.Witnesses, ar.Witness)
		}
		if ar.Unconfirmed {
			unconfirmed = true
		}
		res.Anchors = append(res.Anchors, ar)
	}
	if unconfirmed && !seen[witnessBitcoin] {
		res.Unconfirmed = 1
	}
	// A checkpoint signed by a key revoked later counts only if a time-stamp
	// authority fixed it in time before the revocation: after it, whoever
	// leaked the key could have signed anything.
	if revoked != nil {
		before := false
		for _, ar := range res.Anchors {
			before = before || (ar.Kind == anchor.KindRFC3161 && ar.Witness != "" && ar.Time.Before(*revoked))
		}
		if !before {
			return res, fmt.Errorf("checkpoint %d is signed with a key revoked on %s, and no time-stamp shows it was signed before then", cp.ID, revoked.UTC().Format(time.RFC3339))
		}
	}
	return res, nil
}

// checkUnique proves the school has one leaf: the leaves either side are
// in the tree and their schools sort strictly before and after it.
func checkUnique(school uuid.UUID, idx int64, cp Checkpoint, left, right *Neighbour) error {
	if cp.LeafVersion() == 2 {
		return checkUniqueV2(school, idx, cp, left, right)
	}
	if idx > 0 {
		if left == nil {
			return fmt.Errorf("the leaf before the school's is missing, so the tree could hold a second leaf for it")
		}
		if bytes.Compare(left.Head.School[:], school[:]) >= 0 {
			return fmt.Errorf("the leaf before the school's does not sort before it: the tree is not one leaf per school")
		}
		if err := CheckInclusion(left.Head, idx-1, cp.Size, cp.Root, left.Proof); err != nil {
			return fmt.Errorf("the leaf before the school's: %w", err)
		}
	} else if left != nil {
		return fmt.Errorf("the school's leaf is the first, yet a leaf before it is given")
	}
	if idx < cp.Size-1 {
		if right == nil {
			return fmt.Errorf("the leaf after the school's is missing, so the tree could hold a second leaf for it")
		}
		if bytes.Compare(school[:], right.Head.School[:]) >= 0 {
			return fmt.Errorf("the leaf after the school's does not sort after it: the tree is not one leaf per school")
		}
		if err := CheckInclusion(right.Head, idx+1, cp.Size, cp.Root, right.Proof); err != nil {
			return fmt.Errorf("the leaf after the school's: %w", err)
		}
	} else if right != nil {
		return fmt.Errorf("the school's leaf is the last, yet a leaf after it is given")
	}
	return nil
}

const witnessBitcoin = "Bitcoin"

// checkAnchor checks one receipt against its checkpoint.
func checkAnchor(a BundleAnchor, digest [32]byte, at time.Time, opts VerifyOptions) AnchorResult {
	res := AnchorResult{Provider: a.Provider, Kind: a.Kind}
	switch a.Kind {
	case anchor.KindRFC3161:
		t, org, err := anchor.VerifyTSASigner(a.Token, digest, opts.TSARoots)
		res.Time = t
		if err != nil {
			res.Err = err
			break
		}
		if t.Before(at.Add(-TSABefore)) || t.After(at.Add(TSAAfter)) {
			res.Err = fmt.Errorf("stamped at %s, too far from the checkpoint's time %s: it does not count", t.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339))
			break
		}
		res.Witness = "TSA: " + org
	case anchor.KindOTS:
		atts, err := anchor.InspectOTS(a.Token, digest)
		if err != nil {
			res.Err = err
			break
		}
		for _, x := range atts {
			if x.Kind == "pending" {
				res.Pending = true
			}
		}
		for _, att := range atts {
			if att.Kind != "bitcoin" {
				continue
			}
			res.Pending = false
			root := reversed(att.MerkleRoot)
			res.BitcoinHeights = append(res.BitcoinHeights, att.Height)
			res.BitcoinRoots = append(res.BitcoinRoots, hex.EncodeToString(root))
			if opts.BitcoinHeaders == nil {
				res.Unconfirmed = true
				continue
			}
			hdr, ok := opts.BitcoinHeaders[att.Height]
			if !ok {
				res.Unconfirmed = true
				continue
			}
			if !bytes.Equal(hdr.MerkleRoot, root) {
				res.Err = fmt.Errorf("block %d's Merkle root is %x, but the proof claims %x: the proof is false", att.Height, hdr.MerkleRoot, root)
				res.Unconfirmed = false
				res.Witness = ""
				return res
			}
			if !hdr.Time.IsZero() && (hdr.Time.Before(at.Add(-BlockBefore)) || hdr.Time.After(at.Add(BlockAfter))) {
				res.Err = fmt.Errorf("block %d (%s) is too far from the checkpoint's time %s: it does not count", att.Height, hdr.Time.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339))
				res.Unconfirmed = false
				res.Witness = ""
				return res
			}
			res.Witness = witnessBitcoin
		}
		if res.Witness != "" {
			res.Unconfirmed = false
		}
	default:
		res.Err = fmt.Errorf("unknown receipt kind %q", a.Kind)
	}
	return res
}

// reversed gives a Bitcoin hash in the byte order explorers display.
func reversed(b []byte) []byte {
	out := bytes.Clone(b)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// checkUniqueV2 is checkUnique for v2 leaves: the neighbours' keys sort
// strictly before and after the school's key.
func checkUniqueV2(school uuid.UUID, idx int64, cp Checkpoint, left, right *Neighbour) error {
	mine := SchoolKey(school)
	side := func(n *Neighbour, at int64, name string, before bool) error {
		if len(n.Key) != sha256.Size || len(n.Inner) != sha256.Size {
			return fmt.Errorf("the leaf %s the school's has no key and inner hash", name)
		}
		c := bytes.Compare(n.Key, mine)
		if (before && c >= 0) || (!before && c <= 0) {
			return fmt.Errorf("the leaf %s the school's does not sort %s it: the tree is not one leaf per school", name, name)
		}
		if err := checkLeafInclusion(append(append([]byte{}, n.Key...), n.Inner...), at, cp.Size, cp.Root, n.Proof); err != nil {
			return fmt.Errorf("the leaf %s the school's: %w", name, err)
		}
		return nil
	}
	if idx > 0 {
		if left == nil {
			return fmt.Errorf("the leaf before the school's is missing, so the tree could hold a second leaf for it")
		}
		if err := side(left, idx-1, "before", true); err != nil {
			return err
		}
	} else if left != nil {
		return fmt.Errorf("the school's leaf is the first, yet a leaf before it is given")
	}
	if idx < cp.Size-1 {
		if right == nil {
			return fmt.Errorf("the leaf after the school's is missing, so the tree could hold a second leaf for it")
		}
		if err := side(right, idx+1, "after", false); err != nil {
			return err
		}
	} else if right != nil {
		return fmt.Errorf("the school's leaf is the last, yet a leaf after it is given")
	}
	return nil
}
