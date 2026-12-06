package seal

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// Origin is the first line of a checkpoint whose leaves are LeafData (v1),
// and OriginV2 of one whose leaves are LeafDataV2: keyed by a hash of the
// school, so the public leaf list shows every school has one leaf.
const (
	Origin   = "progresso-records/v1"
	OriginV2 = "progresso-records/v2"
)

// KeyName names the checkpoint signing key.
const KeyName = "progresso-records"

// Checkpoint is what an hourly checkpoint states.
type Checkpoint struct {
	ID       int64
	Size     int64
	Root     []byte
	Time     time.Time
	Guards   []byte
	Previous []byte // sha256 of the previous signed checkpoint, nil for the first
	// Leaves is the leaf format: 1 (LeafData) or 2 (LeafDataV2). Zero is 1.
	Leaves int
	// Restored is set on the checkpoint made after a backup was restored:
	// Previous is then the digest of checkpoint From, and the checkpoints
	// after it up to Lost (with the seals they covered) were lost.
	Restored *Restore
}

// Restore declares checkpoints lost to a backup restore.
type Restore struct {
	From int64
	Lost int64
}

// LeafVersion is the checkpoint's leaf format, 1 or 2.
func (c Checkpoint) LeafVersion() int {
	if c.Leaves == 2 {
		return 2
	}
	return 1
}

// Text is the checkpoint body, in the transparency-log checkpoint layout
// (origin, size, base64 root) followed by Progresso's own lines:
//
//	progresso-records/v1
//	<leaves>
//	<base64 root>
//	checkpoint <id>
//	time <RFC 3339, UTC, seconds>
//	guards <hex fingerprint of the database guards>
//	previous <hex sha256 of the previous signed checkpoint, or none>
//	restored <from> <lost>   (only after a declared restore)
func (c Checkpoint) Text() string {
	prev := "none"
	if c.Previous != nil {
		prev = hex.EncodeToString(c.Previous)
	}
	origin := Origin
	if c.LeafVersion() == 2 {
		origin = OriginV2
	}
	text := fmt.Sprintf("%s\n%d\n%s\ncheckpoint %d\ntime %s\nguards %s\nprevious %s\n",
		origin, c.Size, base64.StdEncoding.EncodeToString(c.Root), c.ID,
		c.Time.UTC().Truncate(time.Second).Format(time.RFC3339), hex.EncodeToString(c.Guards), prev)
	if c.Restored != nil {
		text += fmt.Sprintf("restored %d %d\n", c.Restored.From, c.Restored.Lost)
	}
	return text
}

// Sign returns the signed note.
func (c Checkpoint) Sign(signer note.Signer) ([]byte, error) {
	return note.Sign(&note.Note{Text: c.Text()}, signer)
}

// Digest is what the outside witnesses timestamp: sha256 of the signed note.
func Digest(signed []byte) [32]byte { return sha256.Sum256(signed) }

// GenerateKey makes a checkpoint key pair from rand: the private key for
// SEAL_SIGNING_KEY and the public key schools and auditors check with.
func GenerateKey(rand io.Reader) (private, public string, err error) {
	return note.GenerateKey(rand, KeyName)
}

// OpenCheckpoint checks a signed checkpoint against the public key and
// reads it.
func OpenCheckpoint(signed []byte, publicKey string) (Checkpoint, error) {
	v, err := note.NewVerifier(publicKey)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint key: %w", err)
	}
	n, err := note.Open(signed, note.VerifierList(v))
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint signature: %w", err)
	}
	return ParseCheckpoint(n.Text)
}

// ParseCheckpoint reads a checkpoint body.
func ParseCheckpoint(text string) (Checkpoint, error) {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if (len(lines) != 7 && len(lines) != 8) || (lines[0] != Origin && lines[0] != OriginV2) {
		return Checkpoint{}, fmt.Errorf("not a Progresso records checkpoint")
	}
	var c Checkpoint
	if lines[0] == OriginV2 {
		c.Leaves = 2
	}
	var err error
	if c.Size, err = strconv.ParseInt(lines[1], 10, 64); err != nil || c.Size < 1 {
		return Checkpoint{}, fmt.Errorf("checkpoint size")
	}
	if c.Root, err = base64.StdEncoding.DecodeString(lines[2]); err != nil || len(c.Root) != sha256.Size {
		return Checkpoint{}, fmt.Errorf("checkpoint root")
	}
	field := func(line, name string) (string, error) {
		v, ok := strings.CutPrefix(line, name+" ")
		if !ok {
			return "", fmt.Errorf("checkpoint %s line", name)
		}
		return v, nil
	}
	v, err := field(lines[3], "checkpoint")
	if err != nil {
		return Checkpoint{}, err
	}
	if c.ID, err = strconv.ParseInt(v, 10, 64); err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint id")
	}
	if v, err = field(lines[4], "time"); err != nil {
		return Checkpoint{}, err
	}
	if c.Time, err = time.Parse(time.RFC3339, v); err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint time")
	}
	if v, err = field(lines[5], "guards"); err != nil {
		return Checkpoint{}, err
	}
	if c.Guards, err = hex.DecodeString(v); err != nil || len(c.Guards) != sha256.Size {
		return Checkpoint{}, fmt.Errorf("checkpoint guards")
	}
	if v, err = field(lines[6], "previous"); err != nil {
		return Checkpoint{}, err
	}
	if v != "none" {
		if c.Previous, err = hex.DecodeString(v); err != nil || len(c.Previous) != sha256.Size {
			return Checkpoint{}, fmt.Errorf("checkpoint previous")
		}
	}
	if len(lines) == 8 {
		v, ok := strings.CutPrefix(lines[7], "restored ")
		f := strings.Fields(v)
		if !ok || len(f) != 2 {
			return Checkpoint{}, fmt.Errorf("checkpoint restored line")
		}
		var r Restore
		if r.From, err = strconv.ParseInt(f[0], 10, 64); err != nil || r.From < 1 {
			return Checkpoint{}, fmt.Errorf("checkpoint restored from")
		}
		if r.Lost, err = strconv.ParseInt(f[1], 10, 64); err != nil || r.Lost < r.From || r.Lost >= c.ID {
			return Checkpoint{}, fmt.Errorf("checkpoint restored lost")
		}
		if c.Previous == nil {
			return Checkpoint{}, fmt.Errorf("a restored checkpoint links to the one it was restored from")
		}
		c.Restored = &r
	}
	if c.Text() != text {
		return Checkpoint{}, fmt.Errorf("checkpoint is not in its canonical form")
	}
	return c, nil
}
