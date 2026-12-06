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

// Origin is the first line of every checkpoint and the name of its key.
const Origin = "progresso-records/v1"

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
func (c Checkpoint) Text() string {
	prev := "none"
	if c.Previous != nil {
		prev = hex.EncodeToString(c.Previous)
	}
	return fmt.Sprintf("%s\n%d\n%s\ncheckpoint %d\ntime %s\nguards %s\nprevious %s\n",
		Origin, c.Size, base64.StdEncoding.EncodeToString(c.Root), c.ID,
		c.Time.UTC().Truncate(time.Second).Format(time.RFC3339), hex.EncodeToString(c.Guards), prev)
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
	if len(lines) != 7 || lines[0] != Origin {
		return Checkpoint{}, fmt.Errorf("not a Progresso records checkpoint")
	}
	var c Checkpoint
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
	if c.Text() != text {
		return Checkpoint{}, fmt.Errorf("checkpoint is not in its canonical form")
	}
	return c, nil
}
