package seal

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// KeyChangeOrigin starts every key change.
const KeyChangeOrigin = "progresso-records/key-change/v1"

// KeyChange moves checkpoint signing to a new key. It is signed by both the
// old key and the new one, so only whoever holds the old key can name its
// successor, and is witnessed like a checkpoint.
//
//	progresso-records/key-change/v1
//	old <old verifier key>
//	new <new verifier key>
//	from <first checkpoint id the new key signs>
//	time <RFC 3339, UTC, seconds>
//	revoked <RFC 3339 from which the old key is no longer trusted, or none>
//
// Revoked is set when the old key may have leaked: a checkpoint the old key
// signed then counts only if a time-stamp authority witnessed it before that
// time. A plain rotation leaves it "none".
type KeyChange struct {
	Old     string
	New     string
	From    int64
	Time    time.Time
	Revoked *time.Time
}

// Text is the key change's body.
func (k KeyChange) Text() string {
	rev := "none"
	if k.Revoked != nil {
		rev = k.Revoked.UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	return fmt.Sprintf("%s\nold %s\nnew %s\nfrom %d\ntime %s\nrevoked %s\n",
		KeyChangeOrigin, k.Old, k.New, k.From, k.Time.UTC().Truncate(time.Second).Format(time.RFC3339), rev)
}

// Sign signs the key change with the old key and the new one.
func (k KeyChange) Sign(old, new note.Signer) ([]byte, error) {
	return note.Sign(&note.Note{Text: k.Text()}, old, new)
}

// ParseKeyChange reads a key change body.
func ParseKeyChange(text string) (KeyChange, error) {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 6 || lines[0] != KeyChangeOrigin {
		return KeyChange{}, fmt.Errorf("not a Progresso records key change")
	}
	field := func(i int, name string) (string, error) {
		v, ok := strings.CutPrefix(lines[i], name+" ")
		if !ok || v == "" {
			return "", fmt.Errorf("key change %s line", name)
		}
		return v, nil
	}
	var k KeyChange
	var err error
	if k.Old, err = field(1, "old"); err != nil {
		return k, err
	}
	if k.New, err = field(2, "new"); err != nil {
		return k, err
	}
	v, err := field(3, "from")
	if err != nil {
		return k, err
	}
	if k.From, err = strconv.ParseInt(v, 10, 64); err != nil || k.From < 1 {
		return k, fmt.Errorf("key change from")
	}
	if v, err = field(4, "time"); err != nil {
		return k, err
	}
	if k.Time, err = time.Parse(time.RFC3339, v); err != nil {
		return k, fmt.Errorf("key change time")
	}
	if v, err = field(5, "revoked"); err != nil {
		return k, err
	}
	if v != "none" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return k, fmt.Errorf("key change revoked")
		}
		k.Revoked = &t
	}
	if k.Old == k.New {
		return k, fmt.Errorf("a key change names the same key twice")
	}
	if k.Text() != text {
		return k, fmt.Errorf("key change is not in its canonical form")
	}
	return k, nil
}

// OpenKeyChange checks a signed key change: both the old key and the new
// key it names must have signed it.
func OpenKeyChange(signed []byte, oldKey string) (KeyChange, error) {
	oldV, err := note.NewVerifier(oldKey)
	if err != nil {
		return KeyChange{}, fmt.Errorf("key change: old key: %w", err)
	}
	// Read the body first (unverified) to learn the new key, then check
	// both signatures over it.
	unverified, err := note.Open(signed, note.VerifierList(oldV))
	if err != nil {
		return KeyChange{}, fmt.Errorf("key change is not signed by the current key: %w", err)
	}
	k, err := ParseKeyChange(unverified.Text)
	if err != nil {
		return KeyChange{}, err
	}
	if k.Old != oldKey {
		return KeyChange{}, fmt.Errorf("key change replaces another key than the current one")
	}
	newV, err := note.NewVerifier(k.New)
	if err != nil {
		return KeyChange{}, fmt.Errorf("key change: new key: %w", err)
	}
	n, err := note.Open(signed, note.VerifierList(oldV, newV))
	if err != nil {
		return KeyChange{}, err
	}
	var byOld, byNew bool
	for _, s := range n.Sigs {
		byOld = byOld || s.Hash == oldV.KeyHash()
		byNew = byNew || s.Hash == newV.KeyHash()
	}
	if !byOld || !byNew {
		return KeyChange{}, fmt.Errorf("key change must be signed by both the old and the new key")
	}
	return k, nil
}

// Keyring is the checkpoint keys over time: the first key (given by the
// auditor) and each key that followed through a key change.
type Keyring struct {
	keys []ringKey
}

type ringKey struct {
	key     string
	from    int64
	revoked *time.Time
}

// NewKeyring starts from the key the auditor trusts and follows the key
// changes, in order. Each must be signed by the key before it.
func NewKeyring(first string, changes []string) (*Keyring, []KeyChange, error) {
	r := &Keyring{keys: []ringKey{{key: first}}}
	var out []KeyChange
	for i, c := range changes {
		cur := &r.keys[len(r.keys)-1]
		k, err := OpenKeyChange([]byte(c), cur.key)
		if err != nil {
			return nil, nil, fmt.Errorf("key change %d: %w", i+1, err)
		}
		if k.From <= cur.from {
			return nil, nil, fmt.Errorf("key change %d starts at checkpoint %d, not after the key before it (%d)", i+1, k.From, cur.from)
		}
		cur.revoked = k.Revoked
		r.keys = append(r.keys, ringKey{key: k.New, from: k.From})
		out = append(out, k)
	}
	return r, out, nil
}

// For is the key that signs checkpoint id, and when it was revoked (nil
// when it never was).
func (r *Keyring) For(id int64) (string, *time.Time) {
	k := r.keys[0]
	for _, c := range r.keys[1:] {
		if c.from <= id {
			k = c
		}
	}
	return k.key, k.revoked
}

// Has reports whether key is one of the ring's keys.
func (r *Keyring) Has(key string) bool {
	for _, k := range r.keys {
		if k.key == key {
			return true
		}
	}
	return false
}

// Current is the latest key.
func (r *Keyring) Current() string { return r.keys[len(r.keys)-1].key }
