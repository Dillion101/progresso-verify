package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ripemd160" //nolint:staticcheck // OpenTimestamps proofs can contain RIPEMD-160 steps (Bitcoin script hashing); it is replayed, not chosen.
)

// The OpenTimestamps proof format (python-opentimestamps, the reference):
// a header, the file digest, then a tree of operations whose leaves are
// attestations. Only the operations calendars use are supported: append,
// prepend, SHA-256 and RIPEMD-160. Anything else is refused rather than
// guessed.

var otsMagic = []byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94")

var (
	otsPendingTag = [8]byte{0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e}
	otsBitcoinTag = [8]byte{0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01}
)

const (
	otsOpRIPEMD  = 0x03
	otsOpSHA256  = 0x08
	otsOpAppend  = 0xf0
	otsOpPrepend = 0xf1

	otsMaxMessage  = 4096 // longest intermediate message, as the reference client
	otsMaxDepth    = 256
	otsMaxPayload  = 8192
	otsMaxURL      = 1000
	otsMaxUpgrades = 8 // pending calendars contacted per upgrade
)

// otsCalendarSuffixes are the public calendars whose pending attestations
// UpgradeOTS will follow, besides the calendar the digest was sent to.
var otsCalendarSuffixes = []string{
	".calendar.opentimestamps.org",
	".calendar.eternitywall.com",
	".calendar.catallaxy.com",
}

var otsURLChars = regexp.MustCompile(`^[a-zA-Z0-9.:/_-]+$`)

// OTSAttestation is one leaf of an OpenTimestamps proof.
type OTSAttestation struct {
	// Kind is "pending" or "bitcoin".
	Kind string
	// Calendar is the calendar URL of a pending attestation.
	Calendar string
	// Height is the Bitcoin block of a bitcoin attestation.
	Height uint64
	// MerkleRoot is what the proof commits to for a bitcoin attestation:
	// the block header's Merkle root, in the header's byte order.
	MerkleRoot []byte
}

type otsAttestation struct {
	tag     [8]byte
	payload []byte
}

type otsBranch struct {
	tag   byte
	arg   []byte
	child *otsNode
}

type otsNode struct {
	msg          []byte
	attestations []otsAttestation
	branches     []otsBranch
}

type otsStamper struct {
	calendar string
	client   *http.Client
}

// NewOTS returns a Stamper that submits digests to an OpenTimestamps
// calendar (for example https://alice.btc.calendar.opentimestamps.org).
func NewOTS(calendar string, client *http.Client) Stamper {
	return &otsStamper{calendar: strings.TrimRight(calendar, "/"), client: client}
}

func (o *otsStamper) Provider() string { return o.calendar }

func (o *otsStamper) Stamp(ctx context.Context, digest [32]byte) (Receipt, error) {
	now := time.Now().UTC()
	body, err := otsGet(ctx, o.client, http.MethodPost, o.calendar+"/digest", digest[:])
	if err != nil {
		return Receipt{}, err
	}
	if body == nil {
		return Receipt{}, fmt.Errorf("anchor: %s did not accept the digest", o.calendar)
	}
	node, err := parseOTSNode(body, digest[:])
	if err != nil {
		return Receipt{}, fmt.Errorf("anchor: %s: %w", o.calendar, err)
	}
	if len(node.collect(nil)) == 0 {
		return Receipt{}, fmt.Errorf("anchor: %s returned a proof with no attestation", o.calendar)
	}
	token, err := serializeOTSFile(digest[:], node)
	if err != nil {
		return Receipt{}, err
	}
	return Receipt{Provider: o.calendar, Kind: KindOTS, Token: token, Complete: node.hasBitcoin(), StampedAt: now}, nil
}

// UpgradeOTS asks the calendars named in r's pending attestations for the
// rest of the path to a Bitcoin block. When a calendar has it, the proof is
// merged and Complete set; when none has it yet, r comes back unchanged and
// without error. Only the calendar r was sent to and the well-known public
// calendars are contacted.
func UpgradeOTS(ctx context.Context, client *http.Client, r Receipt, digest [32]byte) (Receipt, error) {
	if r.Kind != KindOTS {
		return r, errors.New("anchor: not an OpenTimestamps receipt")
	}
	root, err := parseOTSFile(r.Token, digest[:])
	if err != nil {
		return r, err
	}
	if root.hasBitcoin() {
		r.Complete = true
		return r, nil
	}
	type pending struct {
		node     *otsNode
		calendar string
	}
	var todo []pending
	var walk func(n *otsNode)
	walk = func(n *otsNode) {
		for _, a := range n.attestations {
			if a.tag == otsPendingTag {
				if cal, err := pendingURL(a.payload); err == nil {
					todo = append(todo, pending{node: n, calendar: cal})
				}
			}
		}
		for _, b := range n.branches {
			walk(b.child)
		}
	}
	walk(root)
	changed := false
	var lastErr error
	tried := 0
	for _, p := range todo {
		if tried == otsMaxUpgrades {
			break
		}
		if !calendarAllowed(p.calendar, r.Provider) {
			continue
		}
		tried++
		body, err := otsGet(ctx, client, http.MethodGet, strings.TrimRight(p.calendar, "/")+"/timestamp/"+hex.EncodeToString(p.node.msg), nil)
		if err != nil {
			lastErr = err
			continue
		}
		if body == nil {
			continue // not in a block yet
		}
		upgraded, err := parseOTSNode(body, p.node.msg)
		if err != nil {
			lastErr = fmt.Errorf("anchor: %s: %w", p.calendar, err)
			continue
		}
		p.node.merge(upgraded)
		changed = true
	}
	if !changed {
		if tried > 0 && lastErr != nil {
			return r, lastErr
		}
		return r, nil
	}
	token, err := serializeOTSFile(digest[:], root)
	if err != nil {
		return r, err
	}
	r.Token = token
	r.Complete = root.hasBitcoin()
	return r, nil
}

// InspectOTS parses a proof made for digest, replays its operations and
// lists its attestations. It makes no network call: checking a bitcoin
// attestation means comparing MerkleRoot with the header of block Height
// from an independent source.
func InspectOTS(token []byte, digest [32]byte) ([]OTSAttestation, error) {
	root, err := parseOTSFile(token, digest[:])
	if err != nil {
		return nil, err
	}
	return root.collect(nil), nil
}

// calendarAllowed limits upgrades to the submitting calendar's origin and
// the public calendars (https only).
func calendarAllowed(calendar, provider string) bool {
	u, err := url.Parse(calendar)
	if err != nil || u.Host == "" {
		return false
	}
	if p, err := url.Parse(provider); err == nil && p.Scheme == u.Scheme && p.Host == u.Host {
		return true
	}
	if u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, s := range otsCalendarSuffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

func pendingURL(payload []byte) (string, error) {
	r := &otsReader{b: payload}
	raw, err := r.varBytes(otsMaxURL)
	if err != nil || !r.empty() {
		return "", errors.New("malformed pending attestation")
	}
	s := string(raw)
	if !otsURLChars.MatchString(s) {
		return "", errors.New("pending attestation URL has unexpected characters")
	}
	return s, nil
}

// otsGet calls a calendar. A 404 means "not yet" and returns nil, nil.
func otsGet(ctx context.Context, client *http.Client, method, target string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.opentimestamps.v1")
	req.Header.Set("User-Agent", userAgent)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := do(ctx, client, req)
	if err != nil {
		return nil, fmt.Errorf("anchor: %s: %w", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(target, resp.StatusCode)
	}
	return readCapped(resp.Body)
}

func (n *otsNode) hasBitcoin() bool {
	for _, a := range n.attestations {
		if a.tag == otsBitcoinTag {
			return true
		}
	}
	for _, b := range n.branches {
		if b.child.hasBitcoin() {
			return true
		}
	}
	return false
}

func (n *otsNode) collect(out []OTSAttestation) []OTSAttestation {
	for _, a := range n.attestations {
		switch a.tag {
		case otsPendingTag:
			if cal, err := pendingURL(a.payload); err == nil {
				out = append(out, OTSAttestation{Kind: "pending", Calendar: cal})
			}
		case otsBitcoinTag:
			r := &otsReader{b: a.payload}
			if h, err := r.varUint(); err == nil {
				out = append(out, OTSAttestation{Kind: "bitcoin", Height: h, MerkleRoot: append([]byte(nil), n.msg...)})
			}
		}
	}
	for _, b := range n.branches {
		out = b.child.collect(out)
	}
	return out
}

// merge adds other's attestations and branches to n; both stamp the same
// message.
func (n *otsNode) merge(other *otsNode) {
	for _, a := range other.attestations {
		dup := false
		for _, have := range n.attestations {
			if have.tag == a.tag && bytes.Equal(have.payload, a.payload) {
				dup = true
				break
			}
		}
		if !dup {
			n.attestations = append(n.attestations, a)
		}
	}
	for _, b := range other.branches {
		merged := false
		for i := range n.branches {
			if n.branches[i].tag == b.tag && bytes.Equal(n.branches[i].arg, b.arg) {
				n.branches[i].child.merge(b.child)
				merged = true
				break
			}
		}
		if !merged {
			n.branches = append(n.branches, b)
		}
	}
}

func applyOp(tag byte, arg, msg []byte) ([]byte, error) {
	var out []byte
	switch tag {
	case otsOpSHA256:
		s := sha256.Sum256(msg)
		out = s[:]
	case otsOpRIPEMD:
		h := ripemd160.New()
		h.Write(msg)
		out = h.Sum(nil)
	case otsOpAppend:
		out = append(append(make([]byte, 0, len(msg)+len(arg)), msg...), arg...)
	case otsOpPrepend:
		out = append(append(make([]byte, 0, len(msg)+len(arg)), arg...), msg...)
	default:
		return nil, fmt.Errorf("unsupported OpenTimestamps operation 0x%02x", tag)
	}
	if len(out) > otsMaxMessage {
		return nil, errors.New("OpenTimestamps message too long")
	}
	return out, nil
}

func opHasArg(tag byte) bool { return tag == otsOpAppend || tag == otsOpPrepend }

type otsReader struct {
	b   []byte
	pos int
}

func (r *otsReader) empty() bool { return r.pos == len(r.b) }

func (r *otsReader) bytes(n int) ([]byte, error) {
	if n < 0 || len(r.b)-r.pos < n {
		return nil, errors.New("truncated OpenTimestamps proof")
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *otsReader) byte() (byte, error) {
	b, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *otsReader) varUint() (uint64, error) {
	var v uint64
	for shift := uint(0); shift < 64; shift += 7 {
		b, err := r.byte()
		if err != nil {
			return 0, err
		}
		v |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return v, nil
		}
	}
	return 0, errors.New("OpenTimestamps varint too long")
}

func (r *otsReader) varBytes(max int) ([]byte, error) {
	n, err := r.varUint()
	if err != nil {
		return nil, err
	}
	if n > uint64(max) {
		return nil, errors.New("OpenTimestamps field too long")
	}
	return r.bytes(int(n))
}

func parseOTSFile(token, digest []byte) (*otsNode, error) {
	r := &otsReader{b: token}
	magic, err := r.bytes(len(otsMagic))
	if err != nil || !bytes.Equal(magic, otsMagic) {
		return nil, errors.New("not an OpenTimestamps proof")
	}
	if v, err := r.varUint(); err != nil || v != 1 {
		return nil, errors.New("unsupported OpenTimestamps proof version")
	}
	if op, err := r.byte(); err != nil || op != otsOpSHA256 {
		return nil, errors.New("OpenTimestamps proof is not for a SHA-256 digest")
	}
	d, err := r.bytes(32)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(d, digest) {
		return nil, errors.New("OpenTimestamps proof is for a different digest")
	}
	node, err := readOTSNode(r, append([]byte(nil), digest...), otsMaxDepth)
	if err != nil {
		return nil, err
	}
	if !r.empty() {
		return nil, errors.New("trailing bytes after OpenTimestamps proof")
	}
	return node, nil
}

// parseOTSNode reads a calendar answer: a bare timestamp for msg.
func parseOTSNode(body, msg []byte) (*otsNode, error) {
	r := &otsReader{b: body}
	node, err := readOTSNode(r, append([]byte(nil), msg...), otsMaxDepth)
	if err != nil {
		return nil, err
	}
	if !r.empty() {
		return nil, errors.New("trailing bytes after OpenTimestamps timestamp")
	}
	return node, nil
}

func readOTSNode(r *otsReader, msg []byte, depth int) (*otsNode, error) {
	if depth == 0 {
		return nil, errors.New("OpenTimestamps proof nested too deeply")
	}
	n := &otsNode{msg: msg}
	item := func(tag byte) error {
		if tag == 0x00 {
			raw, err := r.bytes(8)
			if err != nil {
				return err
			}
			payload, err := r.varBytes(otsMaxPayload)
			if err != nil {
				return err
			}
			var a otsAttestation
			copy(a.tag[:], raw)
			a.payload = append([]byte(nil), payload...)
			n.attestations = append(n.attestations, a)
			return nil
		}
		var arg []byte
		if opHasArg(tag) {
			v, err := r.varBytes(otsMaxMessage)
			if err != nil {
				return err
			}
			arg = append([]byte(nil), v...)
		}
		next, err := applyOp(tag, arg, msg)
		if err != nil {
			return err
		}
		child, err := readOTSNode(r, next, depth-1)
		if err != nil {
			return err
		}
		n.branches = append(n.branches, otsBranch{tag: tag, arg: arg, child: child})
		return nil
	}
	tag, err := r.byte()
	if err != nil {
		return nil, err
	}
	for tag == 0xff {
		cur, err := r.byte()
		if err != nil {
			return nil, err
		}
		if err := item(cur); err != nil {
			return nil, err
		}
		if tag, err = r.byte(); err != nil {
			return nil, err
		}
	}
	if err := item(tag); err != nil {
		return nil, err
	}
	return n, nil
}

func serializeOTSFile(digest []byte, root *otsNode) ([]byte, error) {
	out := append([]byte(nil), otsMagic...)
	out = appendVarUint(out, 1)
	out = append(out, otsOpSHA256)
	out = append(out, digest...)
	return root.serialize(out)
}

// serialize writes n the way the reference client does: attestations and
// branches sorted, every item but the last introduced by 0xff.
func (n *otsNode) serialize(out []byte) ([]byte, error) {
	atts := append([]otsAttestation(nil), n.attestations...)
	sort.Slice(atts, func(i, j int) bool {
		if c := bytes.Compare(atts[i].tag[:], atts[j].tag[:]); c != 0 {
			return c < 0
		}
		return bytes.Compare(atts[i].payload, atts[j].payload) < 0
	})
	branches := append([]otsBranch(nil), n.branches...)
	sort.Slice(branches, func(i, j int) bool {
		if branches[i].tag != branches[j].tag {
			return branches[i].tag < branches[j].tag
		}
		return bytes.Compare(branches[i].arg, branches[j].arg) < 0
	})
	if len(atts) == 0 && len(branches) == 0 {
		return nil, errors.New("empty OpenTimestamps timestamp")
	}
	writeAtt := func(a otsAttestation) {
		out = append(out, 0x00)
		out = append(out, a.tag[:]...)
		out = appendVarUint(out, uint64(len(a.payload)))
		out = append(out, a.payload...)
	}
	for i, a := range atts {
		if i < len(atts)-1 || len(branches) > 0 {
			out = append(out, 0xff)
		}
		writeAtt(a)
	}
	var err error
	for i, b := range branches {
		if i < len(branches)-1 {
			out = append(out, 0xff)
		}
		out = append(out, b.tag)
		if opHasArg(b.tag) {
			out = appendVarUint(out, uint64(len(b.arg)))
			out = append(out, b.arg...)
		}
		if out, err = b.child.serialize(out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendVarUint(out []byte, v uint64) []byte {
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}
