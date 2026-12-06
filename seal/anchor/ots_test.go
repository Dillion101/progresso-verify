package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func pendingAttestation(url string) otsAttestation {
	return otsAttestation{tag: otsPendingTag, payload: append(appendVarUint(nil, uint64(len(url))), url...)}
}

func bitcoinAttestation(height uint64) otsAttestation {
	return otsAttestation{tag: otsBitcoinTag, payload: appendVarUint(nil, height)}
}

func mustSerialize(t *testing.T, n *otsNode) []byte {
	t.Helper()
	out, err := n.serialize(nil)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fakeCalendar answers /digest with a pending proof and, once ready is set,
// /timestamp/<commitment> with a path to a Bitcoin attestation.
type fakeCalendar struct {
	srv        *httptest.Server
	ready      atomic.Bool
	commitment []byte
	root       []byte
	height     uint64
	fetches    atomic.Int32
}

func newFakeCalendar(t *testing.T) *fakeCalendar {
	t.Helper()
	fc := &fakeCalendar{height: 870123}
	fc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/digest":
			d, _ := io.ReadAll(r.Body)
			if len(d) != 32 || r.Header.Get("Accept") != "application/vnd.opentimestamps.v1" {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			// append a calendar nonce, hash, then a pending attestation.
			nonce := []byte("calendar-nonce-0")
			appended, _ := applyOp(otsOpAppend, nonce, d)
			fc.commitment, _ = applyOp(otsOpSHA256, nil, appended)
			leaf := &otsNode{msg: fc.commitment, attestations: []otsAttestation{pendingAttestation(fc.srv.URL)}}
			mid := &otsNode{msg: appended, branches: []otsBranch{{tag: otsOpSHA256, child: leaf}}}
			top := &otsNode{msg: d, branches: []otsBranch{{tag: otsOpAppend, arg: nonce, child: mid}}}
			_, _ = w.Write(mustSerialize(t, top))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/timestamp/"):
			fc.fetches.Add(1)
			msg, err := hex.DecodeString(strings.TrimPrefix(r.URL.Path, "/timestamp/"))
			if err != nil || !bytes.Equal(msg, fc.commitment) || !fc.ready.Load() {
				http.NotFound(w, r)
				return
			}
			prefix := []byte("block-sibling-hash-0123456789abc")
			pre, _ := applyOp(otsOpPrepend, prefix, msg)
			h1, _ := applyOp(otsOpSHA256, nil, pre)
			h2, _ := applyOp(otsOpSHA256, nil, h1)
			fc.root = h2
			leaf := &otsNode{msg: h2, attestations: []otsAttestation{bitcoinAttestation(fc.height)}}
			n2 := &otsNode{msg: h1, branches: []otsBranch{{tag: otsOpSHA256, child: leaf}}}
			n1 := &otsNode{msg: pre, branches: []otsBranch{{tag: otsOpSHA256, child: n2}}}
			top := &otsNode{msg: msg, branches: []otsBranch{{tag: otsOpPrepend, arg: prefix, child: n1}}}
			_, _ = w.Write(mustSerialize(t, top))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fc.srv.Close)
	return fc
}

func TestOTS_StampUpgradeInspect(t *testing.T) {
	fc := newFakeCalendar(t)
	digest := sha256.Sum256([]byte("checkpoint 7"))
	st := NewOTS(fc.srv.URL+"/", fc.srv.Client())
	if st.Provider() != fc.srv.URL {
		t.Fatalf("provider %q", st.Provider())
	}
	r, err := st.Stamp(context.Background(), digest)
	if err != nil {
		t.Fatalf("stamp: %v", err)
	}
	if r.Kind != KindOTS || r.Complete || !bytes.HasPrefix(r.Token, otsMagic) {
		t.Fatalf("receipt %+v", r)
	}
	atts, err := InspectOTS(r.Token, digest)
	if err != nil || len(atts) != 1 || atts[0].Kind != "pending" || atts[0].Calendar != fc.srv.URL {
		t.Fatalf("inspect pending: %+v %v", atts, err)
	}

	// Not in a block yet: unchanged, no error.
	same, err := UpgradeOTS(context.Background(), fc.srv.Client(), r, digest)
	if err != nil || same.Complete || !bytes.Equal(same.Token, r.Token) {
		t.Fatalf("early upgrade: %+v %v", same, err)
	}

	fc.ready.Store(true)
	up, err := UpgradeOTS(context.Background(), fc.srv.Client(), r, digest)
	if err != nil || !up.Complete {
		t.Fatalf("upgrade: %+v %v", up, err)
	}
	atts, err = InspectOTS(up.Token, digest)
	if err != nil {
		t.Fatal(err)
	}
	var btc *OTSAttestation
	for i := range atts {
		if atts[i].Kind == "bitcoin" {
			btc = &atts[i]
		}
	}
	if btc == nil || btc.Height != fc.height || !bytes.Equal(btc.MerkleRoot, fc.root) {
		t.Fatalf("bitcoin attestation %+v", atts)
	}
	// The upgraded proof round-trips byte for byte.
	root, err := parseOTSFile(up.Token, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	again, err := serializeOTSFile(digest[:], root)
	if err != nil || !bytes.Equal(again, up.Token) {
		t.Fatalf("round trip differs: %v", err)
	}
	// A complete proof is not fetched again.
	before := fc.fetches.Load()
	if _, err := UpgradeOTS(context.Background(), fc.srv.Client(), up, digest); err != nil || fc.fetches.Load() != before {
		t.Fatalf("complete proof refetched: %v", err)
	}
	// A proof for another digest is refused.
	other := sha256.Sum256([]byte("other"))
	if _, err := InspectOTS(up.Token, other); err == nil {
		t.Fatal("other digest accepted")
	}
}

func TestOTS_UpgradeOnlyFollowsKnownCalendars(t *testing.T) {
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer evil.Close()
	digest := sha256.Sum256([]byte("d"))
	node := &otsNode{msg: digest[:], attestations: []otsAttestation{pendingAttestation(evil.URL)}}
	token, err := serializeOTSFile(digest[:], node)
	if err != nil {
		t.Fatal(err)
	}
	r := Receipt{Provider: "https://alice.btc.calendar.opentimestamps.org", Kind: KindOTS, Token: token}
	if _, err := UpgradeOTS(context.Background(), evil.Client(), r, digest); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatal("an unknown calendar was contacted")
	}
	for cal, ok := range map[string]bool{
		"https://bob.btc.calendar.opentimestamps.org": true,
		"https://finney.calendar.eternitywall.com":    true,
		"http://bob.btc.calendar.opentimestamps.org":  false,
		"https://calendar.opentimestamps.org.evil.io": false,
		"https://example.com":                         false,
	} {
		if calendarAllowed(cal, "https://a.pool.opentimestamps.org") != ok {
			t.Errorf("%s: want %v", cal, ok)
		}
	}
}

func TestOTS_Operations(t *testing.T) {
	got, err := applyOp(otsOpRIPEMD, nil, nil)
	if err != nil || hex.EncodeToString(got) != "9c1185a5c5e9fc54612808977ee8f548b2258d31" {
		t.Fatalf("ripemd160: %x %v", got, err)
	}
	got, _ = applyOp(otsOpSHA256, nil, []byte("abc"))
	if hex.EncodeToString(got) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256: %x", got)
	}
	if got, _ = applyOp(otsOpPrepend, []byte("a"), []byte("b")); string(got) != "ab" {
		t.Fatalf("prepend %q", got)
	}
	if got, _ = applyOp(otsOpAppend, []byte("a"), []byte("b")); string(got) != "ba" {
		t.Fatalf("append %q", got)
	}
	if _, err := applyOp(otsOpAppend, make([]byte, otsMaxMessage), []byte("b")); err == nil {
		t.Fatal("oversized message accepted")
	}
}

func TestOTS_RejectsMalformedProofs(t *testing.T) {
	digest := sha256.Sum256([]byte("d"))
	good := &otsNode{msg: digest[:], attestations: []otsAttestation{bitcoinAttestation(1)}}
	token, _ := serializeOTSFile(digest[:], good)
	cases := map[string][]byte{
		"empty":        nil,
		"bad magic":    append([]byte("x"), token[1:]...),
		"truncated":    token[:len(token)-1],
		"trailing":     append(append([]byte(nil), token...), 0x00),
		"unknown op":   append(append([]byte(nil), token[:len(otsMagic)+34]...), 0x67, 0x00),
		"huge varint":  append(append([]byte(nil), token[:len(otsMagic)+34]...), 0xf0, 0xff, 0xff, 0xff, 0xff, 0x0f),
		"bad url char": nil,
	}
	bad := &otsNode{msg: digest[:], attestations: []otsAttestation{pendingAttestation("https://x.calendar.opentimestamps.org/a b")}}
	cases["bad url char"], _ = serializeOTSFile(digest[:], bad)
	for name, tok := range cases {
		atts, err := InspectOTS(tok, digest)
		if name == "bad url char" {
			// Parsed, but the attestation with a suspicious URL is not reported.
			if err != nil || len(atts) != 0 {
				t.Errorf("%s: %+v %v", name, atts, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Deep nesting is refused, not recursed without limit.
	deep := &otsNode{msg: digest[:]}
	cur := deep
	for i := 0; i < otsMaxDepth+2; i++ {
		next, _ := applyOp(otsOpSHA256, nil, cur.msg)
		child := &otsNode{msg: next}
		cur.branches = []otsBranch{{tag: otsOpSHA256, child: child}}
		cur = child
	}
	cur.attestations = []otsAttestation{bitcoinAttestation(1)}
	deepTok, err := serializeOTSFile(digest[:], deep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InspectOTS(deepTok, digest); err == nil || !strings.Contains(err.Error(), "deeply") {
		t.Fatalf("deep proof: %v", err)
	}
}
