package seal_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Dillion101/progresso-verify/seal"
	"github.com/Dillion101/progresso-verify/seal/anchor"
	"github.com/Dillion101/progresso-verify/seal/anchor/anchortest"
	"github.com/Dillion101/progresso-verify/seal/sealtest"
)

// world is a school with six seals and three hourly checkpoints, at seals
// 2, 4 and 6, each stamped by two time-stamp authorities.
func world(t *testing.T) (*sealtest.World, []*sealtest.Made) {
	t.Helper()
	w, err := sealtest.NewWorld()
	if err != nil {
		t.Fatal(err)
	}
	var cps []*sealtest.Made
	for i := 1; i <= 3; i++ {
		w.AddCreated(2)
		m, err := w.Checkpoint(sealtest.Start.Add(time.Duration(i)*time.Hour), int64(2*i))
		if err != nil {
			t.Fatal(err)
		}
		cps = append(cps, m)
	}
	return w, cps
}

func mustBundle(t *testing.T, w *sealtest.World, main *sealtest.Made, history ...*sealtest.Made) seal.Bundle {
	t.Helper()
	b, err := w.Bundle(main, history...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerify_V2(t *testing.T) {
	w, cps := world(t)
	b := mustBundle(t, w, cps[2], cps[0], cps[1])
	r, err := seal.Verify(b, w.Options())
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() || len(r.Witnesses) != 2 || len(r.History) != 2 || r.Links != 2 || len(r.Unwitnessed) != 0 || len(r.Gaps) != 0 {
		t.Fatalf("%+v", r)
	}
	if r.Witnesses[0] != "TSA: Alpha Timestamps" || r.Witnesses[1] != "TSA: Beta Trust" {
		t.Fatalf("witnesses are named from the certificates: %v", r.Witnesses)
	}
	// The provider label in the bundle names nobody.
	for i := range b.Anchors {
		b.Anchors[i].Provider = "https://tsa.example/same"
	}
	if r, _ := seal.Verify(b, w.Options()); !r.Witnessed {
		t.Fatal("labels must not matter")
	}
}

// (1) A bundle made from scratch by someone with their own key passes no
// check: the key is required and must be the published one.
func TestVerify_ForgedFromScratch(t *testing.T) {
	w, _ := world(t)
	forger, err := sealtest.NewWorldKey(7)
	if err != nil {
		t.Fatal(err)
	}
	forger.AddCreated(4)
	m, err := forger.Checkpoint(sealtest.Start.Add(time.Hour), 4)
	if err != nil {
		t.Fatal(err)
	}
	forged := mustBundle(t, forger, m)

	opts := w.Options()
	opts.PublicKey = ""
	if _, err := seal.Verify(forged, opts); !errors.Is(err, seal.ErrNoKey) {
		t.Fatalf("no key: %v", err)
	}
	if _, err := seal.Verify(forged, w.Options()); err == nil {
		t.Fatal("a bundle signed with another key verified")
	}
	forged.PublicKey = w.Public
	if _, err := seal.Verify(forged, w.Options()); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("relabelled key: %v", err)
	}
}

// (1) An OpenTimestamps proof that merely claims a Bitcoin block counts
// only against a header the auditor supplies.
func TestVerify_OTSNeedsHeaders(t *testing.T) {
	w, cps := world(t)
	main := cps[2]
	proof, root := anchortest.OTSBitcoin(seal.Digest([]byte(main.Note)), 871234)
	main.Anchors = []seal.BundleAnchor{main.Anchors[0], {Provider: "https://alice.btc.calendar.opentimestamps.org", Kind: anchor.KindOTS, Token: proof, Complete: true}}
	b := mustBundle(t, w, main, cps[0], cps[1])

	r, err := seal.Verify(b, w.Options())
	if err != nil {
		t.Fatal(err)
	}
	if r.Witnessed || !r.Unconfirmable || len(r.Witnesses) != 1 {
		t.Fatalf("a claimed block must not count: %+v", r)
	}

	opts := w.Options()
	opts.BitcoinHeaders = map[uint64]seal.BitcoinHeader{871234: {MerkleRoot: root, Time: main.Time.Add(40 * time.Minute)}}
	if r, _ = seal.Verify(b, opts); !r.Witnessed || r.Witnesses[1] != "Bitcoin" {
		t.Fatalf("a matching header must count: %+v", r)
	}

	wrong := sha256.Sum256([]byte("another block"))
	opts.BitcoinHeaders = map[uint64]seal.BitcoinHeader{871234: {MerkleRoot: wrong[:]}}
	r, _ = seal.Verify(b, opts)
	if r.Witnessed || r.Unconfirmable || r.Anchors[1].Err == nil || !strings.Contains(r.Anchors[1].Err.Error(), "the proof is false") {
		t.Fatalf("a fake proof must fail: %+v", r)
	}

	opts.BitcoinHeaders = map[uint64]seal.BitcoinHeader{871234: {MerkleRoot: root, Time: main.Time.Add(30 * 24 * time.Hour)}}
	if r, _ = seal.Verify(b, opts); r.Witnessed {
		t.Fatal("a block a month after the checkpoint must not count")
	}
}

// (4) A time-stamp far from the checkpoint's time does not count.
func TestVerify_TSAMustBeNearTheCheckpoint(t *testing.T) {
	for name, offset := range map[string]time.Duration{"backdated checkpoint": 4 * time.Hour, "stamp before": -10 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			w, cps := world(t)
			main := cps[2]
			main.Anchors[1] = w.TSAReceipt(w.TSAs[1], main, main.Time.Add(offset))
			r, err := seal.Verify(mustBundle(t, w, main, cps[0], cps[1]), w.Options())
			if err != nil {
				t.Fatal(err)
			}
			if r.Witnessed || r.Anchors[1].Err == nil || !strings.Contains(r.Anchors[1].Err.Error(), "too far") {
				t.Fatalf("%+v", r)
			}
		})
	}
	// Two stamps from one authority are one witness.
	w, cps := world(t)
	main := cps[2]
	main.Anchors[1] = w.TSAReceipt(w.TSAs[0], main, main.Time.Add(2*time.Minute))
	if r, _ := seal.Verify(mustBundle(t, w, main, cps[0], cps[1]), w.Options()); r.Witnessed || len(r.Witnesses) != 1 {
		t.Fatalf("one authority twice: %+v", r)
	}
}

// (3) The neighbouring leaves show the school has one leaf.
func TestVerify_DuplicateLeaf(t *testing.T) {
	w, cps := world(t)
	heads := w.Heads(6)
	// A second, older head for the school, next to the real one.
	heads = append(heads[:1], append([]seal.Head{{School: w.School, Seq: 4, Hash: w.Entries[3].EntryHash}}, heads[1:]...)...)
	m, err := w.Sign(sealtest.Start.Add(4*time.Hour), heads)
	if err != nil {
		t.Fatal(err)
	}
	b := mustBundle(t, w, m, cps...)
	if b.HeadIndex != 2 || b.Left.Head.School != w.School {
		t.Fatalf("index %d", b.HeadIndex)
	}
	if _, err := seal.Verify(b, w.Options()); err == nil || !strings.Contains(err.Error(), "does not sort before") {
		t.Fatalf("duplicate leaf: %v", err)
	}

	good := mustBundle(t, w, cps[2], cps[0], cps[1])
	good.Left = nil
	if _, err := seal.Verify(good, w.Options()); err == nil || !strings.Contains(err.Error(), "leaf before") {
		t.Fatalf("missing neighbour: %v", err)
	}
	good = mustBundle(t, w, cps[2], cps[0], cps[1])
	good.Right.Head.Seq++
	if _, err := seal.Verify(good, w.Options()); err == nil {
		t.Fatal("a neighbour not in the tree verified")
	}
}

// (2) History rewritten and re-signed with a fresh time-stamp: the earlier
// checkpoints in the bundle still hold the old seals.
func TestVerify_RewrittenHistory(t *testing.T) {
	w, cps := world(t)
	other := sha256.Sum256([]byte("rewritten"))
	w.Rewrite(2, other[:])
	fresh, err := w.Checkpoint(sealtest.Start.Add(30*time.Hour), 6)
	if err != nil {
		t.Fatal(err)
	}
	// With the history the server kept: caught.
	b := mustBundle(t, w, fresh, cps[0], cps[1])
	if _, err := seal.Verify(b, w.Options()); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("rewritten history: %v", err)
	}
	// With the history left out: the gap shows, the bundle is not OK.
	b = mustBundle(t, w, fresh)
	r, err := seal.Verify(b, w.Options())
	if err != nil {
		t.Fatal(err)
	}
	if r.OK() || len(r.Gaps) == 0 {
		t.Fatalf("missing history must show: %+v", r)
	}
	// And a seal the school holds catches it outright.
	opts := w.Options()
	opts.Expect = []seal.Pin{{Seq: 2, Hash: sealtest.HeadOf(cps[0], w.School).Hash}}
	if _, err := seal.Verify(b, opts); err == nil || !strings.Contains(err.Error(), "not the one you hold") {
		t.Fatalf("pin: %v", err)
	}
}

func TestVerify_HistoryOrderAndLinks(t *testing.T) {
	w, cps := world(t)
	b := mustBundle(t, w, cps[2], cps[1], cps[0])
	if _, err := seal.Verify(b, w.Options()); err == nil || !strings.Contains(err.Error(), "out of order") {
		t.Fatalf("order: %v", err)
	}
	b = mustBundle(t, w, cps[2], cps[0], cps[1])
	b.History[1].HeadSeq = 3
	if _, err := seal.Verify(b, w.Options()); err == nil {
		t.Fatal("a history head that is not the chain's verified")
	}
	// Unwitnessed earlier checkpoints are reported.
	cps[0].Anchors = nil
	r, err := seal.Verify(mustBundle(t, w, cps[2], cps[0], cps[1]), w.Options())
	if err != nil || len(r.Unwitnessed) != 1 || r.Unwitnessed[0] != 1 {
		t.Fatalf("%v %+v", err, r.Unwitnessed)
	}
}

func TestVerify_Version1(t *testing.T) {
	w, cps := world(t)
	b := mustBundle(t, w, cps[2])
	b.Version, b.Left, b.Right = 1, nil, nil
	r, err := seal.Verify(b, w.Options())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Warnings) == 0 || !strings.Contains(r.Warnings[0], "version 1") {
		t.Fatalf("%+v", r.Warnings)
	}
}

func TestParsePin_PrintedForms(t *testing.T) {
	w, cps := world(t)
	b := mustBundle(t, w, cps[2], cps[0], cps[1])
	full := hex.EncodeToString(b.Entries[3].EntryHash)
	for _, s := range []string{"4:" + full, "Seal 4: " + full[:16], "Seal 4 · " + full[:16], "seal 4 " + full[:20], "4 : " + full[:32]} {
		p, err := seal.ParsePin(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		opts := w.Options()
		opts.Expect = []seal.Pin{p}
		if _, err := seal.Verify(b, opts); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"Seal 4 · " + full[:14], "4:" + full[:17], "4", "x:" + full} {
		if _, err := seal.ParsePin(s); err == nil {
			t.Fatalf("%q must be refused", s)
		}
	}
	// Change the first digit to another hexadecimal digit (flipping a bit
	// can leave the hexadecimal alphabet).
	wrong := []byte(full[:16])
	if wrong[0] == '0' {
		wrong[0] = '1'
	} else {
		wrong[0] = '0'
	}
	p, err := seal.ParsePin("Seal 4 · " + string(wrong))
	if err != nil {
		t.Fatal(err)
	}
	opts := w.Options()
	opts.Expect = []seal.Pin{p}
	if _, err := seal.Verify(b, opts); err == nil || !strings.Contains(err.Error(), "seal 4 is not the one you hold") {
		t.Fatalf("a wrong prefix: %v", err)
	}
}

func TestLeafHashesGiveTheRoot(t *testing.T) {
	_, cps := world(t)
	var leaves [][]byte
	for _, h := range sealtest.LeafList(cps[1]) {
		b, _ := hex.DecodeString(h)
		leaves = append(leaves, b)
	}
	root, err := seal.RootOfLeafHashes(leaves)
	if err != nil {
		t.Fatal(err)
	}
	tree, _ := seal.NewTree(cps[1].Heads)
	want, _ := tree.Root()
	if hex.EncodeToString(root) != hex.EncodeToString(want) {
		t.Fatal("root from leaf hashes differs")
	}
}
