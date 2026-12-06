package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dillion101/progresso-verify/seal"
	"github.com/Dillion101/progresso-verify/seal/anchor"
	"github.com/Dillion101/progresso-verify/seal/anchor/anchortest"
	"github.com/Dillion101/progresso-verify/seal/sealtest"
)

// world is a school with six seals and three hourly checkpoints (at seals
// 2, 4 and 6), each stamped by two time-stamp authorities.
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

func write(t *testing.T, name string, v any) string {
	t.Helper()
	var raw []byte
	switch x := v.(type) {
	case []byte:
		raw = x
	default:
		var err error
		if raw, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func roots(t *testing.T, w *sealtest.World) string {
	t.Helper()
	var buf bytes.Buffer
	for _, a := range w.TSAs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: a.Root().Raw})
	}
	return write(t, "roots.pem", buf.Bytes())
}

// verify runs the command with the world's key and roots.
func verify(t *testing.T, w *sealtest.World, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(append([]string{"-key", w.First, "-roots", roots(t, w)}, args...), &out, &errOut)
	return code, out.String() + errOut.String()
}

func TestRun_OK(t *testing.T) {
	w, cps := world(t)
	code, out := verify(t, w, write(t, "proof.json", mustBundle(t, w, cps[2], cps[0], cps[1])))
	if code != exitOK || !strings.Contains(out, "unbroken from the first") || !strings.Contains(out, "2 earlier checkpoints hold this same chain") ||
		!strings.Contains(out, "TSA: Alpha Timestamps, TSA: Beta Trust") || !strings.HasSuffix(strings.TrimSpace(out), "OK") {
		t.Fatalf("code %d\n%s", code, out)
	}
}

// (1) Without -key nothing is checked; a forged bundle fails with the key.
func TestRun_KeyRequiredAndForgedBundle(t *testing.T) {
	w, cps := world(t)
	path := write(t, "proof.json", mustBundle(t, w, cps[2], cps[0], cps[1]))
	var out, errOut bytes.Buffer
	if code := run([]string{path}, &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "-key is required") {
		t.Fatalf("code %d\n%s", code, errOut.String())
	}

	forger, err := sealtest.NewWorldKey(7)
	if err != nil {
		t.Fatal(err)
	}
	forger.AddCreated(3)
	m, err := forger.Checkpoint(sealtest.Start.Add(time.Hour), 3)
	if err != nil {
		t.Fatal(err)
	}
	forged := mustBundle(t, forger, m)
	forged.PublicKey = ""
	code, text := verify(t, w, write(t, "forged.json", forged))
	if code != exitFailed || !strings.Contains(text, "FAILED") {
		t.Fatalf("forged: code %d\n%s", code, text)
	}

	b := mustBundle(t, w, cps[2], cps[0], cps[1])
	b.Entries[1].Commitment = seal.ZeroHash
	if code, text := verify(t, w, write(t, "doctored.json", b)); code != exitFailed || !strings.Contains(text, "FAILED: seal 2") {
		t.Fatalf("doctored: code %d\n%s", code, text)
	}
	if code, _ := verify(t, w); code != exitUsage {
		t.Fatalf("no bundle: code %d", code)
	}
}

// (1) An OpenTimestamps proof counts only against the auditor's headers;
// without them the result cannot be confirmed (exit 3).
func TestRun_OTS(t *testing.T) {
	w, cps := world(t)
	main := cps[2]
	proof, root := anchortest.OTSBitcoin(seal.Digest([]byte(main.Note)), 871234)
	main.Anchors = []seal.BundleAnchor{main.Anchors[0], {Provider: "https://alice.btc.calendar.opentimestamps.org", Kind: anchor.KindOTS, Token: proof, Complete: true}}
	path := write(t, "proof.json", mustBundle(t, w, main, cps[0], cps[1]))

	code, out := verify(t, w, path)
	if code != exitUnconfirmed || !strings.Contains(out, "claims Bitcoin block 871234") || !strings.Contains(out, "-btc-headers") {
		t.Fatalf("no headers: code %d\n%s", code, out)
	}
	good := write(t, "headers.json", map[string]any{"871234": map[string]string{"merkle_root": hex.EncodeToString(root), "time": main.Time.Add(time.Hour).Format(time.RFC3339)}})
	if code, out := verify(t, w, "-btc-headers", good, path); code != exitOK || !strings.Contains(out, "Bitcoin") {
		t.Fatalf("matching header: code %d\n%s", code, out)
	}
	other := sha256.Sum256([]byte("x"))
	bad := write(t, "bad.json", map[string]string{"871234": hex.EncodeToString(other[:])})
	if code, out := verify(t, w, "-btc-headers", bad, path); code != exitFailed || !strings.Contains(out, "the proof is false") {
		t.Fatalf("fake proof: code %d\n%s", code, out)
	}
	if code, _ := verify(t, w, "-btc-headers", write(t, "junk.json", map[string]string{"x": "y"}), path); code != exitUsage {
		t.Fatalf("junk headers: code %d", code)
	}
	if code, _ := verify(t, w, "-min-witnesses", "1", path); code != exitOK {
		t.Fatalf("one witness asked for: code %d", code)
	}
}

// (4) A time-stamp three hours after the checkpoint does not count.
func TestRun_BackdatedCheckpoint(t *testing.T) {
	w, cps := world(t)
	main := cps[2]
	main.Anchors[0] = w.TSAReceipt(w.TSAs[0], main, main.Time.Add(5*time.Hour))
	code, out := verify(t, w, write(t, "proof.json", mustBundle(t, w, main, cps[0], cps[1])))
	if code != exitFailed || !strings.Contains(out, "too far from the checkpoint's time") || !strings.Contains(out, "NOT WITNESSED") {
		t.Fatalf("code %d\n%s", code, out)
	}
}

// (3) Two leaves for the school.
func TestRun_DuplicateLeaf(t *testing.T) {
	w, cps := world(t)
	heads := w.Heads(6)
	heads = append(heads[:1], append([]seal.Head{{School: w.School, Seq: 4, Hash: w.Entries[3].EntryHash}}, heads[1:]...)...)
	m, err := w.Sign(sealtest.Start.Add(4*time.Hour), heads)
	if err != nil {
		t.Fatal(err)
	}
	code, out := verify(t, w, write(t, "proof.json", mustBundle(t, w, m, cps...)))
	if code != exitFailed || !strings.Contains(out, "not one leaf per school") {
		t.Fatalf("code %d\n%s", code, out)
	}
}

// (2) and -previous: a rewrite re-signed and freshly stamped is caught by
// the earlier checkpoints in the bundle, and by an older bundle kept.
func TestRun_RewrittenHistoryAndPrevious(t *testing.T) {
	w, cps := world(t)
	old := write(t, "old.json", mustBundle(t, w, cps[1], cps[0]))
	honest := write(t, "honest.json", mustBundle(t, w, cps[2], cps[0], cps[1]))
	if code, out := verify(t, w, "-previous", old, honest); code != exitOK || !strings.Contains(out, "Its 2 checkpoint heads must still be in the new chain") {
		t.Fatalf("honest: code %d\n%s", code, out)
	}

	w.Rewrite(2, sealtest.Digest("rewritten"))
	fresh, err := w.Checkpoint(sealtest.Start.Add(5*time.Hour), 6)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := verify(t, w, write(t, "with-history.json", mustBundle(t, w, fresh, cps[0], cps[1]))); code != exitFailed || !strings.Contains(out, "rewritten") {
		t.Fatalf("history: code %d\n%s", code, out)
	}
	stripped := write(t, "stripped.json", mustBundle(t, w, fresh))
	if code, out := verify(t, w, "-previous", old, stripped); code != exitFailed || !strings.Contains(out, "seal 2 is not the one you hold") {
		t.Fatalf("previous: code %d\n%s", code, out)
	}
	tampered := mustBundle(t, w, fresh)
	tampered.Entries = tampered.Entries[:1]
	if code, _ := verify(t, w, "-previous", write(t, "bad-old.json", tampered), honest); code != exitFailed {
		t.Fatalf("a previous bundle that fails on its own: code %d", code)
	}
}

func TestRun_Expect(t *testing.T) {
	w, cps := world(t)
	b := mustBundle(t, w, cps[2], cps[0], cps[1])
	path := write(t, "proof.json", b)
	h := hex.EncodeToString(b.Entries[2].EntryHash)
	printed := fmt.Sprintf("Seal 3 · %s", h[:16])
	if code, out := verify(t, w, "-expect", printed, "-expect", "4:"+hex.EncodeToString(b.Entries[3].EntryHash), path); code != exitOK || !strings.Contains(out, "Seal 3 is still the one you hold") {
		t.Fatalf("code %d\n%s", code, out)
	}
	wrong := "Seal 3 · " + strings.Repeat("0", 16)
	if code, out := verify(t, w, "-expect", wrong, path); code != exitFailed || !strings.Contains(out, "seal 3 is not the one you hold") {
		t.Fatalf("wrong prefix: code %d\n%s", code, out)
	}
	if code, out := verify(t, w, "-expect", "9:"+h, path); code != exitFailed || !strings.Contains(out, "seal 9, which you hold, is missing") {
		t.Fatalf("missing: code %d\n%s", code, out)
	}
	if code, _ := verify(t, w, "-expect", "two:abc", path); code != exitUsage {
		t.Fatalf("a malformed pin: code %d", code)
	}
}

// (6) Impossible seals fail the run.
func TestRun_ImpossibleSeal(t *testing.T) {
	w, err := sealtest.NewWorld()
	if err != nil {
		t.Fatal(err)
	}
	w.Add(seal.KindCreated, "ledger_entries", "e1", sealtest.Digest("100"))
	w.Add(seal.KindChanged, "ledger_entries", "e1", sealtest.Digest("1"))
	w.Add(seal.KindCreated, "grades", "g1", nil)
	w.Add(seal.KindChanged, "grades", "g1", sealtest.Digest("90"))
	m, err := w.Checkpoint(sealtest.Start.Add(time.Hour), 4)
	if err != nil {
		t.Fatal(err)
	}
	code, out := verify(t, w, write(t, "proof.json", mustBundle(t, w, m)))
	if code != exitFailed || !strings.Contains(out, "IMPOSSIBLE SEAL: seal 2") || !strings.Contains(out, "without a correction") {
		t.Fatalf("code %d\n%s", code, out)
	}
}

// bucket serves a public seals bucket from a map.
func bucket(t *testing.T, objects map[string][]byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := objects[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func published(t *testing.T, cps ...*sealtest.Made) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, m := range cps {
		out[fmt.Sprintf("checkpoints/%08d.note", m.ID)] = []byte(m.Note)
		out[fmt.Sprintf("leaves/%08d.json", m.ID)] = sealtest.LeafJSON(m)
	}
	return out
}

func TestRun_Bucket(t *testing.T) {
	w, cps := world(t)
	path := write(t, "proof.json", mustBundle(t, w, cps[2], cps[0], cps[1]))

	if code, out := verify(t, w, "-bucket", bucket(t, published(t, cps...)), path); code != exitOK || strings.Count(out, "the bucket's note is the same") != 3 {
		t.Fatalf("honest bucket: code %d\n%s", code, out)
	}

	objs := published(t, cps...)
	objs["checkpoints/00000002.note"] = append([]byte(nil), objs["checkpoints/00000002.note"]...)
	objs["checkpoints/00000002.note"][len(objs["checkpoints/00000002.note"])-2] ^= 1
	if code, out := verify(t, w, "-bucket", bucket(t, objs), path); code != exitFailed || !strings.Contains(out, "checkpoint 2 in the bucket is not the one in the bundle") {
		t.Fatalf("tampered note: code %d\n%s", code, out)
	}

	objs = published(t, cps...)
	leaves := sealtest.LeafList(cps[2])
	mine := hex.EncodeToString(seal.LeafHash(sealtest.HeadOf(cps[2], w.School)))
	var without []string
	for _, l := range leaves {
		if l != mine {
			without = append(without, l)
		}
	}
	objs["leaves/00000003.json"], _ = json.Marshal(without)
	if code, out := verify(t, w, "-bucket", bucket(t, objs), path); code != exitFailed || !strings.Contains(out, "checkpoint 3's published leaves") {
		t.Fatalf("missing leaf: code %d\n%s", code, out)
	}
	other := sha256.Sum256([]byte("someone else"))
	leaves[1] = hex.EncodeToString(other[:])
	objs["leaves/00000003.json"], _ = json.Marshal(leaves)
	if code, out := verify(t, w, "-bucket", bucket(t, objs), path); code != exitFailed || !strings.Contains(out, "do not give the checkpoint's root") {
		t.Fatalf("swapped leaf: code %d\n%s", code, out)
	}

	objs = published(t, cps...)
	delete(objs, "leaves/00000001.json")
	if code, out := verify(t, w, "-bucket", bucket(t, objs), path); code != exitUnconfirmed || !strings.Contains(out, "CANNOT CONFIRM: checkpoint 1's leaf list") {
		t.Fatalf("unpublished: code %d\n%s", code, out)
	}
	if code, _ := verify(t, w, "-bucket", "ftp://example", path); code != exitUsage {
		t.Fatalf("bad URL: code %d", code)
	}
}

// -records checks every record against its latest seal.
func TestRun_Records(t *testing.T) {
	w, err := sealtest.NewWorld()
	if err != nil {
		t.Fatal(err)
	}
	spec := seal.TableSpec{Table: "terms", IDColumns: []string{"id"}, Integrity: []string{"name", "status"}}
	str := func(s string) *string { return &s }
	records := []seal.ExportRecord{{ID: "t1", Integrity: []*string{str("Term 1"), str("open")}}, {ID: "t2", Integrity: []*string{str("Term 2"), str("planned")}}}
	for _, r := range records {
		c, err := seal.RecordDigest(seal.TagCommit, spec.Table, spec.Integrity, r.Integrity, nil)
		if err != nil {
			t.Fatal(err)
		}
		w.Add(seal.KindCreated, spec.Table, r.ID, c)
	}
	m, err := w.Checkpoint(sealtest.Start.Add(time.Hour), 2)
	if err != nil {
		t.Fatal(err)
	}
	b := mustBundle(t, w, m)
	export := func(recs []seal.ExportRecord) string {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		put := func(name string, v any) {
			f, _ := zw.Create(name)
			_ = json.NewEncoder(f).Encode(v)
		}
		put("proof.json", b)
		put("manifest.json", seal.Manifest{Version: seal.ExportVersion, School: w.School, CreatedAt: sealtest.Start.Add(2 * time.Hour), Tables: []seal.TableSpec{spec}, Later: []seal.Entry{}})
		f, _ := zw.Create("records/terms.jsonl")
		for _, r := range recs {
			_ = json.NewEncoder(f).Encode(r)
		}
		_ = zw.Close()
		return write(t, "export.zip", buf.Bytes())
	}
	if code, out := verify(t, w, "-records", export(records)); code != exitOK || !strings.Contains(out, "terms") || !strings.Contains(out, "Every record matches its latest seal") {
		t.Fatalf("code %d\n%s", code, out)
	}
	records[1].Integrity[1] = str("closed")
	if code, out := verify(t, w, "-records", export(records)); code != exitFailed || !strings.Contains(out, "RECORD PROBLEM: terms t2 "+seal.RecordChanged) {
		t.Fatalf("changed record: code %d\n%s", code, out)
	}
}

// versioned serves a bucket that also answers version listings, with
// versions[key] versions of each object.
func versioned(t *testing.T, objects map[string][]byte, versions map[string]int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.URL.Query()["versions"]; ok {
			key := r.URL.Query().Get("prefix")
			n := versions[key]
			if n == 0 {
				n = 1
			}
			_, _ = fmt.Fprint(w, "<ListVersionsResult>")
			for i := 0; i < n; i++ {
				_, _ = fmt.Fprintf(w, "<Version><Key>%s</Key></Version>", key)
			}
			_, _ = fmt.Fprint(w, "</ListVersionsResult>")
			return
		}
		b, ok := objects[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestRun_GoLive(t *testing.T) {
	w, err := sealtest.NewWorld()
	if err != nil {
		t.Fatal(err)
	}
	w.Leaves = 2
	var cps []*sealtest.Made
	for i := 1; i <= 3; i++ {
		w.AddCreated(2)
		m, err := w.Checkpoint(sealtest.Start.Add(time.Duration(i)*time.Hour), int64(2*i))
		if err != nil {
			t.Fatal(err)
		}
		cps = append(cps, m)
	}
	if _, err := w.RotateKey(8, sealtest.Start.Add(3*time.Hour+30*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	w.Restore(cps[2])
	w.AddCreated(1)
	m, err := w.Checkpoint(sealtest.Start.Add(4*time.Hour), 7)
	if err != nil {
		t.Fatal(err)
	}
	cps = append(cps, m)
	path := write(t, "proof.json", mustBundle(t, w, m, cps[0], cps[1], cps[2]))
	objs := published(t, cps...)
	objs["key-changes/0001.note"] = []byte(w.KeyChanges[0].Note)

	code, out := verify(t, w, "-bucket", versioned(t, objs, nil), path)
	if code != exitOK || !strings.Contains(out, "Key change on") || !strings.Contains(out, "DECLARED RESTORE") ||
		!strings.Contains(out, "Key change 1: the bucket's is the same") || !strings.Contains(out, "Each of the 5 objects checked has one version") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if code, out := verify(t, w, "-bucket", versioned(t, objs, map[string]int{"checkpoints/00000002.note": 2}), path); code != exitFailed || !strings.Contains(out, "has 2 versions") {
		t.Fatalf("replaced object: code %d\n%s", code, out)
	}
	if code, out := verify(t, w, "-bucket", bucket(t, objs), path); code != exitOK || !strings.Contains(out, "does not let anyone list object versions") {
		t.Fatalf("no listing: code %d\n%s", code, out)
	}
	objs["key-changes/0002.note"] = []byte("hidden")
	if code, out := verify(t, w, "-bucket", bucket(t, objs), path); code != exitFailed || !strings.Contains(out, "which the bundle leaves out") {
		t.Fatalf("hidden key change: code %d\n%s", code, out)
	}
}
