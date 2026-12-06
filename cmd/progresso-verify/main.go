// Command progresso-verify checks a school's records without Progresso:
// that the chain of seals over the school's records adds up, that its last
// seal is the school's only leaf in a signed hourly checkpoint that outside
// witnesses fixed in time, that the earlier checkpoints in the bundle still
// hold the same chain (so the history was not rewritten and re-signed), and
// that no seal says something impossible.
//
// Usage:
//
//	progresso-verify -key PUBLIC_KEY [options] records-proof.json
//	progresso-verify -key PUBLIC_KEY [options] -records records-export.zip [records-proof.json]
//
// Options:
//
//	-key PUBLIC_KEY      the first checkpoint public key, as Progresso published
//	                     it (GET /api/v1/public/records/key and its documentation).
//	                     Required: a key read from the bundle itself proves nothing.
//	                     A later key counts only through the key changes in the
//	                     bundle, each signed by the key before it.
//	-roots FILE          PEM file of trusted time-stamp authority roots
//	                     (default: the system's roots).
//	-btc-headers FILE    JSON of Bitcoin block headers from your own node or a
//	                     block explorer: {"871234": "MERKLE_ROOT_HEX"} or
//	                     {"871234": {"merkle_root": "HEX", "time": "2026-12-06T09:12:00Z"}}.
//	                     Merkle roots as explorers show them. Without it an
//	                     OpenTimestamps proof does not count as a witness.
//	-min-witnesses N     distinct witnesses the checkpoint needs (default 2).
//	                     Witnesses are named by the time-stamp authority's
//	                     certificate, and Bitcoin counts once.
//	-expect SEAL         a seal from a records statement, a receipt or a report
//	                     card: "4812:3fa9c1d2e8b07a64" or "Seal 4812 (middle dot)
//	                     3fa9c1d2e8b07a64", the fingerprint 16 to 64 hex
//	                     characters. May be given more than once.
//	-previous FILE       an older proof bundle you kept: it is checked on its
//	                     own, then every checkpoint head in it must still be in
//	                     the new chain.
//	-records FILE        a records export (ZIP): every record's fingerprints are
//	                     recomputed and compared with its latest seal.
//	-bucket URL          the public seals bucket: each checkpoint note and key
//	                     change must be the one published there, no key change
//	                     may be left out, each must have one version where the
//	                     bucket lets anyone list versions, and the published
//	                     leaf list must give the checkpoint's root and hold the
//	                     school's leaf where the proof says (for newer
//	                     checkpoints, once in the whole tree).
//
// Exit status: 0 everything checks out; 1 a check failed; 2 usage error;
// 3 nothing failed, but something cannot be confirmed (for example Bitcoin
// witnesses without -btc-headers, or the bucket could not be read).
package main

import (
	"archive/zip"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Dillion101/progresso-verify/seal"
)

// Exit codes.
const (
	exitOK          = 0
	exitFailed      = 1
	exitUsage       = 2
	exitUnconfirmed = 3
)

const usage = "usage: progresso-verify -key PUBLIC_KEY [-roots roots.pem] [-btc-headers headers.json] [-min-witnesses N] [-expect SEAL:FINGERPRINT ...] [-previous old-proof.json] [-bucket URL] [-records export.zip] [records-proof.json]"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// httpClient fetches from the bucket; tests replace it.
var httpClient = &http.Client{Timeout: 30 * time.Second}

type outcome struct {
	failed, unconfirmed bool
}

func (o *outcome) fail()      { o.failed = true }
func (o *outcome) unconfirm() { o.unconfirmed = true }
func (o outcome) code() int {
	switch {
	case o.failed:
		return exitFailed
	case o.unconfirmed:
		return exitUnconfirmed
	}
	return exitOK
}

func run(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("progresso-verify", flag.ContinueOnError)
	fs.SetOutput(errOut)
	key := fs.String("key", "", "checkpoint public key, as Progresso publishes it (required)")
	rootsFile := fs.String("roots", "", "PEM file of trusted time-stamp authority roots (default: system roots)")
	headersFile := fs.String("btc-headers", "", `JSON file of Bitcoin block headers: {"HEIGHT": "MERKLE_ROOT_HEX"}`)
	minWitnesses := fs.Int("min-witnesses", seal.DefaultMinWitnesses, "distinct witnesses the checkpoint needs")
	previous := fs.String("previous", "", "an older proof bundle whose checkpoint heads must still be in the chain")
	records := fs.String("records", "", "a records export (ZIP) to check record by record")
	bucket := fs.String("bucket", "", "base URL of the public seals bucket")
	var pins []seal.Pin
	fs.Func("expect", "a seal from a statement, a receipt or a report card, SEAL:FINGERPRINT (16 to 64 hex); may be given more than once", func(v string) error {
		p, err := seal.ParsePin(v)
		if err == nil {
			pins = append(pins, p)
		}
		return err
	})
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *key == "" {
		say(errOut, "progresso-verify: -key is required. Use the checkpoint public key Progresso publishes (GET /api/v1/public/records/key, or its documentation): the key inside a bundle proves nothing, since whoever made the bundle chose it.")
		say(errOut, usage)
		return exitUsage
	}
	if fs.NArg() > 1 || (fs.NArg() == 0 && *records == "") {
		say(errOut, usage)
		return exitUsage
	}
	if *minWitnesses < 1 {
		say(errOut, "progresso-verify: -min-witnesses must be at least 1")
		return exitUsage
	}
	opts := seal.VerifyOptions{PublicKey: *key, MinWitnesses: *minWitnesses}
	if *rootsFile != "" {
		pem, err := os.ReadFile(*rootsFile)
		if err != nil {
			say(errOut, "read roots:", err)
			return exitUsage
		}
		opts.TSARoots = x509.NewCertPool()
		if !opts.TSARoots.AppendCertsFromPEM(pem) {
			say(errOut, "read roots: no certificates in", *rootsFile)
			return exitUsage
		}
	}
	if *headersFile != "" {
		h, err := readHeaders(*headersFile)
		if err != nil {
			say(errOut, "read Bitcoin headers:", err)
			return exitUsage
		}
		opts.BitcoinHeaders = h
	}
	if *bucket != "" && !strings.HasPrefix(*bucket, "https://") && !strings.HasPrefix(*bucket, "http://") {
		say(errOut, "progresso-verify: -bucket must be an http(s) URL")
		return exitUsage
	}

	var res outcome
	var school uuid.UUID
	if *previous != "" {
		old, err := readBundle(*previous)
		if err != nil {
			say(errOut, "read previous bundle:", err)
			return exitUsage
		}
		say(out, "== Previous bundle", *previous)
		rep, err := seal.Verify(old, opts)
		if err != nil {
			say(out, "FAILED: the previous bundle:", err)
			return exitFailed
		}
		printReport(out, rep, nil, true, &res)
		school = old.School
		held := seal.HeadPins(rep)
		sayf(out, "Its %d checkpoint heads must still be in the new chain.\n", len(held))
		pins = append(pins, held...)
		say(out)
	}
	opts.Expect = pins

	var reports []seal.Report
	if fs.NArg() == 1 {
		b, err := readBundle(fs.Arg(0))
		if err != nil {
			say(errOut, "read bundle:", err)
			return exitUsage
		}
		if school != uuid.Nil && b.School != school {
			say(out, "FAILED: the previous bundle is for another school")
			return exitFailed
		}
		school = b.School
		say(out, "== Proof bundle", fs.Arg(0))
		rep, err := seal.Verify(b, opts)
		if err != nil {
			say(out, "FAILED:", err)
			return exitFailed
		}
		printReport(out, rep, pins, true, &res)
		reports = append(reports, rep)
	}
	if *records != "" {
		if fs.NArg() == 1 {
			say(out)
		}
		say(out, "== Records export", *records)
		rep, code := checkRecords(out, errOut, *records, opts, school, &res)
		if code != exitOK {
			return code
		}
		reports = append(reports, rep)
	}
	if *bucket != "" {
		say(out)
		say(out, "== Public bucket", *bucket)
		for _, rep := range reports {
			checkBucket(context.Background(), out, strings.TrimRight(*bucket, "/"), rep, &res)
		}
	}
	say(out)
	switch res.code() {
	case exitOK:
		say(out, "OK")
	case exitUnconfirmed:
		say(out, "CANNOT CONFIRM: nothing failed, but see above for what could not be checked.")
	default:
		say(out, "FAILED: see above.")
	}
	return res.code()
}

func readBundle(path string) (seal.Bundle, error) {
	var b seal.Bundle
	raw, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	return b, json.Unmarshal(raw, &b)
}

// readHeaders reads {"HEIGHT": "ROOT"} or {"HEIGHT": {"merkle_root": "ROOT",
// "time": "RFC 3339"}}.
func readHeaders(path string) (map[uint64]seal.BitcoinHeader, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	out := map[uint64]seal.BitcoinHeader{}
	for k, v := range m {
		height, err := strconv.ParseUint(strings.TrimSpace(k), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not a block height", k)
		}
		var rootHex string
		var h seal.BitcoinHeader
		if err := json.Unmarshal(v, &rootHex); err != nil {
			var full struct {
				MerkleRoot string    `json:"merkle_root"`
				Time       time.Time `json:"time"`
			}
			if err := json.Unmarshal(v, &full); err != nil {
				return nil, fmt.Errorf("block %d: %w", height, err)
			}
			rootHex, h.Time = full.MerkleRoot, full.Time
		}
		if h.MerkleRoot, err = hex.DecodeString(strings.TrimSpace(rootHex)); err != nil || len(h.MerkleRoot) != 32 {
			return nil, fmt.Errorf("block %d: the Merkle root is not 64 hexadecimal characters", height)
		}
		out[height] = h
	}
	return out, nil
}

// printReport prints one verified proof and records its outcome.
func printReport(out io.Writer, rep seal.Report, pins []seal.Pin, semantics bool, res *outcome) {
	for _, w := range rep.Warnings {
		say(out, "WARNING:", w)
	}
	sayf(out, "School %s: %d seals, unbroken from the first.\n", rep.School, rep.Seals)
	for _, p := range pins {
		sayf(out, "Seal %d is still the one you hold.\n", p.Seq)
	}
	for _, k := range rep.KeyChanges {
		kind := "rotated"
		if k.Change.Revoked != nil {
			kind = fmt.Sprintf("revoked from %s (the old key may have leaked; its checkpoints count only if time-stamped before then)", k.Change.Revoked.Format(time.RFC3339))
		}
		w := strings.Join(k.Witnesses, ", ")
		if w == "" {
			w = "NOT WITNESSED"
		}
		sayf(out, "Key change on %s: %s; checkpoints from %d are signed with %s. Signed by both keys; witnesses: %s.\n",
			k.Change.Time.Format(time.RFC3339), kind, k.Change.From, k.Change.New, w)
	}
	for _, r := range rep.Restores {
		say(out, "DECLARED RESTORE:", r+".")
	}
	sayf(out, "Checkpoint %d (%s) is signed with your key (or one it was changed to) and holds the school's last seal, once.\n",
		rep.Main.Checkpoint.ID, rep.Main.Checkpoint.Time.Format(time.RFC3339))
	d := seal.Digest([]byte(rep.Main.Note))
	say(out, "Checkpoint digest:", hex.EncodeToString(d[:]))
	printAnchors(out, rep.Main.Anchors)
	if len(rep.History) > 0 {
		sayf(out, "%d earlier checkpoints hold this same chain (%d previous-checkpoint links checked):\n", len(rep.History), rep.Links)
		for _, h := range rep.History {
			w := strings.Join(h.Witnesses, ", ")
			if w == "" {
				w = "NOT WITNESSED"
			}
			sayf(out, "  checkpoint %d (%s): seal %d; witnesses: %s\n", h.Checkpoint.ID, h.Checkpoint.Time.Format(time.RFC3339), h.Head.Seq, w)
		}
	}
	if len(rep.Unwitnessed) > 0 {
		sayf(out, "WARNING: %d earlier checkpoints have no outside witness: %v\n", len(rep.Unwitnessed), rep.Unwitnessed)
	}
	for _, g := range rep.Gaps {
		say(out, "CANNOT CONFIRM the history:", g)
		res.unconfirm()
	}
	if semantics {
		printSemantics(out, rep.Semantics, res)
	}
	switch {
	case rep.Witnessed:
		sayf(out, "Witnessed by %d independent witnesses (%s); %d needed.\n", len(rep.Witnesses), strings.Join(rep.Witnesses, ", "), rep.MinWitnesses)
	case rep.Unconfirmable:
		sayf(out, "CANNOT CONFIRM: %d of %d witnesses confirmed (%s); the Bitcoin proofs count once you give their block headers with -btc-headers.\n",
			len(rep.Witnesses), rep.MinWitnesses, strings.Join(rep.Witnesses, ", "))
		res.unconfirm()
	default:
		sayf(out, "NOT WITNESSED: %d of %d independent witnesses fix this checkpoint in time.\n", len(rep.Witnesses), rep.MinWitnesses)
		res.fail()
	}
}

func printSemantics(out io.Writer, sem seal.SemanticReport, res *outcome) {
	for _, w := range sem.Warnings {
		say(out, "WARNING:", w)
	}
	for _, p := range sem.Problems {
		say(out, "IMPOSSIBLE SEAL:", p.String())
	}
	if len(sem.Problems) > 0 {
		res.fail()
	} else {
		say(out, "Every seal is one a lawful change makes.")
	}
}

func printAnchors(out io.Writer, anchors []seal.AnchorResult) {
	for _, a := range anchors {
		switch {
		case a.Err != nil:
			sayf(out, "  %s (%s): does not count: %v\n", a.Kind, a.Provider, a.Err)
		case a.Witness != "" && a.Kind == "rfc3161":
			sayf(out, "  %s: the checkpoint existed by %s\n", a.Witness, a.Time.Format(time.RFC3339))
		case a.Witness != "":
			for i, h := range a.BitcoinHeights {
				sayf(out, "  Bitcoin (via %s): committed in block %d, Merkle root %s matches your header\n", a.Provider, h, a.BitcoinRoots[i])
			}
		case a.Unconfirmed:
			for i, h := range a.BitcoinHeights {
				sayf(out, "  %s (%s): claims Bitcoin block %d with Merkle root %s; give the block's header with -btc-headers to count it\n", a.Kind, a.Provider, h, a.BitcoinRoots[i])
			}
		case a.Pending:
			sayf(out, "  %s (%s): still pending (no Bitcoin block yet)\n", a.Kind, a.Provider)
		default:
			sayf(out, "  %s (%s): proves nothing\n", a.Kind, a.Provider)
		}
	}
}

// checkRecords verifies a records export.
func checkRecords(out, errOut io.Writer, path string, opts seal.VerifyOptions, school uuid.UUID, res *outcome) (seal.Report, int) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		say(errOut, "read records export:", err)
		return seal.Report{}, exitUsage
	}
	defer func() { _ = zr.Close() }()
	rep, err := seal.VerifyExport(&zr.Reader, opts)
	if err != nil {
		say(out, "FAILED:", err)
		return rep.Proof, exitFailed
	}
	if school != uuid.Nil && rep.Proof.School != school {
		say(out, "FAILED: the records export is for another school")
		return rep.Proof, exitFailed
	}
	printReport(out, rep.Proof, nil, false, res)
	sayf(out, "%d seals after the checkpoint continue the chain (not witnessed yet).\n", rep.Later)
	printSemantics(out, rep.Semantics, res)
	say(out, "Records, table by table (records / match a witnessed seal / match a later seal / personal details checked / erased):")
	for _, t := range rep.Records.Tables {
		sayf(out, "  %-28s %6d %6d %6d %6d %6d\n", t.Table, t.Records, t.Witnessed, t.Pending, t.PersonalChecked, t.Erased)
	}
	if rep.Personal && !rep.Records.PersonalIncluded() {
		say(out, "WARNING: the manifest says personal details are included, but no record carried any.")
	}
	for _, p := range rep.Records.Problems {
		sayf(out, "RECORD PROBLEM: %s %s %s\n", p.Table, p.ID, p.Problem)
	}
	if len(rep.Records.Problems) > 0 {
		res.fail()
	} else {
		say(out, "Every record matches its latest seal.")
	}
	return rep.Proof, exitOK
}

// maxBucketObject caps what is read from the bucket.
const maxBucketObject = 64 << 20

var errNotPublished = errors.New("not published")

func fetch(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "progresso-verify/2")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
		return nil, errNotPublished
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBucketObject+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBucketObject {
		return nil, fmt.Errorf("larger than %d bytes", maxBucketObject)
	}
	return body, nil
}

// checkBucket compares every checkpoint in a report with what the public
// bucket holds.
func checkBucket(ctx context.Context, out io.Writer, base string, rep seal.Report, res *outcome) {
	versions := &versionCheck{base: base}
	notes := make([]string, len(rep.KeyChanges))
	for i, k := range rep.KeyChanges {
		notes[i] = k.Note
	}
	for i, n := range notes {
		key := fmt.Sprintf("key-changes/%04d.note", i+1)
		got, err := fetch(ctx, base+"/"+key)
		switch {
		case err != nil:
			sayf(out, "CANNOT CONFIRM: key change %d: %v\n", i+1, err)
			res.unconfirm()
		case string(got) != n:
			sayf(out, "FAILED: key change %d in the bucket is not the one in the bundle\n", i+1)
			res.fail()
		default:
			sayf(out, "Key change %d: the bucket's is the same.\n", i+1)
			versions.check(ctx, out, key, res)
		}
	}
	next := fmt.Sprintf("%s/key-changes/%04d.note", base, len(notes)+1)
	switch _, err := fetch(ctx, next); {
	case err == nil:
		sayf(out, "FAILED: the bucket holds key change %d, which the bundle leaves out: a revoked key could be hiding\n", len(notes)+1)
		res.fail()
	case !errors.Is(err, errNotPublished):
		sayf(out, "CANNOT CONFIRM that no key change is left out: %v\n", err)
		res.unconfirm()
	}
	for _, c := range append(append([]seal.CheckpointResult{}, rep.History...), rep.Main) {
		id := c.Checkpoint.ID
		noteURL := fmt.Sprintf("%s/checkpoints/%08d.note", base, id)
		note, err := fetch(ctx, noteURL)
		if err != nil {
			sayf(out, "CANNOT CONFIRM: checkpoint %d's note: %v\n", id, err)
			res.unconfirm()
			continue
		}
		if string(note) != c.Note {
			sayf(out, "FAILED: checkpoint %d in the bucket is not the one in the bundle: someone holds two versions of it\n", id)
			res.fail()
			continue
		}
		raw, err := fetch(ctx, fmt.Sprintf("%s/leaves/%08d.json", base, id))
		if err != nil {
			sayf(out, "CANNOT CONFIRM: checkpoint %d's leaf list: %v\n", id, err)
			res.unconfirm()
			continue
		}
		if err := checkLeaves(raw, c); err != nil {
			sayf(out, "FAILED: checkpoint %d's published leaves: %v\n", id, err)
			res.fail()
			continue
		}
		sayf(out, "Checkpoint %d: the bucket's note is the same, and its %d published leaves give its root and hold the school's leaf.\n", id, c.Checkpoint.Size)
		versions.check(ctx, out, fmt.Sprintf("checkpoints/%08d.note", id), res)
	}
	versions.done(out)
}

// versionCheck asks the bucket for every version of an object. Object Lock
// in compliance mode already forbids replacing one, so a bucket that does
// not let anyone list versions is noted, not failed.
type versionCheck struct {
	base    string
	refused bool
	checked int
}

type listVersions struct {
	Versions []struct {
		Key string `xml:"Key"`
	} `xml:"Version"`
	Deletes []struct {
		Key string `xml:"Key"`
	} `xml:"DeleteMarker"`
}

func (v *versionCheck) check(ctx context.Context, out io.Writer, key string, res *outcome) {
	if v.refused {
		return
	}
	raw, err := fetch(ctx, v.base+"/?versions&prefix="+key)
	if err != nil {
		v.refused = true
		return
	}
	var l listVersions
	if err := xml.Unmarshal(raw, &l); err != nil {
		v.refused = true
		return
	}
	n, dels := 0, 0
	for _, x := range l.Versions {
		if x.Key == key {
			n++
		}
	}
	for _, x := range l.Deletes {
		if x.Key == key {
			dels++
		}
	}
	if n != 1 || dels != 0 {
		sayf(out, "FAILED: %s has %d versions and %d deletions in the bucket: it was replaced after it was published\n", key, n, dels)
		res.fail()
		return
	}
	v.checked++
}

func (v *versionCheck) done(out io.Writer) {
	if v.refused {
		say(out, "Note: the bucket does not let anyone list object versions, so each object's single version was not checked; its write-once lock forbids replacing them.")
		return
	}
	if v.checked > 0 {
		sayf(out, "Each of the %d objects checked has one version in the bucket.\n", v.checked)
	}
}

func checkLeaves(raw []byte, c seal.CheckpointResult) error {
	if c.Checkpoint.LeafVersion() == 2 {
		var list []seal.PublishedLeaf
		if err := json.Unmarshal(raw, &list); err != nil {
			return fmt.Errorf("not a list of leaf keys and hashes: %w", err)
		}
		if err := seal.CheckPublishedLeaves(list, c.Checkpoint, c.Head, c.HeadIndex); err != nil {
			return err
		}
		for _, n := range []struct {
			nb  *seal.Neighbour
			at  int64
			who string
		}{{c.Left, c.HeadIndex - 1, "before"}, {c.Right, c.HeadIndex + 1, "after"}} {
			if n.nb != nil && (list[n.at].Key != hex.EncodeToString(n.nb.Key) || list[n.at].Inner != hex.EncodeToString(n.nb.Inner)) {
				return fmt.Errorf("the leaf %s the school's is not the one in the bundle", n.who)
			}
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("not a list of leaf hashes: %w", err)
	}
	if int64(len(list)) != c.Checkpoint.Size {
		return fmt.Errorf("%d leaves, but the checkpoint has %d", len(list), c.Checkpoint.Size)
	}
	leaves := make([][]byte, len(list))
	for i, h := range list {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			return fmt.Errorf("leaf %d is not a hash", i)
		}
		leaves[i] = b
	}
	root, err := seal.RootOfLeafHashes(leaves)
	if err != nil {
		return err
	}
	if string(root) != string(c.Checkpoint.Root) {
		return fmt.Errorf("they do not give the checkpoint's root")
	}
	mine := seal.LeafHash(c.Head)
	if string(leaves[c.HeadIndex]) != string(mine) {
		return fmt.Errorf("the school's leaf is not at %d", c.HeadIndex)
	}
	n := 0
	for _, l := range leaves {
		if string(l) == string(mine) {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("the school's leaf appears %d times", n)
	}
	if c.Left != nil && string(leaves[c.HeadIndex-1]) != string(seal.LeafHash(c.Left.Head)) {
		return fmt.Errorf("the leaf before the school's is not the one in the bundle")
	}
	if c.Right != nil && string(leaves[c.HeadIndex+1]) != string(seal.LeafHash(c.Right.Head)) {
		return fmt.Errorf("the leaf after the school's is not the one in the bundle")
	}
	return nil
}

// say and sayf write a line of the report. A failed write to the
// terminal has nowhere better to be reported, so it is ignored.
func say(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }

func sayf(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
