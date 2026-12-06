package seal

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
)

// A records export is a ZIP:
//
//	proof.json            the Bundle: the chain up to a witnessed checkpoint
//	manifest.json         the Manifest below
//	records/<table>.jsonl one ExportRecord per line, for every sealed table
//
// The checker verifies the proof, checks the seals made after the
// checkpoint continue its chain, then recomputes every record's
// fingerprints and compares them with its latest seal.

// ExportVersion is the records export format.
const ExportVersion = 1

// Manifest describes a records export.
type Manifest struct {
	Version   int         `json:"version"`
	School    uuid.UUID   `json:"school_id"`
	CreatedAt time.Time   `json:"created_at"`
	Personal  bool        `json:"personal"`
	Tables    []TableSpec `json:"tables"`
	// Later are the seals made after the checkpoint, up to when the export
	// was taken: chained on from it, not witnessed yet.
	Later []Entry `json:"later"`
}

// ExportReport is the outcome of VerifyExport.
type ExportReport struct {
	Proof    Report
	Later    int
	Personal bool
	Records  *RecordChecker
	// Semantics reads the whole chain in the export, the seals after the
	// checkpoint included.
	Semantics SemanticReport
}

// maxExportLine bounds one record's line (an issued report card's snapshot
// is the largest).
const maxExportLine = 16 << 20

// VerifyExport checks a records export: the proof, the chain after it, every
// seal the school holds (opts.Expect) and every record.
func VerifyExport(zr *zip.Reader, opts VerifyOptions) (ExportReport, error) {
	var out ExportReport
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		if _, dup := files[f.Name]; dup {
			return out, fmt.Errorf("the export holds %s twice", f.Name)
		}
		files[f.Name] = f
	}
	var b Bundle
	if err := readJSON(files, "proof.json", &b); err != nil {
		return out, err
	}
	var m Manifest
	if err := readJSON(files, "manifest.json", &m); err != nil {
		return out, err
	}
	if m.Version != ExportVersion {
		return out, fmt.Errorf("export version %d is not supported", m.Version)
	}
	if m.School != b.School {
		return out, fmt.Errorf("the manifest and the proof are for different schools")
	}
	pins := opts.Expect
	opts.Expect = nil
	rep, err := Verify(b, opts)
	out.Proof = rep
	if err != nil {
		return out, err
	}
	head := b.Entries[len(b.Entries)-1]
	for _, e := range m.Later {
		if e.TenantID != b.School {
			return out, fmt.Errorf("seal %d belongs to another school", e.Seq)
		}
	}
	if len(m.Later) > 0 {
		if m.Later[0].Seq != head.Seq+1 {
			return out, fmt.Errorf("the seals after the checkpoint do not start at seal %d", head.Seq+1)
		}
		if err := VerifyChain(m.Later, head.EntryHash); err != nil {
			return out, fmt.Errorf("the seals after the checkpoint: %w", err)
		}
	}
	full := append(append([]Entry{}, b.Entries...), m.Later...)
	if err := checkPins(full, pins); err != nil {
		return out, err
	}
	covers := []Cover{}
	for _, c := range append(append([]CheckpointResult{}, rep.History...), rep.Main) {
		covers = append(covers, Cover{Checkpoint: c.Checkpoint.ID, Seq: c.Head.Seq, Time: c.Checkpoint.Time})
	}
	out.Semantics = CheckSemantics(full, covers)
	out.Later = len(m.Later)
	out.Personal = m.Personal
	seen := map[string]bool{}
	rc := NewRecordChecker(full, head.Seq)
	for _, spec := range m.Tables {
		if seen[spec.Table] {
			return out, fmt.Errorf("the manifest lists %s twice", spec.Table)
		}
		seen[spec.Table] = true
		records, err := readRecords(files, spec.Table)
		if err != nil {
			return out, err
		}
		if err := rc.Check(spec, records); err != nil {
			return out, err
		}
	}
	rc.Finish(m.Tables)
	out.Records = rc
	return out, nil
}

func readJSON(files map[string]*zip.File, name string, v any) error {
	f := files[name]
	if f == nil {
		return fmt.Errorf("the export has no %s", name)
	}
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	if err := json.NewDecoder(io.LimitReader(r, 1<<30)).Decode(v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func readRecords(files map[string]*zip.File, table string) ([]ExportRecord, error) {
	name := "records/" + table + ".jsonl"
	f := files[name]
	if f == nil {
		return nil, fmt.Errorf("the export has no %s", name)
	}
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxExportLine)
	var out []ExportRecord
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var rec ExportRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", name, len(out)+1, err)
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}
