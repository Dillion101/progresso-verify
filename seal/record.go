package seal

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"sort"
)

// Fingerprint tags, as the database writes them.
const (
	TagCommit   = "progresso/v1/commit"
	TagPersonal = "progresso/v1/personal"
)

// RecordDigest is the database's progresso_seal_digest:
//
//	sha256(tag 0x00 salt lp(table) { lp(column) (0x00 | 0x01 lp(value)) }...)
//
// over the columns in the registry's order. A value is the text of the
// row's JSON form read in UTC (nil for SQL NULL). salt is nil for the
// integrity fingerprint.
func RecordDigest(tag, table string, columns []string, values []*string, salt []byte) ([]byte, error) {
	if len(columns) != len(values) {
		return nil, fmt.Errorf("%s: %d columns but %d values", table, len(columns), len(values))
	}
	var buf bytes.Buffer
	buf.WriteString(tag)
	buf.WriteByte(0)
	buf.Write(salt)
	lp(&buf, table)
	for i, c := range columns {
		lp(&buf, c)
		if values[i] == nil {
			buf.WriteByte(0)
			continue
		}
		buf.WriteByte(1)
		lp(&buf, *values[i])
	}
	sum := sha256.Sum256(buf.Bytes())
	return sum[:], nil
}

// TableSpec is one sealed table's registry entry: which columns each
// fingerprint covers, in order.
type TableSpec struct {
	Table     string   `json:"table"`
	IDColumns []string `json:"id_columns"`
	Integrity []string `json:"integrity_columns"`
	Personal  []string `json:"personal_columns"`
}

// ExportRecord is one record in a records export.
type ExportRecord struct {
	ID        string    `json:"id"`
	Integrity []*string `json:"integrity"`
	// Personal and Salt are present when the export includes personal
	// details and the record's salt still exists (an erasure removes it).
	Personal []*string `json:"personal,omitempty"`
	Salt     []byte    `json:"salt,omitempty"`
}

// Records check outcomes.
const (
	RecordUnsealed        = "has no seal"
	RecordMissing         = "is missing: sealed, but not in the export and never deleted"
	RecordAfterDeletion   = "is present after its deletion was sealed"
	RecordChanged         = "was changed outside a sealed change"
	RecordPersonalChanged = "personal details were changed outside a sealed change"
	RecordNoOpening       = "personal details cannot be checked: the salt is gone without a sealed erasure"
)

// RecordProblem is one record that does not match the chain.
type RecordProblem struct {
	Table   string
	ID      string
	Problem string
}

// TableResult counts one table's records.
type TableResult struct {
	Table string
	// Records in the export; Witnessed match a seal in the checkpoint;
	// Pending match a seal made after it (chained, not witnessed yet).
	Records, Witnessed, Pending, PersonalChecked, Erased int
}

type latestSeal struct {
	e           Entry
	redacted    bool  // a "redacted" seal came after it
	redactedSeq int64 // the first such seal
	seen        bool
}

// RecordErasureMissing: a record was redacted for a person, but no erasure
// of that person was sealed before it.
const RecordErasureMissing = "was redacted, but no erasure of its person was sealed before it"

// RecordChecker compares a records export with a school's chain, the way
// the database's own daily check does.
type RecordChecker struct {
	latest          map[string]map[string]*latestSeal
	witnessedTo     int64
	guards          map[string]Entry // erasure guards by "kind/subject": their first seal
	guardsSealed    bool
	Problems        []RecordProblem
	Tables          []TableResult
	personalPresent bool
}

// NewRecordChecker indexes the latest seal of every record in a chain that
// has already been verified. Seals up to witnessedTo are in the checkpoint.
func NewRecordChecker(entries []Entry, witnessedTo int64) *RecordChecker {
	rc := &RecordChecker{latest: map[string]map[string]*latestSeal{}, witnessedTo: witnessedTo, guards: map[string]Entry{}}
	for _, e := range entries {
		if e.Kind == KindPurged {
			continue
		}
		if e.RecordTable == TableErasureGuards {
			rc.guardsSealed = true
			if _, ok := rc.guards[e.RecordID]; !ok && (e.Kind == KindCreated || e.Kind == KindGenesis) {
				rc.guards[e.RecordID] = e
			}
		}
		t := rc.latest[e.RecordTable]
		if t == nil {
			t = map[string]*latestSeal{}
			rc.latest[e.RecordTable] = t
		}
		if e.Kind == KindRedacted {
			if l := t[e.RecordID]; l != nil && !l.redacted {
				l.redacted, l.redactedSeq = true, e.Seq
			}
			continue
		}
		t[e.RecordID] = &latestSeal{e: e}
	}
	return rc
}

// Check compares one table's records. Call it once per table in the
// registry, then Finish.
func (rc *RecordChecker) Check(spec TableSpec, records []ExportRecord) error {
	res := TableResult{Table: spec.Table, Records: len(records)}
	seals := rc.latest[spec.Table]
	for _, r := range records {
		l := seals[r.ID]
		if l == nil {
			rc.problem(spec.Table, r.ID, RecordUnsealed)
			continue
		}
		if l.seen {
			return fmt.Errorf("%s %s appears twice in the export", spec.Table, r.ID)
		}
		l.seen = true
		if l.e.Kind == KindDeleted {
			rc.problem(spec.Table, r.ID, RecordAfterDeletion)
			continue
		}
		commit, err := RecordDigest(TagCommit, spec.Table, spec.Integrity, r.Integrity, nil)
		if err != nil {
			return err
		}
		if !bytes.Equal(commit, l.e.Commitment) {
			rc.problem(spec.Table, r.ID, RecordChanged)
			continue
		}
		if l.redacted && rc.guardsSealed {
			if subject := redactionSubject(spec, r.Integrity); subject != "" {
				g, ok := rc.guards[subject]
				if !ok || (g.Kind != KindGenesis && g.Seq > l.redactedSeq) {
					rc.problem(spec.Table, r.ID, RecordErasureMissing)
					continue
				}
			}
		}
		if len(spec.Personal) > 0 && r.Personal != nil {
			rc.personalPresent = true
			switch {
			case r.Salt != nil:
				p, err := RecordDigest(TagPersonal, spec.Table, spec.Personal, r.Personal, r.Salt)
				if err != nil {
					return err
				}
				if !bytes.Equal(p, l.e.Personal) {
					rc.problem(spec.Table, r.ID, RecordPersonalChanged)
					continue
				}
				res.PersonalChecked++
			case l.redacted:
				res.Erased++
			default:
				rc.problem(spec.Table, r.ID, RecordNoOpening)
				continue
			}
		}
		if l.e.Seq <= rc.witnessedTo {
			res.Witnessed++
		} else {
			res.Pending++
		}
	}
	rc.Tables = append(rc.Tables, res)
	return nil
}

// Finish names every sealed record the export left out. tables are the
// registry's tables: a whole table left out of the export counts too.
func (rc *RecordChecker) Finish(tables []TableSpec) {
	known := map[string]bool{}
	for _, t := range tables {
		known[t.Table] = true
	}
	for table, seals := range rc.latest {
		for id, l := range seals {
			if !l.seen && l.e.Kind != KindDeleted {
				reason := RecordMissing
				if !known[table] {
					reason = "is sealed in a table the export does not list"
				}
				rc.problem(table, id, reason)
			}
		}
	}
	sort.Slice(rc.Problems, func(i, j int) bool {
		if rc.Problems[i].Table != rc.Problems[j].Table {
			return rc.Problems[i].Table < rc.Problems[j].Table
		}
		return rc.Problems[i].ID < rc.Problems[j].ID
	})
}

// PersonalIncluded says whether the export carried personal details.
func (rc *RecordChecker) PersonalIncluded() bool { return rc.personalPresent }

func (rc *RecordChecker) problem(table, id, p string) {
	rc.Problems = append(rc.Problems, RecordProblem{Table: table, ID: id, Problem: p})
}
