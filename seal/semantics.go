package seal

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"
)

// A chain can add up hash by hash and still say something impossible: a
// ledger entry "changed" although the ledger is append-only, a published
// mark changed with no correction recorded for it, a record that existed
// before sealing began appearing in the middle of the chain. Only someone
// writing seals outside the database's triggers produces those, so
// CheckSemantics reads the chain for them.

// Tables the database keeps append-only (migration 000119's
// progresso_apply_locks). Their rows are only ever created, or removed with
// their school or pupil. The one change allowed is a lawful anonymisation
// or erasure (progresso_anonymise_ledger, progresso_anonymise_admission_events,
// progresso_erase_audit_details): it blanks personal columns only, so the
// record's integrity fingerprint stays the same, and the record is redacted
// straight after.
var AppendOnlyTables = map[string]bool{
	"ledger_entries":          true,
	"grade_corrections":       true,
	"admission_events":        true,
	"quiz_mark_events":        true,
	"quiz_attempt_events":     true,
	"privacy_notices":         true,
	"privacy_consent_records": true,
	"tenant_audit_logs":       true,
	"super_admin_audit_logs":  true,
	"assessment_rules":        true,
}

// Sealed tables the checks below name.
const (
	TableGrades           = "grades"
	TableGradeCorrections = "grade_corrections"
	// TableErasureGuards is sealed with id columns (subject_kind,
	// subject_id), so a guard's record id reads "student/<uuid>" or
	// "account/<uuid>".
	TableErasureGuards = "privacy_erasure_guards"
	// TableAdmissionEvents is anonymised with its application, which is not
	// an erasure: its redactions need no erasure guard.
	TableAdmissionEvents = "admission_events"
	TableLedger          = "ledger_entries"
)

// SealedAtSkew is how far a seal's time may run behind the seal before it,
// or ahead of the checkpoint that covers it: seals are numbered in the order
// their transactions commit, which is not quite the order they were made, and
// the database's clock is not the signer's.
const SealedAtSkew = 5 * time.Minute

// CorrectionWindow is how many seals before a published mark's change its
// correction may be: the two are made in one transaction, but other
// transactions' seals can fall between them.
const CorrectionWindow = 64

// Cover is a signed checkpoint as far as one chain is concerned: the last
// seal it covers and the time it was signed.
type Cover struct {
	Checkpoint int64
	Seq        int64
	Time       time.Time
}

// SemanticProblem is a seal whose meaning is impossible.
type SemanticProblem struct {
	Seq     int64
	Problem string
}

func (p SemanticProblem) String() string { return fmt.Sprintf("seal %d: %s", p.Seq, p.Problem) }

// SemanticReport is what CheckSemantics found.
type SemanticReport struct {
	Problems []SemanticProblem
	// Warnings are checks that could not be made on this chain.
	Warnings []string
}

type recordState struct {
	last          Entry
	changedNeedsR bool // a changed seal on an append-only table awaits its redaction
}

// CheckSemantics reads a verified chain (starting at seal 1) for seals no
// lawful change produces. covers are the signed checkpoints known to cover
// part of the chain, in any order.
func CheckSemantics(entries []Entry, covers []Cover) SemanticReport {
	var rep SemanticReport
	problem := func(seq int64, format string, a ...any) {
		rep.Problems = append(rep.Problems, SemanticProblem{Seq: seq, Problem: fmt.Sprintf(format, a...)})
	}
	cs := append([]Cover(nil), covers...)
	sort.Slice(cs, func(i, j int) bool {
		return cs[i].Seq < cs[j].Seq || (cs[i].Seq == cs[j].Seq && cs[i].Checkpoint < cs[j].Checkpoint)
	})

	hasGuards := false
	for _, e := range entries {
		if e.RecordTable == TableErasureGuards {
			hasGuards = true
			break
		}
	}
	if !hasGuards {
		rep.Warnings = append(rep.Warnings, "erasure guards are not sealed in this chain: redactions cannot be matched with an erasure")
	}

	records := map[string]*recordState{}
	nonGenesis := map[string]bool{} // tables with a seal other than genesis
	var corrections []int64         // unused correction seals, oldest first
	var maxSealed time.Time
	var maxSeq int64
	guardSeen := false
	ci := 0
	for _, e := range entries {
		// Time: never far behind the seals before, never after the
		// checkpoint that first covers it.
		if !maxSealed.IsZero() && e.SealedAt.Before(maxSealed.Add(-SealedAtSkew)) {
			problem(e.Seq, "sealed at %s, earlier than seal %d before it (%s)", e.SealedAt.UTC().Format(time.RFC3339), maxSeq, maxSealed.UTC().Format(time.RFC3339))
		}
		if e.SealedAt.After(maxSealed) {
			maxSealed, maxSeq = e.SealedAt, e.Seq
		}
		for ci < len(cs) && cs[ci].Seq < e.Seq {
			ci++
		}
		if ci < len(cs) && e.SealedAt.After(cs[ci].Time.Add(SealedAtSkew)) {
			problem(e.Seq, "sealed at %s, after checkpoint %d (%s) which already covers it", e.SealedAt.UTC().Format(time.RFC3339), cs[ci].Checkpoint, cs[ci].Time.UTC().Format(time.RFC3339))
		}
		if e.Kind == KindPurged {
			continue
		}
		key := e.RecordTable + "\x00" + e.RecordID
		st := records[key]

		if st != nil && st.changedNeedsR && e.Kind != KindRedacted {
			problem(st.last.Seq, "%s %s changed, but the table is append-only and no redaction followed", e.RecordTable, e.RecordID)
			st.changedNeedsR = false
		}

		switch e.Kind {
		case KindGenesis:
			if nonGenesis[e.RecordTable] {
				problem(e.Seq, "a genesis seal for %s after the table's other seals: genesis seals only start a table", e.RecordTable)
			}
			if st != nil {
				problem(e.Seq, "a genesis seal for %s %s, which already has seals", e.RecordTable, e.RecordID)
			}
		case KindChanged:
			if AppendOnlyTables[e.RecordTable] {
				switch {
				case st == nil:
					problem(e.Seq, "%s %s changed with no earlier seal, and the table is append-only", e.RecordTable, e.RecordID)
				case !bytes.Equal(st.last.Commitment, e.Commitment):
					problem(e.Seq, "%s %s changed, but the table is append-only: only personal details may be blanked", e.RecordTable, e.RecordID)
				}
			}
			if e.RecordTable == TableGrades {
				for len(corrections) > 0 && corrections[0] < e.Seq-CorrectionWindow {
					corrections = corrections[1:]
				}
				if len(corrections) == 0 {
					problem(e.Seq, "a published mark (grades %s) changed without a correction sealed just before it", e.RecordID)
				} else {
					corrections = corrections[1:]
				}
			}
		case KindRedacted:
			if st == nil {
				problem(e.Seq, "%s %s redacted, but it was never sealed", e.RecordTable, e.RecordID)
			} else if !bytes.Equal(st.last.Commitment, e.Commitment) || !bytes.Equal(st.last.Personal, e.Personal) {
				problem(e.Seq, "the redaction of %s %s does not repeat the record's last fingerprints", e.RecordTable, e.RecordID)
			}
			if hasGuards && !guardSeen && e.RecordTable != TableAdmissionEvents && e.RecordTable != TableLedger {
				problem(e.Seq, "%s %s redacted with no sealed erasure before it", e.RecordTable, e.RecordID)
			}
		case KindCreated:
			if e.RecordTable == TableGradeCorrections {
				corrections = append(corrections, e.Seq)
			}
		}
		if e.Kind != KindGenesis {
			nonGenesis[e.RecordTable] = true
		}
		if e.RecordTable == TableErasureGuards && (e.Kind == KindCreated || e.Kind == KindGenesis) {
			guardSeen = true
		}
		if st == nil {
			st = &recordState{}
			records[key] = st
		}
		if e.Kind == KindRedacted {
			st.changedNeedsR = false
		} else {
			st.last = e
		}
		if e.Kind == KindChanged && AppendOnlyTables[e.RecordTable] {
			st.changedNeedsR = true
		}
	}
	// A guard sealed later than a redaction still counts when the guard table
	// was first sealed after it (genesis): the erasure came before sealing.
	if hasGuards {
		rep.Problems = dropRedactionsCoveredByGenesisGuards(entries, rep.Problems)
	}
	// A change still waiting for its redaction at the end of the chain is a
	// problem only once a later transaction's seal follows it: the
	// redaction comes in the same transaction, which may be past the
	// checkpoint.
	keys := make([]string, 0, len(records))
	for k, st := range records {
		if st.changedNeedsR && maxSealed.After(st.last.SealedAt.Add(SealedAtSkew)) {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return records[keys[i]].last.Seq < records[keys[j]].last.Seq })
	for _, k := range keys {
		st := records[k]
		problem(st.last.Seq, "%s %s changed, but the table is append-only and no redaction followed", st.last.RecordTable, st.last.RecordID)
	}
	sort.SliceStable(rep.Problems, func(i, j int) bool { return rep.Problems[i].Seq < rep.Problems[j].Seq })
	return rep
}

func dropRedactionsCoveredByGenesisGuards(entries []Entry, problems []SemanticProblem) []SemanticProblem {
	genesisGuards := false
	for _, e := range entries {
		if e.RecordTable == TableErasureGuards && e.Kind == KindGenesis {
			genesisGuards = true
			break
		}
	}
	if !genesisGuards {
		return problems
	}
	out := problems[:0]
	for _, p := range problems {
		if strings.HasSuffix(p.Problem, "redacted with no sealed erasure before it") {
			continue
		}
		out = append(out, p)
	}
	return out
}

// RedactionSubject says which person a redacted record belongs to, from the
// record's integrity values: the table's column naming them and what kind of
// subject it is. ledger_entries name theirs with account_type and
// account_id (an admission's entries are anonymised with the application,
// not erased); tenant_audit_logs with target_type "user" and target_id.
var redactionSubjects = map[string]struct {
	kind, column, typeColumn, typeValue string
}{
	"grade_corrections":   {"student", "student_id", "", ""},
	"attendance_records":  {"student", "student_id", "", ""},
	"promotion_decisions": {"student", "student_id", "", ""},
	"fee_awards":          {"student", "student_id", "", ""},
	"ledger_entries":      {"student", "account_id", "account_type", "student"},
	"tenant_audit_logs":   {"account", "target_id", "target_type", "user"},
}

// redactionSubject names the erasure guard a redacted record needs, or "".
func redactionSubject(spec TableSpec, values []*string) string {
	rs, ok := redactionSubjects[spec.Table]
	if !ok {
		return ""
	}
	at := func(col string) *string {
		for i, c := range spec.Integrity {
			if c == col && i < len(values) {
				return values[i]
			}
		}
		return nil
	}
	if rs.typeColumn != "" {
		v := at(rs.typeColumn)
		if v == nil || *v != rs.typeValue {
			return ""
		}
	}
	v := at(rs.column)
	if v == nil || *v == "" {
		return ""
	}
	return rs.kind + "/" + *v
}
