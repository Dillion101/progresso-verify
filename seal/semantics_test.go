package seal_test

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Dillion101/progresso-verify/seal"
	"github.com/Dillion101/progresso-verify/seal/sealtest"
)

func digest(s string) []byte { d := sha256.Sum256([]byte(s)); return d[:] }

// (6) Seals whose meaning is impossible are flagged; the lawful patterns
// that look like them are not.
func TestCheckSemantics(t *testing.T) {
	type step func(w *sealtest.World)
	add := func(kind, table, rec, commit string) step {
		return func(w *sealtest.World) { w.Add(kind, table, rec, digest(commit)) }
	}
	later := func(kind, table, rec, commit string, after time.Duration) step {
		return func(w *sealtest.World) {
			w.AddAt(kind, table, rec, digest(commit), w.Entries[len(w.Entries)-1].SealedAt.Add(after))
		}
	}
	redact := func(table, rec string) step {
		return func(w *sealtest.World) {
			var last seal.Entry
			for _, e := range w.Entries {
				if e.RecordTable == table && e.RecordID == rec {
					last = e
				}
			}
			w.Add(seal.KindRedacted, table, rec, last.Commitment)
		}
	}
	guard := add(seal.KindCreated, seal.TableErasureGuards, "student/"+uuid.Nil.String(), "guard")
	cases := []struct {
		name    string
		steps   []step
		problem string // "" when the chain is lawful
		warning string
	}{
		{"ledger anonymised then redacted", []step{guard, add("created", "ledger_entries", "e1", "a"), add("changed", "ledger_entries", "e1", "a"), redact("ledger_entries", "e1")}, "", ""},
		{"ledger amount changed", []step{guard, add("created", "ledger_entries", "e1", "a"), add("changed", "ledger_entries", "e1", "b"), redact("ledger_entries", "e1")}, "only personal details may be blanked", ""},
		{"ledger changed, no redaction", []step{guard, add("created", "ledger_entries", "e1", "a"), add("changed", "ledger_entries", "e1", "a"), later("created", "terms", "t1", "x", time.Hour)}, "no redaction followed", ""},
		{"ledger changed at the end, redaction may follow", []step{guard, add("created", "ledger_entries", "e1", "a"), add("changed", "ledger_entries", "e1", "a")}, "", ""},
		{"audit log changed", []step{guard, add("created", "tenant_audit_logs", "a1", "a"), add("changed", "tenant_audit_logs", "a1", "b")}, "append-only", ""},
		{"correction then mark", []step{guard, add("created", "grades", "g1", "80"), add("created", "grade_corrections", "c1", "c"), add("changed", "grades", "g1", "90")}, "", ""},
		{"mark changed without correction", []step{guard, add("created", "grades", "g1", "80"), add("changed", "grades", "g1", "90")}, "without a correction", ""},
		{"one correction, two changes", []step{guard, add("created", "grades", "g1", "80"), add("created", "grade_corrections", "c1", "c"), add("changed", "grades", "g1", "90"), add("changed", "grades", "g1", "95")}, "without a correction", ""},
		{"genesis then created", []step{add("genesis", "terms", "t1", "a"), add("created", "terms", "t2", "b"), add("genesis", "terms", "t3", "c")}, "genesis seals only start a table", ""},
		{"a new table's genesis later", []step{add("genesis", "terms", "t1", "a"), add("created", "terms", "t2", "b"), add("genesis", "subjects", "s1", "c")}, "", "erasure guards are not sealed"},
		{"genesis of a record already sealed", []step{add("genesis", "terms", "t1", "a"), add("genesis", "terms", "t1", "a")}, "already has seals", ""},
		{"redacted with an erasure before", []step{add("created", "attendance_records", "r1", "a"), guard, redact("attendance_records", "r1")}, "", ""},
		{"redacted after an erasure, more erasures later", []step{guard, add("created", "attendance_records", "r1", "a"), redact("attendance_records", "r1"), add("created", seal.TableErasureGuards, "student/x", "g2")}, "", ""},
		{"redacted before any erasure", []step{add("created", "attendance_records", "r1", "a"), redact("attendance_records", "r1"), guard}, "no sealed erasure before it", ""},
		{"redaction with other fingerprints", []step{guard, add("created", "attendance_records", "r1", "a"), add("redacted", "attendance_records", "r1", "zzz")}, "does not repeat", ""},
		{"admissions anonymised without erasure", []step{add("created", "admission_events", "a1", "a"), add("changed", "admission_events", "a1", "a"), redact("admission_events", "a1"), add("created", seal.TableErasureGuards, "student/y", "g")}, "", ""},
		{"sealed_at backwards", []step{add("created", "terms", "t1", "a"), later("created", "terms", "t2", "b", -10*time.Minute)}, "earlier than seal 1", "erasure guards"},
		{"sealed_at a little backwards", []step{add("created", "terms", "t1", "a"), later("created", "terms", "t2", "b", -time.Minute)}, "", "erasure guards"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, err := sealtest.NewWorld()
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range c.steps {
				s(w)
			}
			if err := seal.VerifyChain(w.Entries, nil); err != nil {
				t.Fatal(err)
			}
			rep := seal.CheckSemantics(w.Entries, nil)
			got := ""
			for _, p := range rep.Problems {
				got += p.String() + "\n"
			}
			if c.problem == "" && got != "" {
				t.Fatalf("a lawful chain was flagged:\n%s", got)
			}
			if c.problem != "" && !strings.Contains(got, c.problem) {
				t.Fatalf("want %q, got:\n%s", c.problem, got)
			}
			if c.warning != "" && (len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], c.warning)) {
				t.Fatalf("want warning %q, got %v", c.warning, rep.Warnings)
			}
		})
	}
}

// A seal timed after the checkpoint that covers it was written later.
func TestCheckSemantics_SealedAfterItsCheckpoint(t *testing.T) {
	w, cps := world(t)
	if rep := seal.CheckSemantics(w.Entries, []seal.Cover{{Checkpoint: 1, Seq: 2, Time: cps[0].Time}}); len(rep.Problems) != 0 {
		t.Fatalf("%v", rep.Problems)
	}
	rep := seal.CheckSemantics(w.Entries, []seal.Cover{{Checkpoint: 1, Seq: 2, Time: sealtest.Start.Add(-time.Hour)}})
	if len(rep.Problems) == 0 || !strings.Contains(rep.Problems[0].Problem, "after checkpoint 1") {
		t.Fatalf("%v", rep.Problems)
	}
	// Verify runs it on every checkpoint in the bundle.
	w.AddAt(seal.KindCreated, "terms", "late", nil, sealtest.Start.Add(10*time.Hour))
	m, err := w.Checkpoint(sealtest.Start.Add(4*time.Hour), 7)
	if err != nil {
		t.Fatal(err)
	}
	r, err := seal.Verify(mustBundle(t, w, m, cps...), w.Options())
	if err != nil {
		t.Fatal(err)
	}
	if r.OK() || len(r.Semantics.Problems) == 0 {
		t.Fatalf("%+v", r.Semantics)
	}
}

// The records export names the person a redaction was for: their erasure
// must be sealed before it.
func TestRecordChecker_RedactionNeedsTheirErasure(t *testing.T) {
	pupil, other := uuid.NewString(), uuid.NewString()
	spec := seal.TableSpec{Table: "attendance_records", IDColumns: []string{"id"}, Integrity: []string{"class_id", "student_id", "status"}}
	class, status := "c1", "present"
	values := []*string{&class, &pupil, &status}
	commit, err := seal.RecordDigest(seal.TagCommit, spec.Table, spec.Integrity, values, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(guardFor string) []seal.RecordProblem {
		w, _ := sealtest.NewWorld()
		w.Add(seal.KindCreated, spec.Table, "r1", commit)
		w.Add(seal.KindCreated, seal.TableErasureGuards, "student/"+guardFor, nil)
		w.Add(seal.KindRedacted, spec.Table, "r1", commit)
		rc := seal.NewRecordChecker(w.Entries, 3)
		if err := rc.Check(spec, []seal.ExportRecord{{ID: "r1", Integrity: values}}); err != nil {
			t.Fatal(err)
		}
		return rc.Problems
	}
	if p := run(pupil); len(p) != 0 {
		t.Fatalf("their erasure is sealed: %+v", p)
	}
	if p := run(other); len(p) != 1 || p[0].Problem != seal.RecordErasureMissing {
		t.Fatalf("another pupil's erasure: %+v", p)
	}
}
