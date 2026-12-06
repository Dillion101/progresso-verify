package anchor

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestMemoryPublisher_WritesOnce(t *testing.T) {
	m := NewMemoryPublisher()
	ctx := context.Background()
	until := time.Now().Add(time.Hour)
	if err := m.Put(ctx, "checkpoints/1.note", []byte("a"), until); err != nil {
		t.Fatal(err)
	}
	if err := m.Put(ctx, "checkpoints/1.note", []byte("b"), until); !errors.Is(err, ErrExists) {
		t.Fatalf("overwrite: %v", err)
	}
	o, ok := m.Get("checkpoints/1.note")
	if !ok || string(o.Body) != "a" {
		t.Fatalf("got %q", o.Body)
	}
	for _, key := range []string{"", "/abs", "a/../b", "a//b", "a b", "a/"} {
		if err := m.Put(ctx, key, nil, until); err == nil {
			t.Errorf("key %q accepted", key)
		}
	}
	if err := m.Put(ctx, "past", nil, time.Now().Add(-time.Second)); err == nil {
		t.Error("retention in the past accepted")
	}
	if len(m.Keys()) != 1 {
		t.Fatalf("keys %v", m.Keys())
	}
}

func TestS3Publisher_UsesComplianceLock(t *testing.T) {
	var mu sync.Mutex
	var seen []*http.Request
	var bodies [][]byte
	exists := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r)
		bodies = append(bodies, b)
		already := exists
		exists = true
		mu.Unlock()
		if already {
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`<?xml version="1.0"?><Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>`))
			return
		}
		w.Header().Set("ETag", `"abc"`)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := NewS3Publisher(S3Config{Endpoint: srv.URL}); err == nil {
		t.Fatal("incomplete config accepted")
	}
	p, err := NewS3Publisher(S3Config{Endpoint: srv.URL, Region: "us-west-004", Bucket: "seals", AccessKeyID: "id", SecretAccessKey: "secret", UsePathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	until := time.Date(2033, 12, 6, 10, 0, 0, 0, time.UTC)
	body := []byte("progresso-seals\n1\n")
	if err := p.Put(context.Background(), "checkpoints/000001.note", body, until); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := p.Put(context.Background(), "checkpoints/000001.note", body, until); !errors.Is(err, ErrExists) {
		t.Fatalf("second put: %v", err)
	}
	r := seen[0]
	sum := sha256.Sum256(body)
	want := map[string]string{
		"X-Amz-Object-Lock-Mode":              "COMPLIANCE",
		"X-Amz-Object-Lock-Retain-Until-Date": "2033-12-06T10:00:00Z",
		"If-None-Match":                       "*",
		"X-Amz-Checksum-Sha256":               base64.StdEncoding.EncodeToString(sum[:]),
		"Content-Type":                        "text/plain; charset=utf-8",
	}
	if r.Method != http.MethodPut || r.URL.Path != "/seals/checkpoints/000001.note" {
		t.Fatalf("request %s %s", r.Method, r.URL.Path)
	}
	for h, v := range want {
		if got := r.Header.Get(h); got != v {
			t.Errorf("%s = %q, want %q", h, got, v)
		}
	}
	if r.Header.Get("Content-Md5") == "" || r.Header.Get("Authorization") == "" {
		t.Error("missing Content-MD5 or signature")
	}
	if string(bodies[0]) != string(body) {
		t.Fatalf("body %q", bodies[0])
	}
}

// Fetch reads an object back, so a publisher meeting ErrExists can compare
// bytes.
func TestPublisher_Fetch(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryPublisher()
	if _, err := m.Fetch(ctx, "leaves/00000001.json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := m.Put(ctx, "leaves/00000001.json", []byte("[]"), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if b, err := m.Fetch(ctx, "leaves/00000001.json"); err != nil || string(b) != "[]" {
		t.Fatalf("%q %v", b, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/seals/checkpoints/00000001.note" {
			_, _ = w.Write([]byte("note"))
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<?xml version="1.0"?><Error><Code>NoSuchKey</Code><Message>none</Message></Error>`))
	}))
	defer srv.Close()
	p, err := NewS3Publisher(S3Config{Endpoint: srv.URL, Region: "us-west-004", Bucket: "seals", AccessKeyID: "id", SecretAccessKey: "secret", UsePathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := p.Fetch(ctx, "checkpoints/00000001.note"); err != nil || string(b) != "note" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := p.Fetch(ctx, "checkpoints/00000002.note"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := p.Fetch(ctx, "../x"); err == nil {
		t.Fatal("a bad key was fetched")
	}
}
