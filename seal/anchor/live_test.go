package anchor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestAnchor_Live is `make smoke-anchor`: it stamps a random digest with the
// real witnesses and, when the seals bucket is configured, publishes to it
// twice to prove a second write is refused. A go-live gate: run it on the
// production host, so its firewall is tested too. Needs SEAL_LIVE_TEST=1.
func TestAnchor_Live(t *testing.T) {
	if os.Getenv("SEAL_LIVE_TEST") != "1" {
		t.Skip("set SEAL_LIVE_TEST=1 (make smoke-anchor) to reach the real witnesses")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(nonce[:])
	list := func(name, def string) []string {
		v := os.Getenv(name)
		if v == "" {
			v = def
		}
		var out []string
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}

	for _, url := range list("SEAL_TSA_URLS", "http://timestamp.sectigo.com/qualified,http://timestamp.digicert.com") {
		r, err := NewTSA(url, nil).Stamp(ctx, digest)
		if err != nil {
			t.Errorf("%s: %v", url, err)
			continue
		}
		at, err := VerifyTSA(r.Token, digest, nil)
		if err != nil {
			t.Errorf("%s: token does not verify against the system roots: %v", url, err)
			continue
		}
		t.Logf("%s: stamped at %s (%d bytes)", url, at.Format(time.RFC3339), len(r.Token))
	}
	for _, cal := range list("SEAL_OTS_CALENDARS", "https://alice.btc.calendar.opentimestamps.org,https://bob.btc.calendar.opentimestamps.org") {
		r, err := NewOTS(cal, nil).Stamp(ctx, digest)
		if err != nil {
			t.Errorf("%s: %v", cal, err)
			continue
		}
		if _, err := InspectOTS(r.Token, digest); err != nil {
			t.Errorf("%s: receipt does not parse: %v", cal, err)
			continue
		}
		t.Logf("%s: pending receipt (%d bytes); Bitcoin confirms it within hours", cal, len(r.Token))
	}

	cfg := S3Config{
		Endpoint: os.Getenv("SEAL_PUBLISH_ENDPOINT"), Region: os.Getenv("SEAL_PUBLISH_REGION"), Bucket: os.Getenv("SEAL_PUBLISH_BUCKET"),
		AccessKeyID: os.Getenv("SEAL_PUBLISH_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("SEAL_PUBLISH_SECRET_ACCESS_KEY"),
	}
	if cfg.Bucket == "" {
		t.Log("SEAL_PUBLISH_BUCKET not set: the seals bucket was not tested")
		return
	}
	pub, err := NewS3Publisher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("smoke/%x.txt", digest[:8])
	// One day, the shortest lock: a smoke object outlives the test by a day.
	until := time.Now().UTC().Add(24 * time.Hour)
	if err := pub.Put(ctx, key, []byte("progresso smoke-anchor\n"), until); err != nil {
		t.Fatalf("publish: %v", err)
	}
	err = pub.Put(ctx, key, []byte("overwritten\n"), until)
	if !errors.Is(err, ErrExists) {
		t.Fatalf("a second write of %s must be refused with ErrExists, got %v: check the bucket has Object Lock and honours If-None-Match", key, err)
	}
	t.Logf("published %s to %s, locked until %s; a second write was refused", key, cfg.Bucket, until.Format(time.RFC3339))
}
