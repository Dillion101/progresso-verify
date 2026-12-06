package anchor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// testCA is a throwaway root and TSA certificate.
type testCA struct {
	root    *x509.Certificate
	tsaCert *x509.Certificate
	tsaKey  *ecdsa.PrivateKey
	pool    *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Now().Add(-time.Hour)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root"},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	tsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tsaTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "Test TSA"},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	tsaDER, err := x509.CreateCertificate(rand.Reader, tsaTmpl, root, &tsaKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	tsaCert, _ := x509.ParseCertificate(tsaDER)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &testCA{root: root, tsaCert: tsaCert, tsaKey: tsaKey, pool: pool}
}

// tsaOptions bend the fake TSA's answer for negative tests.
type tsaOptions struct {
	status       int64
	wrongImprint bool
	wrongNonce   bool
	noNonce      bool
	badSignature bool
	otherCertID  bool
}

func addOID(b *cryptobyte.Builder, oid asn1.ObjectIdentifier) { b.AddASN1ObjectIdentifier(oid) }

// respond builds a DER TimeStampResp for query.
func (ca *testCA) respond(t *testing.T, query []byte, opt tsaOptions, gen time.Time) []byte {
	t.Helper()
	var req timeStampReq
	if _, err := asn1.Unmarshal(query, &req); err != nil {
		t.Fatalf("bad query: %v", err)
	}
	if !req.CertReq || req.Nonce == nil || req.Version != 1 || !req.MessageImprint.HashAlgorithm.Algorithm.Equal(oidSHA256) {
		t.Fatalf("unexpected request %+v", req)
	}
	if opt.status != 0 {
		b := cryptobyte.NewBuilder(nil)
		b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(opt.status)
				b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1(casn1.UTF8String, func(b *cryptobyte.Builder) { b.AddBytes([]byte("bad\x00 request")) })
				})
			})
		})
		return b.BytesOrPanic()
	}
	hashed := req.MessageImprint.HashedMessage
	if opt.wrongImprint {
		h := sha256.Sum256([]byte("something else"))
		hashed = h[:]
	}
	nonce := req.Nonce
	if opt.wrongNonce {
		nonce = new(big.Int).Add(nonce, big.NewInt(1))
	}
	tst := cryptobyte.NewBuilder(nil)
	tst.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(1)
		addOID(b, asn1.ObjectIdentifier{1, 2, 3, 4, 5})
		b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { addOID(b, oidSHA256); b.AddASN1NULL() })
			b.AddASN1OctetString(hashed)
		})
		b.AddASN1BigInt(big.NewInt(42))
		b.AddASN1(casn1.GeneralizedTime, func(b *cryptobyte.Builder) { b.AddBytes([]byte(gen.UTC().Format("20060102150405.999Z"))) })
		b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1Int64(1) }) // accuracy: 1 second
		if !opt.noNonce {
			b.AddASN1BigInt(nonce)
		}
	})
	tstDER := tst.BytesOrPanic()
	msgDigest := sha256.Sum256(tstDER)
	certHash := sha256.Sum256(ca.tsaCert.Raw)
	if opt.otherCertID {
		certHash = sha256.Sum256(ca.root.Raw)
	}
	attrs := cryptobyte.NewBuilder(nil)
	attrs.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		addOID(b, oidAttrContentType)
		b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) { addOID(b, oidTSTInfo) })
	})
	attrs.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		addOID(b, oidAttrMessageDigest)
		b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) { b.AddASN1OctetString(msgDigest[:]) })
	})
	attrs.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		addOID(b, oidAttrSigningCertV2)
		b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) {
			b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1OctetString(certHash[:]) })
				})
			})
		})
	})
	attrContent := attrs.BytesOrPanic()
	setB := cryptobyte.NewBuilder(nil)
	setB.AddASN1(casn1.SET, func(b *cryptobyte.Builder) { b.AddBytes(attrContent) })
	signedSet := setB.BytesOrPanic()
	h := sha256.Sum256(signedSet)
	sig, err := ecdsa.SignASN1(rand.Reader, ca.tsaKey, h[:])
	if err != nil {
		t.Fatal(err)
	}
	if opt.badSignature {
		sig[len(sig)-1] ^= 0xff
	}
	resp := cryptobyte.NewBuilder(nil)
	resp.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1Int64(0) })
		b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { // ContentInfo
			addOID(b, oidSignedData)
			b.AddASN1(tagContext0, func(b *cryptobyte.Builder) {
				b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { // SignedData
					b.AddASN1Int64(3)
					b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) {
						b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { addOID(b, oidSHA256) })
					})
					b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
						addOID(b, oidTSTInfo)
						b.AddASN1(tagContext0, func(b *cryptobyte.Builder) { b.AddASN1OctetString(tstDER) })
					})
					b.AddASN1(tagContext0, func(b *cryptobyte.Builder) { b.AddBytes(ca.tsaCert.Raw) })
					b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) {
						b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { // SignerInfo
							b.AddASN1Int64(1)
							b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
								b.AddBytes(ca.tsaCert.RawIssuer)
								b.AddASN1BigInt(ca.tsaCert.SerialNumber)
							})
							b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { addOID(b, oidSHA256) })
							b.AddASN1(tagContext0, func(b *cryptobyte.Builder) { b.AddBytes(attrContent) })
							b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { addOID(b, oidECDSASHA256) })
							b.AddASN1OctetString(sig)
						})
					})
				})
			})
		})
	})
	return resp.BytesOrPanic()
}

func fakeTSA(t *testing.T, ca *testCA, opt tsaOptions, gen time.Time) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/timestamp-query" {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(ca.respond(t, q, opt, gen))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTSA_StampAndVerify(t *testing.T) {
	ca := newTestCA(t)
	gen := time.Date(time.Now().Year(), time.Now().Month(), time.Now().Day(), time.Now().Hour(), 0, 0, 500_000_000, time.UTC)
	if gen.After(time.Now()) {
		gen = gen.Add(-time.Hour)
	}
	srv := fakeTSA(t, ca, tsaOptions{}, gen)
	digest := sha256.Sum256([]byte("checkpoint 1"))
	st := NewTSA(srv.URL, srv.Client())
	if st.Provider() != srv.URL {
		t.Fatalf("provider %q", st.Provider())
	}
	r, err := st.Stamp(context.Background(), digest)
	if err != nil {
		t.Fatalf("stamp: %v", err)
	}
	if r.Kind != KindRFC3161 || !r.Complete || !r.StampedAt.Equal(gen) || r.Provider != srv.URL {
		t.Fatalf("receipt %+v", r)
	}
	got, err := VerifyTSA(r.Token, digest, ca.pool)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !got.Equal(gen) {
		t.Fatalf("time %v want %v", got, gen)
	}
	// The bare token (ContentInfo) verifies as well.
	tok, err := parseTSA(r.Token, true)
	if err != nil || tok == nil {
		t.Fatal(err)
	}
	other := sha256.Sum256([]byte("checkpoint 2"))
	if _, err := VerifyTSA(r.Token, other, ca.pool); err == nil || !strings.Contains(err.Error(), "different digest") {
		t.Fatalf("other digest: %v", err)
	}
	if _, err := VerifyTSA(r.Token, digest, x509.NewCertPool()); err == nil {
		t.Fatal("untrusted root accepted")
	}
	tampered := append([]byte(nil), r.Token...)
	tampered[len(tampered)-3] ^= 0x01
	if _, err := VerifyTSA(tampered, digest, ca.pool); err == nil {
		t.Fatal("tampered token accepted")
	}
	if _, err := VerifyTSA([]byte("junk"), digest, ca.pool); err == nil {
		t.Fatal("junk accepted")
	}
}

func TestTSA_RefusesBadAnswers(t *testing.T) {
	ca := newTestCA(t)
	gen := time.Now().Add(-time.Minute).Truncate(time.Second)
	digest := sha256.Sum256([]byte("checkpoint"))
	cases := []struct {
		name string
		opt  tsaOptions
		want string
	}{
		{"wrong imprint", tsaOptions{wrongImprint: true}, "different digest"},
		{"wrong nonce", tsaOptions{wrongNonce: true}, "nonce"},
		{"no nonce", tsaOptions{noNonce: true}, "nonce"},
		{"rejected", tsaOptions{status: 2}, "status 2: bad request"},
		{"bad signature", tsaOptions{badSignature: true}, "signature"},
		{"other certificate", tsaOptions{otherCertID: true}, "another certificate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := fakeTSA(t, ca, c.opt, gen)
			_, err := NewTSA(srv.URL, srv.Client()).Stamp(context.Background(), digest)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestTSA_HTTPErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			_, _ = w.Write(make([]byte, maxResponse+10))
			return
		}
		http.Error(w, "secret details", http.StatusInternalServerError)
	}))
	defer srv.Close()
	digest := sha256.Sum256([]byte("x"))
	_, err := NewTSA(srv.URL, srv.Client()).Stamp(context.Background(), digest)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("got %v", err)
	}
	if _, err := NewTSA(srv.URL+"/big", nil).Stamp(context.Background(), digest); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("oversized: %v", err)
	}
}

func TestParseGeneralizedTime(t *testing.T) {
	for in, ok := range map[string]bool{
		"20261206101112Z":     true,
		"20261206101112.25Z":  true,
		"20261206101112+0100": false,
		"2026120610Z":         false,
	} {
		if _, err := parseGeneralizedTime(in); (err == nil) != ok {
			t.Errorf("%s: %v", in, err)
		}
	}
}
