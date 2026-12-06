// Package anchortest makes witness receipts for tests: RFC 3161 tokens from
// a throwaway time-stamp authority with a chosen organisation and time, and
// OpenTimestamps proofs that claim a Bitcoin block. Nothing here is trusted
// outside tests.
package anchortest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidSHA256            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidECDSASHA256       = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	tagContext0          = casn1.Tag(0).Constructed().ContextSpecific()
)

// TSA is a throwaway time-stamp authority: its own root and a signing
// certificate naming Organisation, valid from 2000 to 2100.
type TSA struct {
	Organisation string
	root         *x509.Certificate
	cert         *x509.Certificate
	key          *ecdsa.PrivateKey
}

// NewTSA makes a time-stamp authority for organisation.
func NewTSA(organisation string) (*TSA, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	from, until := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: organisation + " Root", Organization: []string{organisation}},
		NotBefore: from, NotAfter: until, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: organisation + " TSA", Organization: []string{organisation}},
		NotBefore: from, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}, SubjectKeyId: []byte{1, 2, 3, 4},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &TSA{Organisation: organisation, root: root, cert: cert, key: key}, nil
}

// Root is the authority's root certificate.
func (a *TSA) Root() *x509.Certificate { return a.root }

// Pool returns a pool holding the roots of every authority given.
func Pool(tsas ...*TSA) *x509.CertPool {
	p := x509.NewCertPool()
	for _, a := range tsas {
		p.AddCert(a.root)
	}
	return p
}

// Token is a granted DER TimeStampResp stamping digest at gen.
func (a *TSA) Token(digest [32]byte, gen time.Time) []byte {
	tst := cryptobyte.NewBuilder(nil)
	tst.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(1)
		b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 3, 4, 5})
		b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidSHA256); b.AddASN1NULL() })
			b.AddASN1OctetString(digest[:])
		})
		b.AddASN1BigInt(big.NewInt(42))
		b.AddASN1(casn1.GeneralizedTime, func(b *cryptobyte.Builder) { b.AddBytes([]byte(gen.UTC().Format("20060102150405Z"))) })
	})
	tstDER := tst.BytesOrPanic()
	msgDigest := sha256.Sum256(tstDER)
	certHash := sha256.Sum256(a.cert.Raw)
	attrs := cryptobyte.NewBuilder(nil)
	attrs.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidAttrContentType)
		b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidTSTInfo) })
	})
	attrs.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidAttrMessageDigest)
		b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) { b.AddASN1OctetString(msgDigest[:]) })
	})
	attrs.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidAttrSigningCertV2)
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
	h := sha256.Sum256(setB.BytesOrPanic())
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, h[:])
	if err != nil {
		panic(err)
	}
	resp := cryptobyte.NewBuilder(nil)
	resp.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1Int64(0) })
		b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oidSignedData)
			b.AddASN1(tagContext0, func(b *cryptobyte.Builder) {
				b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1Int64(3)
					b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) {
						b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidSHA256) })
					})
					b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1ObjectIdentifier(oidTSTInfo)
						b.AddASN1(tagContext0, func(b *cryptobyte.Builder) { b.AddASN1OctetString(tstDER) })
					})
					b.AddASN1(tagContext0, func(b *cryptobyte.Builder) { b.AddBytes(a.cert.Raw) })
					b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) {
						b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
							b.AddASN1Int64(1)
							b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
								b.AddBytes(a.cert.RawIssuer)
								b.AddASN1BigInt(a.cert.SerialNumber)
							})
							b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidSHA256) })
							b.AddASN1(tagContext0, func(b *cryptobyte.Builder) { b.AddBytes(attrContent) })
							b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(oidECDSASHA256) })
							b.AddASN1OctetString(sig)
						})
					})
				})
			})
		})
	})
	return resp.BytesOrPanic()
}

var (
	otsMagic      = []byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94")
	otsBitcoinTag = []byte{0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01}
)

// OTSBitcoin is an OpenTimestamps proof for digest that claims Bitcoin block
// height: one append operation, then a SHA-256, then the attestation. It
// returns the proof and the Merkle root it commits to, in the byte order
// block explorers display.
func OTSBitcoin(digest [32]byte, height uint64) (proof []byte, displayRoot []byte) {
	nonce := []byte("anchortest")
	out := append([]byte(nil), otsMagic...)
	out = append(out, 0x01, 0x08)
	out = append(out, digest[:]...)
	out = append(out, 0xf0, byte(len(nonce)))
	out = append(out, nonce...)
	out = append(out, 0x08, 0x00)
	out = append(out, otsBitcoinTag...)
	payload := varUint(nil, height)
	out = varUint(out, uint64(len(payload)))
	out = append(out, payload...)
	root := sha256.Sum256(append(append([]byte(nil), digest[:]...), nonce...))
	display := make([]byte, 32)
	for i := range root {
		display[i] = root[31-i]
	}
	return out, display
}

func varUint(out []byte, v uint64) []byte {
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}
