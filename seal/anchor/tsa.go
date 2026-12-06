package anchor

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 2634 ESSCertID binds the signer certificate by its SHA-1 hash; not used for signatures.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Object identifiers used by RFC 3161, RFC 5652 (CMS) and RFC 5035.
var (
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}

	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningCert   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidAttrSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}

	oidRSA          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidSHA256RSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384RSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512RSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECPublicKey  = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidECDSASHA256  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSASHA384  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSASHA512  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidEd25519      = asn1.ObjectIdentifier{1, 3, 101, 112}
	tagContext0     = casn1.Tag(0).Constructed().ContextSpecific()
	tagContext1     = casn1.Tag(1).Constructed().ContextSpecific()
	tagContext0Prim = casn1.Tag(0).ContextSpecific()
)

// PKIStatus values (RFC 3161 section 2.4.2).
const (
	statusGranted         = 0
	statusGrantedWithMods = 1
)

type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type timeStampReq struct {
	Version        int
	MessageImprint messageImprint
	Nonce          *big.Int `asn1:"optional"`
	CertReq        bool     `asn1:"optional,default:false"`
}

// tstInfo is the part of a token that says what was stamped and when.
type tstInfo struct {
	hashAlg asn1.ObjectIdentifier
	hashed  []byte
	genTime time.Time
	nonce   *big.Int
}

// signedToken is a parsed TimeStampToken: CMS SignedData around a TSTInfo.
type signedToken struct {
	eContent    []byte
	info        tstInfo
	certs       []*x509.Certificate
	digestAlg   asn1.ObjectIdentifier
	sigAlg      asn1.ObjectIdentifier
	signature   []byte
	signedAttrs []byte // re-tagged as a SET, the bytes the TSA signed
	sidIssuer   []byte
	sidSerial   *big.Int
	sidSKI      []byte
	attrType    asn1.ObjectIdentifier
	attrDigest  []byte
	certIDHash  crypto.Hash
	certID      []byte
}

type tsaStamper struct {
	url    string
	client *http.Client
}

// NewTSA returns a Stamper for an RFC 3161 time-stamp authority. Stamp asks
// for SHA-256, sends a fresh nonce and the certificate request flag, and
// accepts the answer only when the status is granted, the nonce and message
// imprint match and the signature verifies with the TSA certificate in the
// token. The certificate chain is checked by VerifyTSA.
func NewTSA(url string, client *http.Client) Stamper {
	return &tsaStamper{url: url, client: client}
}

func (t *tsaStamper) Provider() string { return t.url }

func (t *tsaStamper) Stamp(ctx context.Context, digest [32]byte) (Receipt, error) {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return Receipt{}, err
	}
	nonce := new(big.Int).SetBytes(nonceBytes)
	if nonce.Sign() == 0 {
		nonce.SetInt64(1)
	}
	query, err := asn1.Marshal(timeStampReq{
		Version: 1,
		MessageImprint: messageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue},
			HashedMessage: digest[:],
		},
		Nonce:   nonce,
		CertReq: true,
	})
	if err != nil {
		return Receipt{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, bytes.NewReader(query))
	if err != nil {
		return Receipt{}, err
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply")
	req.Header.Set("User-Agent", userAgent)
	resp, err := do(ctx, t.client, req)
	if err != nil {
		return Receipt{}, fmt.Errorf("anchor: %s: %w", t.url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Receipt{}, statusError(t.url, resp.StatusCode)
	}
	body, err := readCapped(resp.Body)
	if err != nil {
		return Receipt{}, err
	}
	tok, err := parseTSA(body, true)
	if err != nil {
		return Receipt{}, fmt.Errorf("anchor: %s: %w", t.url, err)
	}
	if tok.info.nonce == nil || tok.info.nonce.Cmp(nonce) != 0 {
		return Receipt{}, fmt.Errorf("anchor: %s: nonce does not match the request", t.url)
	}
	if err := checkToken(tok, digest); err != nil {
		return Receipt{}, fmt.Errorf("anchor: %s: %w", t.url, err)
	}
	return Receipt{Provider: t.url, Kind: KindRFC3161, Token: body, Complete: true, StampedAt: tok.info.genTime}, nil
}

// VerifyTSA checks a token from NewTSA: it was granted, it stamps digest
// with SHA-256, the CMS signature and its signed attributes verify, the
// signer certificate is the one the token names, it is for time stamping,
// and it chains to roots as at the stamp time (nil roots means the system
// pool). It returns the stamp time.
//
// Revocation is not checked: that needs the TSA's CRL or OCSP answer from
// the time of stamping, kept alongside the token.
func VerifyTSA(token []byte, digest [32]byte, roots *x509.CertPool) (time.Time, error) {
	t, _, err := VerifyTSASigner(token, digest, roots)
	return t, err
}

// VerifyTSASigner is VerifyTSA that also names who signed the token, from
// its certificate (never from what the bundle calls it): the organisation,
// or the common name when the certificate has none.
func VerifyTSASigner(token []byte, digest [32]byte, roots *x509.CertPool) (time.Time, string, error) {
	tok, err := parseTSA(token, false)
	if err != nil {
		return time.Time{}, "", err
	}
	t, signer, err := verifyTSA(tok, digest, roots)
	if err != nil {
		return time.Time{}, "", err
	}
	name := signer.Subject.CommonName
	if len(signer.Subject.Organization) > 0 {
		name = signer.Subject.Organization[0]
	}
	return t, name, nil
}

func verifyTSA(tok *signedToken, digest [32]byte, roots *x509.CertPool) (time.Time, *x509.Certificate, error) {
	var err error
	if err = checkToken(tok, digest); err != nil {
		return time.Time{}, nil, err
	}
	signer, err := tok.signer()
	if err != nil {
		return time.Time{}, nil, err
	}
	if roots == nil {
		if roots, err = x509.SystemCertPool(); err != nil {
			return time.Time{}, nil, fmt.Errorf("anchor: system roots: %w", err)
		}
	}
	intermediates := x509.NewCertPool()
	for _, c := range tok.certs {
		if c != signer {
			intermediates.AddCert(c)
		}
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   tok.info.genTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return time.Time{}, nil, fmt.Errorf("anchor: TSA certificate: %w", err)
	}
	return tok.info.genTime, signer, nil
}

// checkToken verifies everything that needs no trust anchor.
func checkToken(tok *signedToken, digest [32]byte) error {
	if !tok.info.hashAlg.Equal(oidSHA256) {
		return errors.New("token is not over SHA-256")
	}
	if !bytes.Equal(tok.info.hashed, digest[:]) {
		return errors.New("token stamps a different digest")
	}
	if !tok.attrType.Equal(oidTSTInfo) {
		return errors.New("signed content type is not TSTInfo")
	}
	h, err := hashFor(tok.digestAlg)
	if err != nil {
		return err
	}
	if !bytes.Equal(tok.attrDigest, sum(h, tok.eContent)) {
		return errors.New("signed message digest does not match the token")
	}
	signer, err := tok.signer()
	if err != nil {
		return err
	}
	if tok.certID == nil {
		return errors.New("token has no signing certificate attribute")
	}
	if !bytes.Equal(tok.certID, sum(tok.certIDHash, signer.Raw)) {
		return errors.New("signing certificate attribute names another certificate")
	}
	if !hasEKU(signer, x509.ExtKeyUsageTimeStamping) {
		return errors.New("signer certificate is not for time stamping")
	}
	alg, err := signatureAlgorithm(tok.digestAlg, tok.sigAlg)
	if err != nil {
		return err
	}
	if err := signer.CheckSignature(alg, tok.signedAttrs, tok.signature); err != nil {
		return fmt.Errorf("token signature: %w", err)
	}
	return nil
}

func hasEKU(c *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, u := range c.ExtKeyUsage {
		if u == want {
			return true
		}
	}
	return false
}

func (t *signedToken) signer() (*x509.Certificate, error) {
	for _, c := range t.certs {
		if t.sidSKI != nil {
			if bytes.Equal(c.SubjectKeyId, t.sidSKI) {
				return c, nil
			}
			continue
		}
		if bytes.Equal(c.RawIssuer, t.sidIssuer) && c.SerialNumber.Cmp(t.sidSerial) == 0 {
			return c, nil
		}
	}
	return nil, errors.New("token does not include its signer certificate")
}

func hashFor(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, nil
	case oid.Equal(oidSHA384):
		return crypto.SHA384, nil
	case oid.Equal(oidSHA512):
		return crypto.SHA512, nil
	}
	return 0, fmt.Errorf("unsupported digest algorithm %s", oid)
}

func sum(h crypto.Hash, b []byte) []byte {
	switch h {
	case crypto.SHA1:
		s := sha1.Sum(b) //nolint:gosec // ESSCertID v1 certificate binding, see the import.
		return s[:]
	case crypto.SHA256:
		s := sha256.Sum256(b)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(b)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(b)
		return s[:]
	}
	return nil
}

// signatureAlgorithm maps a SignerInfo's digest and signature algorithms to
// the x509 algorithm that checks the signature over the signed attributes.
func signatureAlgorithm(digest, sig asn1.ObjectIdentifier) (x509.SignatureAlgorithm, error) {
	h, err := hashFor(digest)
	if err != nil {
		return 0, err
	}
	pick := func(a256, a384, a512 x509.SignatureAlgorithm) x509.SignatureAlgorithm {
		switch h {
		case crypto.SHA384:
			return a384
		case crypto.SHA512:
			return a512
		}
		return a256
	}
	switch {
	case sig.Equal(oidRSA):
		return pick(x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA), nil
	case sig.Equal(oidSHA256RSA) && h == crypto.SHA256,
		sig.Equal(oidSHA384RSA) && h == crypto.SHA384,
		sig.Equal(oidSHA512RSA) && h == crypto.SHA512:
		return pick(x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA), nil
	case sig.Equal(oidRSAPSS):
		return pick(x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS), nil
	case sig.Equal(oidECPublicKey):
		return pick(x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512), nil
	case sig.Equal(oidECDSASHA256) && h == crypto.SHA256,
		sig.Equal(oidECDSASHA384) && h == crypto.SHA384,
		sig.Equal(oidECDSASHA512) && h == crypto.SHA512:
		return pick(x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512), nil
	case sig.Equal(oidEd25519):
		return x509.PureEd25519, nil
	}
	return 0, fmt.Errorf("unsupported signature algorithm %s with digest %s", sig, digest)
}

var errMalformed = errors.New("malformed time-stamp token")

// parseTSA accepts a DER TimeStampResp, or (unless responseOnly) a bare
// TimeStampToken. A response must be granted.
func parseTSA(der []byte, responseOnly bool) (*signedToken, error) {
	input := cryptobyte.String(der)
	var outer cryptobyte.String
	if !input.ReadASN1(&outer, casn1.SEQUENCE) || !input.Empty() {
		return nil, errMalformed
	}
	if outer.PeekASN1Tag(casn1.OBJECT_IDENTIFIER) {
		if responseOnly {
			return nil, errors.New("expected a time-stamp response")
		}
		return parseToken(der)
	}
	var statusInfo cryptobyte.String
	var status int64
	if !outer.ReadASN1(&statusInfo, casn1.SEQUENCE) || !statusInfo.ReadASN1Integer(&status) {
		return nil, errMalformed
	}
	if status != statusGranted && status != statusGrantedWithMods {
		return nil, fmt.Errorf("TSA refused the request (status %d%s)", status, statusText(statusInfo))
	}
	var token cryptobyte.String
	if !outer.ReadASN1Element(&token, casn1.SEQUENCE) || !outer.Empty() {
		return nil, errors.New("TSA response has no token")
	}
	return parseToken(token)
}

// statusText returns the TSA's free-text reason, trimmed and printable.
func statusText(s cryptobyte.String) string {
	var texts cryptobyte.String
	if !s.ReadASN1(&texts, casn1.SEQUENCE) {
		return ""
	}
	var parts []string
	for !texts.Empty() {
		var t cryptobyte.String
		if !texts.ReadASN1(&t, casn1.UTF8String) {
			break
		}
		parts = append(parts, string(t))
	}
	text := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.Join(parts, "; "))
	if len(text) > 200 {
		text = text[:200]
	}
	if text == "" {
		return ""
	}
	return ": " + text
}

func parseToken(der []byte) (*signedToken, error) {
	input := cryptobyte.String(der)
	var ci, content, sd cryptobyte.String
	var ct asn1.ObjectIdentifier
	if !input.ReadASN1(&ci, casn1.SEQUENCE) || !ci.ReadASN1ObjectIdentifier(&ct) || !ct.Equal(oidSignedData) ||
		!ci.ReadASN1(&content, tagContext0) || !content.ReadASN1(&sd, casn1.SEQUENCE) {
		return nil, errMalformed
	}
	var version int64
	var digestAlgs, encap, eWrap, eContent cryptobyte.String
	var eType asn1.ObjectIdentifier
	if !sd.ReadASN1Integer(&version) || !sd.ReadASN1(&digestAlgs, casn1.SET) || !sd.ReadASN1(&encap, casn1.SEQUENCE) ||
		!encap.ReadASN1ObjectIdentifier(&eType) || !eType.Equal(oidTSTInfo) ||
		!encap.ReadASN1(&eWrap, tagContext0) || !eWrap.ReadASN1(&eContent, casn1.OCTET_STRING) {
		return nil, errMalformed
	}
	tok := &signedToken{eContent: append([]byte(nil), eContent...)}
	info, err := parseTSTInfo(eContent)
	if err != nil {
		return nil, err
	}
	tok.info = info
	if sd.PeekASN1Tag(tagContext0) {
		var certs cryptobyte.String
		if !sd.ReadASN1(&certs, tagContext0) {
			return nil, errMalformed
		}
		for !certs.Empty() {
			var raw cryptobyte.String
			var tag casn1.Tag
			if !certs.ReadAnyASN1Element(&raw, &tag) {
				return nil, errMalformed
			}
			if tag != casn1.SEQUENCE {
				continue // attribute and other certificate formats are not used for verification
			}
			c, err := x509.ParseCertificate(raw)
			if err != nil {
				return nil, fmt.Errorf("token certificate: %w", err)
			}
			tok.certs = append(tok.certs, c)
		}
	}
	if !sd.SkipOptionalASN1(tagContext1) {
		return nil, errMalformed
	}
	var signerInfos, si cryptobyte.String
	if !sd.ReadASN1(&signerInfos, casn1.SET) || !sd.Empty() || !signerInfos.ReadASN1(&si, casn1.SEQUENCE) || !signerInfos.Empty() {
		return nil, errors.New("token must have exactly one signer")
	}
	if err := tok.parseSignerInfo(si); err != nil {
		return nil, err
	}
	return tok, nil
}

func (t *signedToken) parseSignerInfo(si cryptobyte.String) error {
	var version int64
	if !si.ReadASN1Integer(&version) {
		return errMalformed
	}
	switch {
	case si.PeekASN1Tag(casn1.SEQUENCE):
		var ias cryptobyte.String
		var issuer cryptobyte.String
		serial := new(big.Int)
		if !si.ReadASN1(&ias, casn1.SEQUENCE) || !ias.ReadASN1Element(&issuer, casn1.SEQUENCE) || !ias.ReadASN1Integer(serial) {
			return errMalformed
		}
		t.sidIssuer, t.sidSerial = append([]byte(nil), issuer...), serial
	case si.PeekASN1Tag(tagContext0Prim):
		var ski cryptobyte.String
		if !si.ReadASN1(&ski, tagContext0Prim) {
			return errMalformed
		}
		t.sidSKI = append([]byte(nil), ski...)
	default:
		return errMalformed
	}
	var err error
	if t.digestAlg, err = readAlgorithm(&si); err != nil {
		return err
	}
	var attrsElem cryptobyte.String
	if !si.ReadASN1Element(&attrsElem, tagContext0) {
		return errors.New("token has no signed attributes")
	}
	// The signature covers the attributes encoded as a SET, not as [0].
	t.signedAttrs = append([]byte{0x31}, attrsElem[1:]...)
	if err := t.parseAttributes(attrsElem); err != nil {
		return err
	}
	if t.sigAlg, err = readAlgorithm(&si); err != nil {
		return err
	}
	var sig cryptobyte.String
	if !si.ReadASN1(&sig, casn1.OCTET_STRING) || !si.SkipOptionalASN1(tagContext1) || !si.Empty() {
		return errMalformed
	}
	t.signature = append([]byte(nil), sig...)
	return nil
}

func readAlgorithm(s *cryptobyte.String) (asn1.ObjectIdentifier, error) {
	var alg cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !s.ReadASN1(&alg, casn1.SEQUENCE) || !alg.ReadASN1ObjectIdentifier(&oid) {
		return nil, errMalformed
	}
	return oid, nil
}

func (t *signedToken) parseAttributes(elem cryptobyte.String) error {
	var attrs cryptobyte.String
	if !elem.ReadASN1(&attrs, tagContext0) {
		return errMalformed
	}
	seen := map[string]bool{}
	for !attrs.Empty() {
		var attr, values cryptobyte.String
		var oid asn1.ObjectIdentifier
		if !attrs.ReadASN1(&attr, casn1.SEQUENCE) || !attr.ReadASN1ObjectIdentifier(&oid) || !attr.ReadASN1(&values, casn1.SET) {
			return errMalformed
		}
		if seen[oid.String()] {
			return errors.New("token repeats a signed attribute")
		}
		seen[oid.String()] = true
		switch {
		case oid.Equal(oidAttrContentType):
			if !values.ReadASN1ObjectIdentifier(&t.attrType) || !values.Empty() {
				return errMalformed
			}
		case oid.Equal(oidAttrMessageDigest):
			var d cryptobyte.String
			if !values.ReadASN1(&d, casn1.OCTET_STRING) || !values.Empty() {
				return errMalformed
			}
			t.attrDigest = append([]byte(nil), d...)
		case oid.Equal(oidAttrSigningCert), oid.Equal(oidAttrSigningCertV2):
			if t.certID != nil {
				return errors.New("token has two signing certificate attributes")
			}
			if err := t.parseSigningCertificate(values, oid.Equal(oidAttrSigningCertV2)); err != nil {
				return err
			}
		}
	}
	if t.attrType == nil || t.attrDigest == nil {
		return errors.New("token lacks content type or message digest attributes")
	}
	return nil
}

// parseSigningCertificate reads the first ESSCertID(v2): the hash that
// binds the signature to one certificate.
func (t *signedToken) parseSigningCertificate(values cryptobyte.String, v2 bool) error {
	var sc, ids, id, hash cryptobyte.String
	if !values.ReadASN1(&sc, casn1.SEQUENCE) || !sc.ReadASN1(&ids, casn1.SEQUENCE) || !ids.ReadASN1(&id, casn1.SEQUENCE) {
		return errMalformed
	}
	t.certIDHash = crypto.SHA1
	if v2 {
		t.certIDHash = crypto.SHA256
		if id.PeekASN1Tag(casn1.SEQUENCE) {
			oid, err := readAlgorithm(&id)
			if err != nil {
				return err
			}
			if t.certIDHash, err = hashFor(oid); err != nil {
				return err
			}
		}
	}
	if !id.ReadASN1(&hash, casn1.OCTET_STRING) {
		return errMalformed
	}
	t.certID = append([]byte(nil), hash...)
	return nil
}

func parseTSTInfo(der []byte) (tstInfo, error) {
	var info tstInfo
	input := cryptobyte.String(der)
	var s, mi cryptobyte.String
	var version int64
	var policy asn1.ObjectIdentifier
	if !input.ReadASN1(&s, casn1.SEQUENCE) || !input.Empty() || !s.ReadASN1Integer(&version) || version != 1 ||
		!s.ReadASN1ObjectIdentifier(&policy) || !s.ReadASN1(&mi, casn1.SEQUENCE) {
		return info, errMalformed
	}
	var hashed cryptobyte.String
	var err error
	if info.hashAlg, err = readAlgorithm(&mi); err != nil {
		return info, err
	}
	if !mi.ReadASN1(&hashed, casn1.OCTET_STRING) || !mi.Empty() {
		return info, errMalformed
	}
	info.hashed = append([]byte(nil), hashed...)
	serial := new(big.Int)
	var gen cryptobyte.String
	if !s.ReadASN1Integer(serial) || !s.ReadASN1(&gen, casn1.GeneralizedTime) {
		return info, errMalformed
	}
	if info.genTime, err = parseGeneralizedTime(string(gen)); err != nil {
		return info, err
	}
	if !s.SkipOptionalASN1(casn1.SEQUENCE) { // accuracy
		return info, errMalformed
	}
	if s.PeekASN1Tag(casn1.BOOLEAN) { // ordering
		var ordering bool
		if !s.ReadASN1Boolean(&ordering) {
			return info, errMalformed
		}
	}
	if s.PeekASN1Tag(casn1.INTEGER) {
		info.nonce = new(big.Int)
		if !s.ReadASN1Integer(info.nonce) {
			return info, errMalformed
		}
	}
	if !s.SkipOptionalASN1(tagContext0) || !s.SkipOptionalASN1(tagContext1) || !s.Empty() {
		return info, errMalformed
	}
	return info, nil
}

// parseGeneralizedTime accepts the DER forms TSAs use: whole seconds or a
// fraction, always in UTC ("Z").
func parseGeneralizedTime(s string) (time.Time, error) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, errors.New("token time is not in UTC")
	}
	for _, layout := range []string{"20060102150405Z", "20060102150405.999999999Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("token time is malformed")
}
