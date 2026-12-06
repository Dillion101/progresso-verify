// Package anchor timestamps a record-seal checkpoint with witnesses outside
// Progresso's control, and keeps the evidence where nobody can delete it.
//
// Two kinds of witness are supported:
//
//   - RFC 3161 time-stamp authorities (Sectigo, DigiCert): a signed token
//     saying "this digest existed at this time", checkable with the TSA's
//     certificate chain.
//   - OpenTimestamps calendars: a proof that the digest was committed into a
//     Bitcoin block. A new proof is pending; a few hours later UpgradeOTS
//     fetches the path to the block and the proof becomes self-contained.
//
// Publisher writes the checkpoint and its receipts to write-once storage
// (S3 Object Lock in compliance mode), so not even the account owner can
// remove them before their retention date.
//
// The package uses only the standard library, golang.org/x/crypto/cryptobyte
// and the AWS SDK already used for file storage: no new modules.
package anchor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Receipt kinds.
const (
	KindRFC3161 = "rfc3161"
	KindOTS     = "ots"
)

// Receipt is one witness's evidence for one digest.
type Receipt struct {
	// Provider is the URL of the TSA or OpenTimestamps calendar.
	Provider string
	// Kind is KindRFC3161 or KindOTS.
	Kind string
	// Token is the DER TimeStampResp exactly as the TSA sent it (rfc3161),
	// or a serialized .ots proof file (ots).
	Token []byte
	// Complete is always true for rfc3161. For ots it becomes true once the
	// proof reaches a Bitcoin block attestation.
	Complete bool
	// StampedAt is the TSA's genTime (rfc3161), or the time the digest was
	// submitted (ots).
	StampedAt time.Time
}

// Stamper submits a digest to one witness.
type Stamper interface {
	Stamp(ctx context.Context, digest [32]byte) (Receipt, error)
	Provider() string
}

const (
	// requestTimeout bounds every call to a witness or to storage.
	requestTimeout = 15 * time.Second
	// maxResponse caps what is read from a witness.
	maxResponse = 1 << 20
	userAgent   = "progresso-seal/1"
)

// defaultClient is used when a caller passes a nil *http.Client.
func defaultClient(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: requestTimeout}
}

// readCapped reads at most maxResponse bytes and fails when there is more.
func readCapped(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponse {
		return nil, errors.New("anchor: response larger than 1 MiB")
	}
	return body, nil
}

// do sends req with a deadline even when the client has none.
func do(ctx context.Context, client *http.Client, req *http.Request) (*http.Response, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, requestTimeout)
		// The body is read by the caller before returning, inside this
		// deadline; cancel when the response body is closed.
		resp, err := defaultClient(client).Do(req.WithContext(ctx))
		if err != nil {
			cancel()
			return nil, err
		}
		resp.Body = cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
		return resp, nil
	}
	return defaultClient(client).Do(req)
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// statusError reports an unexpected HTTP status without echoing the body.
func statusError(provider string, code int) error {
	return fmt.Errorf("anchor: %s answered HTTP %d", provider, code)
}
