package anchor

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // Content-MD5 is the integrity header S3 Object Lock uploads require; not a security hash.
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// Publisher writes evidence to storage that cannot be changed or deleted
// before retainUntil. An object is written once: a second Put of the same
// key fails with ErrExists. Fetch reads an object back, so a caller that
// meets ErrExists can confirm the stored bytes are the ones it meant to
// write.
type Publisher interface {
	Put(ctx context.Context, key string, body []byte, retainUntil time.Time) error
	Fetch(ctx context.Context, key string) ([]byte, error)
}

// ErrNotFound means Fetch found no object at the key.
var ErrNotFound = errors.New("anchor: object not published")

// maxFetch caps an object read back from storage (a checkpoint's leaf list
// for a very large platform is the biggest).
const maxFetch = 64 << 20

// ErrExists means the key was already published; it is never overwritten.
var ErrExists = errors.New("anchor: object already published")

var keyPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)

func checkPut(key string, retainUntil time.Time, now time.Time) error {
	if len(key) > 512 || !keyPattern.MatchString(key) || strings.Contains(key, "..") {
		return fmt.Errorf("anchor: invalid object key %q", key)
	}
	if !retainUntil.After(now) {
		return errors.New("anchor: retention must end in the future")
	}
	return nil
}

// MemoryObject is what MemoryPublisher keeps for a key.
type MemoryObject struct {
	Body        []byte
	RetainUntil time.Time
}

// MemoryPublisher keeps objects in memory, for development and tests. Like
// the real store it refuses to overwrite.
type MemoryPublisher struct {
	mu      sync.Mutex
	objects map[string]MemoryObject
}

// NewMemoryPublisher returns an empty MemoryPublisher.
func NewMemoryPublisher() *MemoryPublisher {
	return &MemoryPublisher{objects: map[string]MemoryObject{}}
}

// Put stores a copy of body under key unless the key exists.
func (m *MemoryPublisher) Put(_ context.Context, key string, body []byte, retainUntil time.Time) error {
	if err := checkPut(key, retainUntil, time.Now()); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.objects[key]; ok {
		return ErrExists
	}
	m.objects[key] = MemoryObject{Body: append([]byte(nil), body...), RetainUntil: retainUntil.UTC()}
	return nil
}

// Fetch returns a copy of the object's bytes, or ErrNotFound.
func (m *MemoryPublisher) Fetch(_ context.Context, key string) ([]byte, error) {
	o, ok := m.Get(key)
	if !ok {
		return nil, ErrNotFound
	}
	return o.Body, nil
}

// Replace overwrites an object, which the real store never allows: tests
// use it to stand for a tampered bucket.
func (m *MemoryPublisher) Replace(key string, body []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o := m.objects[key]
	o.Body = append([]byte(nil), body...)
	m.objects[key] = o
}

// Get returns a copy of the object at key.
func (m *MemoryPublisher) Get(key string) (MemoryObject, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objects[key]
	if !ok {
		return MemoryObject{}, false
	}
	return MemoryObject{Body: append([]byte(nil), o.Body...), RetainUntil: o.RetainUntil}, true
}

// Keys lists the published keys.
func (m *MemoryPublisher) Keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.objects))
	for k := range m.objects {
		out = append(out, k)
	}
	return out
}

// S3Config names a bucket created with Object Lock enabled (Backblaze B2,
// Wasabi or AWS). Cloudflare R2 bucket locks can be removed through its API
// and are not suitable.
type S3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	AccessKeyID     string
	SecretAccessKey string
	UsePathStyle    bool
}

type s3Publisher struct {
	client *s3.Client
	bucket string
}

// NewS3Publisher returns a Publisher that uploads with Object Lock in
// compliance mode: until retainUntil nobody, the account owner included,
// can delete the object or shorten its retention. Uploads use
// If-None-Match: * so an existing object is never replaced, and carry
// Content-MD5 and SHA-256 checksums.
func NewS3Publisher(cfg S3Config) (Publisher, error) {
	if cfg.Endpoint == "" || cfg.Region == "" || cfg.Bucket == "" || cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, errors.New("anchor: S3 endpoint, region, bucket and credentials are required")
	}
	client := s3.New(s3.Options{
		Region:       cfg.Region,
		BaseEndpoint: aws.String(cfg.Endpoint),
		UsePathStyle: cfg.UsePathStyle,
		Credentials:  credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		HTTPClient:   &http.Client{Timeout: requestTimeout},
		// Checksums are sent as headers computed here, not as streamed
		// trailers, which some S3-compatible stores reject.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	return &s3Publisher{client: client, bucket: cfg.Bucket}, nil
}

func (p *s3Publisher) Put(ctx context.Context, key string, body []byte, retainUntil time.Time) error {
	if err := checkPut(key, retainUntil, time.Now()); err != nil {
		return err
	}
	md := md5.Sum(body) //nolint:gosec // see the import
	sh := sha256.Sum256(body)
	_, err := p.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(p.bucket),
		Key:                       aws.String(key),
		Body:                      bytes.NewReader(body),
		ContentLength:             aws.Int64(int64(len(body))),
		ContentType:               aws.String(contentType(key)),
		ContentMD5:                aws.String(base64.StdEncoding.EncodeToString(md[:])),
		ChecksumSHA256:            aws.String(base64.StdEncoding.EncodeToString(sh[:])),
		ObjectLockMode:            types.ObjectLockModeCompliance,
		ObjectLockRetainUntilDate: aws.Time(retainUntil.UTC()),
		IfNoneMatch:               aws.String("*"),
	})
	if err != nil {
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) && (apiErr.ErrorCode() == "PreconditionFailed" || apiErr.ErrorCode() == "ConditionalRequestConflict") {
			return ErrExists
		}
		return fmt.Errorf("anchor: publish %s: %w", key, err)
	}
	return nil
}

func (p *s3Publisher) Fetch(ctx context.Context, key string) ([]byte, error) {
	if len(key) > 512 || !keyPattern.MatchString(key) || strings.Contains(key, "..") {
		return nil, fmt.Errorf("anchor: invalid object key %q", key)
	}
	out, err := p.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key)})
	if err != nil {
		var nf *types.NoSuchKey
		var apiErr smithy.APIError
		if errors.As(err, &nf) || (errors.As(err, &apiErr) && (apiErr.ErrorCode() == "NoSuchKey" || apiErr.ErrorCode() == "NotFound")) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("anchor: fetch %s: %w", key, err)
	}
	defer func() { _ = out.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(out.Body, maxFetch+1))
	if err != nil {
		return nil, fmt.Errorf("anchor: fetch %s: %w", key, err)
	}
	if len(body) > maxFetch {
		return nil, fmt.Errorf("anchor: fetch %s: larger than %d bytes", key, maxFetch)
	}
	return body, nil
}

func contentType(key string) string {
	switch {
	case strings.HasSuffix(key, ".json"):
		return "application/json"
	case strings.HasSuffix(key, ".tsr"):
		return "application/timestamp-reply"
	case strings.HasSuffix(key, ".txt"), strings.HasSuffix(key, ".note"):
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}
