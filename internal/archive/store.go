// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 ElcanoTek, Inc.

package archive

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/ElcanoTek/explorer/internal/config"
)

// MaxObjectBytes is the default cap on a full message download
// (EMAIL_MAX_MESSAGE_BYTES). SES accepts at most 40 MB per message; anything
// larger is not mail Explorer can show.
const MaxObjectBytes = 128 << 20

// DefaultMaxAttachmentBytes is the default cap on one decoded attachment
// (EMAIL_MAX_ATTACHMENT_BYTES).
const DefaultMaxAttachmentBytes = 100 << 20

// s3Tuning is how long Explorer waits on S3 and how often it retries. Every
// call is bounded: a connection that never opens, a request S3 never answers
// and a body that stalls all end in an error rather than a stuck goroutine.
type s3Tuning struct {
	// connect bounds the TCP dial and, separately, the TLS handshake.
	connect time.Duration
	// responseHeader bounds the wait for S3's response headers, per attempt.
	responseHeader time.Duration
	// call bounds one LIST or ranged header GET, retries included.
	call time.Duration
	// object bounds one whole-message GET, body and retries included.
	object time.Duration
	// maxAttempts is the first try plus retries (the SDK's standard retryer:
	// throttling, 5xx and connection errors, with jittered backoff).
	maxAttempts int
	// maxBackoff caps the wait between attempts.
	maxBackoff time.Duration
}

var defaultS3Tuning = s3Tuning{
	connect:        5 * time.Second,
	responseHeader: 20 * time.Second,
	call:           45 * time.Second,
	object:         3 * time.Minute,
	maxAttempts:    3,
	maxBackoff:     5 * time.Second,
}

var (
	// ErrInvalidRange is S3's InvalidRange: a ranged read of a zero-byte
	// object (such as SES's AMAZON_SES_SETUP_NOTIFICATION marker).
	ErrInvalidRange = errors.New("invalid range")
	// ErrNotFound means the requested attachment is not in the message.
	ErrNotFound = errors.New("not found")
	// ErrBucketUnset is returned by every call when EMAIL_S3_BUCKET is empty.
	ErrBucketUnset = errors.New("EMAIL_S3_BUCKET is not set — configure it with: explorer env edit && explorer restart")
	// ErrTooLarge is returned for an object over EMAIL_MAX_MESSAGE_BYTES.
	ErrTooLarge = errors.New("message is larger than Explorer will download")
	// ErrAttachmentTooLarge is returned for an attachment over
	// EMAIL_MAX_ATTACHMENT_BYTES.
	ErrAttachmentTooLarge = errors.New("attachment is larger than Explorer will serve")
	// ErrS3Timeout means S3 did not finish one call within Explorer's own
	// bound for it (the caller's deadline had not passed).
	ErrS3Timeout = errors.New("S3 did not answer in time")
	// ErrNoSuchKey is S3's NoSuchKey: the object does not exist.
	ErrNoSuchKey = errors.New("no such key")
)

// ObjectStream is an open S3 object body.
type ObjectStream struct {
	Body        io.ReadCloser
	Size        int64
	ContentType string
}

// Streamer is implemented by stores that can stream an object without
// buffering it (the cached link payloads run to hundreds of megabytes).
type Streamer interface {
	Open(ctx context.Context, key string) (*ObjectStream, error)
}

// Object is one listed archive object.
type Object struct {
	ETag         string
	Key          string
	LastModified time.Time
	Size         int64
}

// ListPage is one ListObjectsV2 page.
type ListPage struct {
	Objects   []Object
	NextToken string // "" on the last page
}

// Store is the read-only slice of S3 Explorer uses: ListObjectsV2 and
// GetObject, exactly the two calls the documented IAM policy grants.
type Store interface {
	// List returns one page of keys under prefix.
	List(ctx context.Context, prefix, continuationToken string, maxKeys int32) (ListPage, error)
	// Get reads an object: the first maxBytes bytes with a ranged GET when
	// maxBytes > 0, the whole object otherwise. A whole object larger than
	// EMAIL_MAX_MESSAGE_BYTES is ErrTooLarge, decided from its size before
	// the body is read.
	Get(ctx context.Context, key string, maxBytes int64) ([]byte, error)
}

type s3Store struct {
	client    *s3.Client
	bucket    string
	maxObject int64
	tuning    s3Tuning
}

type unsetStore struct{}

func (unsetStore) List(context.Context, string, string, int32) (ListPage, error) {
	return ListPage{}, ErrBucketUnset
}

func (unsetStore) Get(context.Context, string, int64) ([]byte, error) {
	return nil, ErrBucketUnset
}

// NewS3Store builds the S3-backed Store. Static credentials are used only
// when both AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are set; otherwise
// the SDK's default chain applies (instance role, ~/.aws, AWS_PROFILE,
// AWS_ENDPOINT_URL*, …), read from the process environment. With
// EMAIL_S3_BUCKET unset the store is still returned, and every call fails
// with ErrBucketUnset, so the service starts and says what is missing.
//
// The service builds one store and shares it: the client pools its
// connections, and no search creates its own. Timeouts and the retry bound
// are defaultS3Tuning.
func NewS3Store(ctx context.Context, s config.Settings) (Store, error) {
	return newS3Store(ctx, s, defaultS3Tuning)
}

func newS3Store(ctx context.Context, s config.Settings, t s3Tuning) (Store, error) {
	if s.Bucket == "" {
		return unsetStore{}, nil
	}
	// A BuildableClient, so the SDK can still layer AWS_CA_BUNDLE on top.
	httpClient := awshttp.NewBuildableClient().
		WithDialerOptions(func(d *net.Dialer) { d.Timeout = t.connect }).
		WithTransportOptions(func(tr *http.Transport) {
			tr.TLSHandshakeTimeout = t.connect
			tr.ResponseHeaderTimeout = t.responseHeader
		})
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(s.AWSRegion),
		awsconfig.WithHTTPClient(httpClient),
		awsconfig.WithRetryer(func() aws.Retryer {
			return retry.NewStandard(func(o *retry.StandardOptions) {
				o.MaxAttempts = t.maxAttempts
				o.MaxBackoff = t.maxBackoff
			})
		}),
	}
	if s.AWSAccessKeyID != "" && s.AWSSecretAccessKey != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(s.AWSAccessKeyID, s.AWSSecretAccessKey, s.AWSSessionToken)))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.UsePathStyle = s.S3ForcePathStyle
		// Ranged header reads carry no whole-object checksum; validating
		// only when required keeps the SDK from logging that on every row.
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
		o.DisableLogOutputChecksumValidationSkipped = true
	})
	return &s3Store{client: client, bucket: s.Bucket, tuning: t,
		maxObject: int64(cmp.Or(s.MaxMessageBytes, MaxObjectBytes))}, nil
}

// bounded gives one S3 call its own deadline under the caller's context.
// done turns the error of a call that ran into that deadline or into a
// transport timeout (and not the caller's deadline) into ErrS3Timeout, so
// it is never mistaken for the caller's search timing out or being
// cancelled.
func bounded(parent context.Context, d time.Duration) (ctx context.Context, done func(error) error) {
	ctx, cancel := context.WithTimeout(parent, d)
	return ctx, func(err error) error {
		expired := ctx.Err() != nil
		cancel()
		if err != nil && parent.Err() == nil && (expired || errors.Is(err, context.DeadlineExceeded)) {
			// The cause is logged by callers through this text only: the SDK's
			// own error names the bucket, the key and the endpoint.
			return fmt.Errorf("%w (bound %s)", ErrS3Timeout, d)
		}
		return err
	}
}

func (st *s3Store) List(parent context.Context, prefix, token string, maxKeys int32) (page ListPage, err error) {
	ctx, done := bounded(parent, st.tuning.call)
	defer func() { err = done(err) }()
	in := &s3.ListObjectsV2Input{
		Bucket:  aws.String(st.bucket),
		Prefix:  aws.String(prefix),
		MaxKeys: aws.Int32(maxKeys),
	}
	if token != "" {
		in.ContinuationToken = aws.String(token)
	}
	out, err := st.client.ListObjectsV2(ctx, in)
	if err != nil {
		return ListPage{}, err
	}
	page = ListPage{Objects: make([]Object, 0, len(out.Contents))}
	for _, o := range out.Contents {
		obj := Object{ETag: aws.ToString(o.ETag), Key: aws.ToString(o.Key), Size: aws.ToInt64(o.Size)}
		if o.LastModified != nil {
			obj.LastModified = o.LastModified.UTC()
		}
		page.Objects = append(page.Objects, obj)
	}
	if aws.ToBool(out.IsTruncated) {
		page.NextToken = aws.ToString(out.NextContinuationToken)
	}
	return page, nil
}

func (st *s3Store) Get(parent context.Context, key string, maxBytes int64) (data []byte, err error) {
	return st.getListed(parent, Object{Key: key}, maxBytes)
}

func (st *s3Store) getListed(parent context.Context, obj Object, maxBytes int64) (data []byte, err error) {
	in := &s3.GetObjectInput{Bucket: aws.String(st.bucket), Key: aws.String(obj.Key)}
	if obj.ETag != "" {
		in.IfMatch = aws.String(obj.ETag)
	}
	limit, timeout := st.maxObject, st.tuning.object
	if maxBytes > 0 {
		in.Range = aws.String(fmt.Sprintf("bytes=0-%d", maxBytes-1))
		limit, timeout = maxBytes, st.tuning.call
	}
	ctx, done := bounded(parent, timeout)
	defer func() { err = done(err) }()
	out, err := st.client.GetObject(ctx, in)
	if err != nil {
		return nil, mapGetError(err)
	}
	defer out.Body.Close()
	if maxBytes <= 0 && aws.ToInt64(out.ContentLength) > limit {
		// Refused from the size S3 reports, before any of the body is read.
		// The LimitReader below still guards a response without a length.
		return nil, ErrTooLarge
	}
	data, err = io.ReadAll(io.LimitReader(out.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		if maxBytes > 0 {
			return data[:limit], nil
		}
		return nil, ErrTooLarge
	}
	return data, nil
}

func mapGetError(err error) error {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "InvalidRange":
			return ErrInvalidRange
		case "NoSuchKey":
			return ErrNoSuchKey
		}
	}
	return err
}

// Open streams a whole object. The link cache's payloads run to hundreds of
// megabytes and are copied straight to the client, never held in memory, so
// the message size limit does not apply; the wait for S3 to start answering
// is bounded, and the transfer by the caller's context.
func (st *s3Store) Open(ctx context.Context, key string) (*ObjectStream, error) {
	out, err := st.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(st.bucket), Key: aws.String(key)})
	if err != nil {
		if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w (waiting for response headers)", ErrS3Timeout)
		}
		return nil, mapGetError(err)
	}
	return &ObjectStream{Body: out.Body, Size: aws.ToInt64(out.ContentLength), ContentType: aws.ToString(out.ContentType)}, nil
}
