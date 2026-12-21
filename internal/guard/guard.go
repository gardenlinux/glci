package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gardenlinux/glci/internal/log"
)

const (
	// Retries is the number of times every operation is retried after its initial attempt before failing.
	Retries = 7

	// RetryBaseDelay is the initial backoff delay before the first retry.
	RetryBaseDelay = time.Second

	// RetryMaxDelay is the maximum backoff delay between retries.
	RetryMaxDelay = time.Second * 49

	// Timeout is the maximum time a single operation may take before it is considered hung.
	Timeout = time.Second * 49

	retryJitter = time.Second * 3

	keepAlive = time.Second * 30

	generationalRetries = 2
)

//nolint:gochecknoglobals // Cached CRC table for content integrity checks.
var crcTable = crc32.MakeTable(crc32.Castagnoli)

// RetryPolicy decides how failed operations are retried.
type RetryPolicy interface {
	Begin() RetryDecider
}

// RetryDecider decides whether to retry a failed operation and if yes how long to pause first.
type RetryDecider interface {
	NextRetry(err error) (time.Duration, bool)
}

// TimeoutPolicy decides how long an operation may run before it is considered hung.
type TimeoutPolicy interface {
	Timeout() time.Duration
}

// Retrier retries failed operations under a fixed RetryPolicy, bounding each operation under a fixed TimeoutPolicy.
type Retrier struct {
	retryPolicy   RetryPolicy
	timeoutPolicy TimeoutPolicy
}

// NewRetrier creates a Retrier using the given retry and timeout policies.
func NewRetrier(retryPolicy RetryPolicy, timeoutPolicy TimeoutPolicy) Retrier {
	return Retrier{
		retryPolicy:   retryPolicy,
		timeoutPolicy: timeoutPolicy,
	}
}

// Do runs an operation until it succeeds or the Retrier's policy gives up.
func (r Retrier) Do(ctx context.Context, run func(context.Context) error) error {
	decider := r.retryPolicy.Begin()

	var retry int
	for {
		err := r.run(ctx, run)
		if err == nil {
			return nil
		}

		proceed, ctxErr := decideAndWait(ctx, decider, err, "Operation", "attempt", retry+1)
		if ctxErr != nil {
			return fmt.Errorf("cannot retry: %w", ctxErr)
		}
		if !proceed {
			return err
		}

		retry++
	}
}

func (r Retrier) run(ctx context.Context, run func(context.Context) error) error {
	timeout := r.timeoutPolicy.Timeout()

	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	return run(ctx)
}

// CountingRetryPolicy retries a fixed number of times with an exponentially growing pause and a constant decorrelation jitter.
type CountingRetryPolicy struct{}

// Begin starts a bounded sequence of exponentially backed off retries.
func (CountingRetryPolicy) Begin() RetryDecider {
	return &countingRetryDecider{}
}

type countingRetryDecider struct {
	retry int
}

// NextRetry returns an exponentially growing pause with a constant decorrelation jitter until the retry budget is exhausted.
func (d *countingRetryDecider) NextRetry(error) (time.Duration, bool) {
	d.retry++

	return countingBackoff(d.retry)
}

// ConnectionRetryPolicy restricts a wrapped policy to failures from before a request reached the server.
type ConnectionRetryPolicy struct {
	policy RetryPolicy
}

// NewConnectionRetryPolicy creates a ConnectionRetryPolicy wrapping the given policy.
func NewConnectionRetryPolicy(policy RetryPolicy) ConnectionRetryPolicy {
	return ConnectionRetryPolicy{
		policy: policy,
	}
}

// Begin starts a sequence that retries connection failures and declines every other error.
func (p ConnectionRetryPolicy) Begin() RetryDecider {
	return &connectionRetryDecider{
		decider: p.policy.Begin(),
	}
}

type connectionRetryDecider struct {
	decider RetryDecider
}

// NextRetry declines unless the error is a connection failure, then delegates to the wrapped decider.
func (d *connectionRetryDecider) NextRetry(err error) (time.Duration, bool) {
	if !IsConnectionError(err) {
		return 0, false
	}

	return d.decider.NextRetry(err)
}

// IsConnectionError reports whether err occurred while establishing the connection, before any request reached the server.
func IsConnectionError(err error) bool {
	if err == nil {
		return false
	}

	_, ok := errors.AsType[*net.DNSError](err)
	if ok {
		return true
	}

	var opErr *net.OpError
	opErr, ok = errors.AsType[*net.OpError](err)
	if ok && opErr.Op == "dial" {
		return true
	}

	if strings.HasSuffix(err.Error(), "net/http: TLS handshake timeout") {
		return true
	}

	return false
}

// DelegatingRetryPolicy never retries because the underlying function performs its own retries.
type DelegatingRetryPolicy struct{}

// Begin starts a sequence that never retries because retries are delegated.
func (DelegatingRetryPolicy) Begin() RetryDecider {
	return DelegatingRetryPolicy{}
}

// NextRetry always declines because retries are delegated.
func (DelegatingRetryPolicy) NextRetry(error) (time.Duration, bool) {
	return 0, false
}

// GenerationalRetryPolicy retries a failed operation once per generation advance.
type GenerationalRetryPolicy struct {
	generation func() int
}

// NewGenerationalRetryPolicy creates a GenerationalRetryPolicy that observes generation through the given accessor.
func NewGenerationalRetryPolicy(generation func() int) GenerationalRetryPolicy {
	return GenerationalRetryPolicy{
		generation: generation,
	}
}

// Begin snapshots the current generation and starts a sequence of retries gated on it advancing.
func (p GenerationalRetryPolicy) Begin() RetryDecider {
	return &generationalRetryDecider{
		generation: p.generation,
		currentGen: p.generation(),
	}
}

type generationalRetryDecider struct {
	generation func() int
	currentGen int
	retry      int
}

// NextRetry retries immediately if the generation has advanced since the last attempt, otherwise declines.
func (d *generationalRetryDecider) NextRetry(error) (time.Duration, bool) {
	gen := d.generation()
	if gen == d.currentGen {
		return 0, false
	}

	d.currentGen = gen

	d.retry++
	if d.retry > generationalRetries {
		return 0, false
	}

	return RetryBaseDelay, true
}

// ConflictError is a failure caused by an operation observeing a state different from the one it expected.
type ConflictError struct{}

func (*ConflictError) Error() string {
	return "conflicting concurrent modification"
}

// ConflictAwarePolicy retries a ConflictError immediately and delegates every other failure to a wrapped policy.
type ConflictAwarePolicy struct {
	policy RetryPolicy
}

// NewConflictAwarePolicy creates a ConflictAwarePolicy that that retries conflicts and delegates other failures to the wrapped policy.
func NewConflictAwarePolicy(policy RetryPolicy) ConflictAwarePolicy {
	return ConflictAwarePolicy{
		policy: policy,
	}
}

// Begin starts a sequence that retries conflicts immediately and delegates other failures to the wrapped policy.
func (p ConflictAwarePolicy) Begin() RetryDecider {
	return &conflictAwareDecider{
		decider: p.policy.Begin(),
	}
}

type conflictAwareDecider struct {
	decider RetryDecider
}

// NextRetry retries immediately on a ConflictError and delegates the decision to the wrapped policy otherwise.
func (d *conflictAwareDecider) NextRetry(err error) (time.Duration, bool) {
	_, ok := errors.AsType[*ConflictError](err)
	if ok {
		return RetryBaseDelay, true
	}

	return d.decider.NextRetry(err)
}

// NewRetryTransport returns an HTTP transport that retries requests that fail before reaching the server, keeping a seekable body open.
func NewRetryTransport() (http.RoundTripper, error) {
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("unexpected default transport type")
	}

	transport = transport.Clone()
	transport.DialContext = TimeoutDialContext
	transport.TLSHandshakeTimeout = Timeout
	transport.ResponseHeaderTimeout = Timeout

	return newRetryRoundTripper(transport), nil
}

func newRetryRoundTripper(roundTripper http.RoundTripper) http.RoundTripper {
	return &retryTransport{
		roundTripper: NewRewindableBodyRoundTripper(roundTripper),
		policy:       NewConnectionRetryPolicy(CountingRetryPolicy{}),
	}
}

type retryTransport struct {
	roundTripper http.RoundTripper
	policy       RetryPolicy
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	decider := t.policy.Begin()

	var retry int
	for {
		resp, err := t.roundTripper.RoundTrip(req)
		if err == nil {
			return resp, nil
		}

		if req.Body != nil && req.GetBody == nil {
			return nil, err
		}

		proceed, ctxErr := decideAndWait(ctx, decider, err, "Request", "method", req.Method, "host", req.URL.Host, "attempt", retry+1)
		if ctxErr != nil {
			return nil, fmt.Errorf("cannot retry request: %w", ctxErr)
		}
		if !proceed {
			return nil, err
		}

		retry++

		if req.Body != nil {
			body, bodyErr := req.GetBody()
			if bodyErr != nil {
				return nil, errors.Join(err, fmt.Errorf("cannot retry: cannot reset request body: %w", bodyErr))
			}
			req.Body = body
		}
	}
}

// NewRewindableBodyRoundTripper can rewind a seekable request body and does not close it.
func NewRewindableBodyRoundTripper(roundTripper http.RoundTripper) http.RoundTripper {
	return &rewindableBodyTransport{
		roundTripper: roundTripper,
	}
}

type rewindableBodyTransport struct {
	roundTripper http.RoundTripper
}

type readSeekNopCloser struct {
	io.ReadSeeker
}

func (readSeekNopCloser) Close() error {
	return nil
}

func (t *rewindableBodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && req.GetBody == nil {
		rs, ok := req.Body.(io.ReadSeeker)
		if ok {
			start, err := rs.Seek(0, io.SeekCurrent)
			if err != nil {
				return nil, fmt.Errorf("cannot reset request body: %w", err)
			}

			req.Body = readSeekNopCloser{
				ReadSeeker: rs,
			}
			req.GetBody = func() (io.ReadCloser, error) {
				_, inErr := rs.Seek(start, io.SeekStart)
				if inErr != nil {
					return nil, fmt.Errorf("cannot reset request body: %w", inErr)
				}

				return readSeekNopCloser{
					ReadSeeker: rs,
				}, nil
			}
		}
	}

	return t.roundTripper.RoundTrip(req)
}

type transientError struct {
	err error
}

// NewTransientError returns a transient error wrapping err so that a TransientRetryPolicy retries it.
func NewTransientError(err error) error {
	if err == nil {
		err = errors.New("transient failure")
	}

	return &transientError{
		err: err,
	}
}

func (e *transientError) Error() string {
	return e.err.Error()
}

func (e *transientError) Unwrap() error {
	return e.err
}

// TransientRetryPolicy retries an operation that failed transiently and declines every other failure.
type TransientRetryPolicy struct{}

// Begin starts a bounded sequence of exponentially backed off retries of transient failures.
func (TransientRetryPolicy) Begin() RetryDecider {
	return &transientRetryDecider{}
}

type transientRetryDecider struct {
	retry int
}

// NextRetry returns an exponentially growing pause until the budget is exhausted on a transient failure and declines otherwise.
func (d *transientRetryDecider) NextRetry(err error) (time.Duration, bool) {
	_, ok := errors.AsType[*transientError](err)
	if !ok {
		return RetryBaseDelay, false
	}

	d.retry++

	return countingBackoff(d.retry)
}

func countingBackoff(retry int) (time.Duration, bool) {
	if retry > Retries {
		return 0, false
	}

	backoff := min(RetryBaseDelay<<(retry-1), RetryMaxDelay)

	//nolint:gosec // Jitter is decorrelation noise and is not security-sensitive, predictability is harmless.
	return max(backoff+rand.N(retryJitter*2+1)-retryJitter, RetryBaseDelay), true
}

// DelegatingTimeoutPolicy never bounds an operation because the underlying function enforces its own timeouts.
type DelegatingTimeoutPolicy struct{}

// Timeout returns no timeout because timeouts are delegated.
func (DelegatingTimeoutPolicy) Timeout() time.Duration {
	return 0
}

// BoundedTimeoutPolicy bounds every operation by Timeout.
type BoundedTimeoutPolicy struct{}

// Timeout bounds an operation by Timeout.
func (BoundedTimeoutPolicy) Timeout() time.Duration {
	return Timeout
}

// CustomTimeoutPolicy bounds every operation by a given fixed timeout.
type CustomTimeoutPolicy struct {
	timeout time.Duration
}

// NewCustomTimeoutPolicy creates a CustomTimeoutPolicy that bounds every operation by the given timeout.
func NewCustomTimeoutPolicy(timeout time.Duration) CustomTimeoutPolicy {
	return CustomTimeoutPolicy{
		timeout: timeout,
	}
}

// Timeout bounds an operation by the given timeout.
func (p CustomTimeoutPolicy) Timeout() time.Duration {
	return p.timeout
}

// TimeoutDialContext dials within Timeout and returns a connection whose reads and writes fail after Timeout without progress.
func TimeoutDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout:   Timeout,
		KeepAlive: keepAlive,
	}

	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	return &timeoutConn{
		Conn:    conn,
		timeout: Timeout,
	}, nil
}

type timeoutConn struct {
	net.Conn

	timeout time.Duration
}

func (c *timeoutConn) Read(p []byte) (int, error) {
	err := c.SetDeadline(time.Now().Add(c.timeout))
	if err != nil {
		return 0, fmt.Errorf("cannot set deadline: %w", err)
	}

	return c.Conn.Read(p)
}

func (c *timeoutConn) Write(p []byte) (int, error) {
	err := c.SetDeadline(time.Now().Add(c.timeout))
	if err != nil {
		return 0, fmt.Errorf("cannot set deadline: %w", err)
	}

	return c.Conn.Write(p)
}

// ContentSource is a source that Content can be opened from.
type ContentSource interface {
	Open(ctx context.Context, offset int64, identity string) (Content, error)
}

// Content is readable content that can be reopened.
type Content struct {
	io.ReadCloser

	Identity  string
	Size      int64
	CanResume bool
}

// NotRangeableError is returned by NewRangeSource when the content cannot be read in independent ranges.
type NotRangeableError struct{}

func (*NotRangeableError) Error() string {
	return "ranged reads not supported"
}

// RangeSource hands out independent seekable readers over arbitrary ranges of a fixed-size content.
type RangeSource interface {
	OpenRange(ctx context.Context, offset, length int64) (io.ReadSeekCloser, error)
	Size() int64
	DiscardStart() error
	Close() error
}

// NewRetryingReader opens Content from a source and returns a self-healing seekable reader over it.
func NewRetryingReader(ctx context.Context, policy RetryPolicy, source ContentSource) (io.ReadSeekCloser, error) {
	r := &retryingReader{
		policy: policy,
		source: source,
		ctx:    ctx,
	}

	err := r.open(0)
	if err != nil {
		return nil, err
	}

	return r, nil
}

type retryingReader struct {
	policy RetryPolicy
	source ContentSource
	ctx    context.Context //nolint:containedctx // Read carries no context, so reopens reuse the one from NewRetryingReader.

	content        Content
	offset         int64
	readErr        error
	opened         bool
	prefixChecksum hash.Hash32
}

type prefixChangedError struct{}

func (*prefixChangedError) Error() string {
	return "content changed under read"
}

func (r *retryingReader) Read(p []byte) (int, error) {
	if r.content.ReadCloser == nil {
		return 0, errors.New("cannot read from closed content")
	}

	decider := r.policy.Begin()

	var retry int
	for {
		if r.readErr != nil {
			_, ok := errors.AsType[*prefixChangedError](r.readErr)
			if r.content.Identity == "" || ok {
				return 0, fmt.Errorf("cannot read content: %w", r.readErr)
			}

			proceed, ctxErr := decideAndWait(r.ctx, decider, r.readErr, "Content read", "offset", r.offset, "attempt", retry+1)
			if ctxErr != nil {
				return 0, fmt.Errorf("cannot retry read: %w", ctxErr)
			}
			if !proceed {
				return 0, fmt.Errorf("cannot read content: %w", r.readErr)
			}

			retry++

			r.readErr = r.open(r.offset)
			if r.readErr != nil {
				continue
			}
		}

		n, err := r.read(p)
		r.offset += int64(n)
		if n > 0 && !r.content.CanResume {
			_, _ = r.prefixChecksum.Write(p[:n])
		}
		if err == nil || errors.Is(err, io.EOF) {
			return n, err
		}

		r.readErr = err
		if n > 0 {
			return n, nil
		}
	}
}

func (r *retryingReader) read(p []byte) (int, error) {
	reader := r.content.ReadCloser
	timer := time.AfterFunc(Timeout, func() {
		_ = reader.Close()
	})

	n, err := r.content.Read(p)

	if !timer.Stop() {
		r.content.ReadCloser = nil

		return 0, errors.New("timed out")
	}

	return n, err
}

type eofReadCloser struct{}

func (eofReadCloser) Read([]byte) (int, error) {
	return 0, io.EOF
}

func (eofReadCloser) Close() error {
	return nil
}

func (r *retryingReader) Seek(offset int64, whence int) (int64, error) {
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset

	case io.SeekCurrent:
		target = r.offset + offset

	case io.SeekEnd:
		if r.content.Size < 0 {
			return 0, errors.New("cannot seek from the end of content of unknown size")
		}
		target = r.content.Size + offset

	default:
		return 0, errors.New("invalid whence")
	}
	if target < 0 {
		return 0, fmt.Errorf("cannot seek to negative position %d", target)
	}

	if target == r.offset {
		return r.offset, nil
	}

	if r.content.Identity == "" {
		return 0, errors.New("cannot seek this content")
	}

	if r.content.Size >= 0 && target >= r.content.Size {
		if r.content.ReadCloser != nil {
			_ = r.content.Close()
		}
		r.content.ReadCloser = eofReadCloser{}
		r.offset = target
		r.readErr = nil

		return target, nil
	}

	err := r.open(target)
	if err != nil {
		return 0, err
	}
	r.readErr = nil

	return target, nil
}

func (r *retryingReader) open(offset int64) error {
	if r.content.ReadCloser != nil {
		_ = r.content.Close()
		r.content.ReadCloser = nil
	}

	var sourceOffset int64
	if r.content.CanResume {
		sourceOffset = offset
	}
	content, err := r.source.Open(r.ctx, sourceOffset, r.content.Identity)
	if err != nil {
		return fmt.Errorf("cannot open content: %w", err)
	}

	if !r.opened {
		r.opened = true
		r.content = content
	}
	r.content.ReadCloser = content.ReadCloser

	if !r.content.CanResume {
		if offset == 0 {
			r.prefixChecksum = crc32.New(crcTable)
		} else {
			rereadChecksum := crc32.New(crcTable)
			_, err = io.CopyN(rereadChecksum, r.content, offset)
			if err != nil {
				return fmt.Errorf("cannot read content: %w", err)
			}

			if offset == r.offset && rereadChecksum.Sum32() != r.prefixChecksum.Sum32() {
				return &prefixChangedError{}
			}

			r.prefixChecksum = rereadChecksum
		}
	}
	r.offset = offset

	return nil
}

func (r *retryingReader) Close() error {
	if r.content.ReadCloser == nil {
		return nil
	}

	err := r.content.Close()
	r.content.ReadCloser = nil
	if err != nil {
		return err
	}

	return nil
}

func (r *retryingReader) Size() int64 {
	return r.content.Size
}

func decideAndWait(ctx context.Context, decider RetryDecider, err error, operation string, keysAndValues ...any) (bool, error) {
	if ctx.Err() != nil {
		return false, nil //nolint:nilerr // Context state check, not an error to propagate.
	}

	pause, shouldRetry := decider.NextRetry(err)
	if !shouldRetry {
		return false, nil
	}

	log.Debug(ctx, operation+" failed, will retry", append(keysAndValues, "error", err)...)

	timer := time.NewTimer(pause)
	select {
	case <-ctx.Done():
		return false, ctx.Err()

	case <-timer.C:
	}

	return true, nil
}

// NewRangeSource converts a reader into a RangeSource if it supports independent ranged reads, taking ownership of it.
func NewRangeSource(r io.Reader) (RangeSource, error) {
	reader, ok := r.(*retryingReader)
	if !ok || !reader.content.CanResume || reader.content.Identity == "" {
		return nil, &NotRangeableError{}
	}

	startReader := reader.content.ReadCloser
	reader.content.ReadCloser = nil

	return &rangeSource{
		policy:      reader.policy,
		source:      reader.source,
		identity:    reader.content.Identity,
		size:        reader.content.Size,
		startReader: startReader,
	}, nil
}

type rangeSource struct {
	policy   RetryPolicy
	source   ContentSource
	identity string
	size     int64

	startReaderMtx sync.Mutex
	startReader    io.ReadCloser
}

func (s *rangeSource) OpenRange(ctx context.Context, offset, length int64) (io.ReadSeekCloser, error) {
	var startReader io.ReadCloser
	if offset == 0 {
		func() {
			s.startReaderMtx.Lock()
			defer s.startReaderMtx.Unlock()

			startReader = s.startReader
			s.startReader = nil
		}()
	}

	reader := &retryingReader{
		policy: s.policy,
		source: s.source,
		ctx:    ctx,
		content: Content{
			Identity:  s.identity,
			Size:      s.size,
			CanResume: true,
		},
		opened: true,
	}
	if startReader != nil {
		reader.content.ReadCloser = startReader
	} else {
		err := reader.open(offset)
		if err != nil {
			return nil, err
		}
	}

	return &boundedReader{
		reader: reader,
		base:   offset,
		length: length,
	}, nil
}

func (s *rangeSource) Size() int64 {
	return s.size
}

func (s *rangeSource) DiscardStart() error {
	return s.closeStartReader()
}

func (s *rangeSource) Close() error {
	return s.closeStartReader()
}

func (s *rangeSource) closeStartReader() error {
	s.startReaderMtx.Lock()
	defer s.startReaderMtx.Unlock()

	if s.startReader == nil {
		return nil
	}

	err := s.startReader.Close()
	s.startReader = nil
	return err
}

type boundedReader struct {
	reader io.ReadSeekCloser
	base   int64
	length int64

	offset int64
}

func (r *boundedReader) Read(p []byte) (int, error) {
	if r.offset >= r.length {
		return 0, io.EOF
	}

	numUnreadBytes := r.length - r.offset
	if int64(len(p)) > numUnreadBytes {
		p = p[:numUnreadBytes]
	}

	n, err := r.reader.Read(p)
	r.offset += int64(n)

	return n, err
}

func (r *boundedReader) Seek(offset int64, whence int) (int64, error) {
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset

	case io.SeekCurrent:
		target = r.offset + offset

	case io.SeekEnd:
		target = r.length + offset

	default:
		return 0, errors.New("invalid whence")
	}
	if target < 0 {
		return 0, fmt.Errorf("cannot seek to negative position %d", target)
	}
	if target > r.length {
		return 0, fmt.Errorf("cannot seek past length %d", r.length)
	}

	_, err := r.reader.Seek(r.base+target, io.SeekStart)
	if err != nil {
		return 0, err
	}

	r.offset = target

	return target, nil
}

func (r *boundedReader) Close() error {
	return r.reader.Close()
}

// NewBufferRangeSource returns a RangeSource that serves ranges from an in-memory buffer.
func NewBufferRangeSource(data []byte) RangeSource {
	return &bufferRangeSource{
		data: data,
	}
}

type bufferRangeSource struct {
	data []byte
}

func (s *bufferRangeSource) OpenRange(_ context.Context, offset, length int64) (io.ReadSeekCloser, error) {
	return nopReadSeekCloser{
		ReadSeeker: io.NewSectionReader(bytes.NewReader(s.data), offset, length),
	}, nil
}

func (s *bufferRangeSource) Size() int64 {
	return int64(len(s.data))
}

func (*bufferRangeSource) DiscardStart() error {
	return nil
}

func (*bufferRangeSource) Close() error {
	return nil
}

type nopReadSeekCloser struct {
	io.ReadSeeker
}

func (nopReadSeekCloser) Close() error {
	return nil
}
