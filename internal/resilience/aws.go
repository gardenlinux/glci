package resilience

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go/logging"

	"github.com/gardenlinux/glci/internal/credsprovider"
	"github.com/gardenlinux/glci/internal/env"
	"github.com/gardenlinux/glci/internal/guard"
	"github.com/gardenlinux/glci/internal/module"
)

//nolint:gochecknoinits // Required for automatic registration.
func init() {
	env.Clean("AWS_")
	env.Clean("_X_AMZN_")

	module.RegisterImpl(Category, "AWS", func(b *module.Base) StatePersistor {
		return &aws{
			Base: b,
		}
	})
}

func (*aws) Type() string {
	return "AWS"
}

type aws struct {
	*module.Base

	credsSource credsprovider.CredsSource

	stateCfg awsStateConfig
	key      string

	credentialsProvider awsCredentialsProvider
	credsGen            atomic.Int64
	retrier             guard.Retrier
	uploadRetrier       guard.Retrier
	s3Client            *s3.Client
}

type awsStateConfig struct {
	Config string `mapstructure:"config"`
	Region string `mapstructure:"region"`
	Bucket string `mapstructure:"bucket"`
}

func (p *aws) isConfigured() bool {
	return p.stateCfg.Bucket != "" && p.key != ""
}

type awsCredentials struct {
	AccessKey    string `mapstructure:"access_key"`
	SecretKey    string `mapstructure:"secret_key"`
	SessionToken string `mapstructure:"session_token"`
}

type awsCredentialsProvider struct {
	credentials atomic.Pointer[awsCredentials]
}

func (p *awsCredentialsProvider) Retrieve(context.Context) (awssdk.Credentials, error) {
	creds := p.credentials.Load()
	if creds == nil {
		return awssdk.Credentials{}, errors.New("credentials not set")
	}

	return awssdk.Credentials{
		AccessKeyID:     creds.AccessKey,
		SecretAccessKey: creds.SecretKey,
		SessionToken:    creds.SessionToken,
		Source:          "GL",
	}, nil
}

type awsConnectionErrorRetryable struct{}

func (awsConnectionErrorRetryable) IsErrorRetryable(err error) awssdk.Ternary {
	if guard.IsConnectionError(err) {
		return awssdk.TrueTernary
	}

	return awssdk.UnknownTernary
}

func (p *aws) applyCredentials(ctx context.Context, rawCreds map[string]any) error {
	var creds awsCredentials
	err := parseCredentials(rawCreds, &creds)
	if err != nil {
		return err
	}
	switch {
	case creds.AccessKey == "":
		return errors.New("invalid credentials: missing access key")
	case creds.SecretKey == "":
		return errors.New("invalid credentials: missing secret key")
	case creds.SessionToken == "":
		return errors.New("invalid credentials: missing session token")
	}

	p.credentialsProvider.credentials.Store(&creds)
	p.credsGen.Add(1)

	if p.s3Client != nil {
		return nil
	}

	var awsCfg awssdk.Config
	awsCfg, err = config.LoadDefaultConfig(ctx, config.WithLogger(logging.Nop{}), config.WithRegion(p.stateCfg.Region),
		config.WithDefaultsMode(awssdk.DefaultsModeLegacy), config.WithSharedConfigFiles([]string{}),
		config.WithSharedCredentialsFiles([]string{}), config.WithRetryer(func() awssdk.Retryer {
			return retry.NewStandard(func(o *retry.StandardOptions) {
				o.MaxAttempts = guard.Retries + 1
				o.MaxBackoff = guard.RetryMaxDelay
				o.RateLimiter = ratelimit.None
				o.Retryables = append([]retry.IsErrorRetryable{awsConnectionErrorRetryable{}}, o.Retryables...)
			})
		}), config.WithHTTPClient(awshttp.NewBuildableClient().WithTransportOptions(func(t *http.Transport) {
			t.DialContext = guard.TimeoutDialContext
			t.TLSHandshakeTimeout = guard.Timeout
			t.ResponseHeaderTimeout = guard.Timeout
		})))
	if err != nil {
		return fmt.Errorf("cannot load default config: %w", err)
	}
	awsCfg.Credentials = &p.credentialsProvider

	s3Client := s3.NewFromConfig(awsCfg)

	p.s3Client = s3Client

	return nil
}

func (p *aws) SetID(id string) {
	p.key = "state_" + id + ".json"
}

func (p *aws) Load() ([]byte, error) {
	if !p.isConfigured() {
		return nil, errors.New("config or ID not set")
	}

	reader, err := guard.NewRetryingReader(context.Background(), guard.CountingRetryPolicy{}, awsContentSource{
		retrier:  p.retrier,
		s3Client: p.s3Client,
		bucket:   p.stateCfg.Bucket,
		key:      p.key,
	})
	if err != nil {
		_, ok := errors.AsType[*KeyNotFoundError](err)
		if ok {
			return nil, nil
		}

		return nil, err
	}
	defer func() {
		_ = reader.Close()
	}()

	var rawState []byte
	rawState, err = io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("cannot read object %s from bucket %s: %w", p.key, p.stateCfg.Bucket, err)
	}

	err = reader.Close()
	if err != nil {
		return nil, fmt.Errorf("cannot close object %s from bucket %s: %w", p.key, p.stateCfg.Bucket, err)
	}

	return rawState, nil
}

type awsContentSource struct {
	retrier  guard.Retrier
	s3Client *s3.Client
	bucket   string
	key      string
}

func (s awsContentSource) Open(ctx context.Context, offset int64, identity string) (guard.Content, error) {
	input := &s3.GetObjectInput{
		Bucket: &s.bucket,
		Key:    &s.key,
	}
	if offset > 0 {
		input.Range = new(fmt.Sprintf("bytes=%d-", offset))
	}
	if identity != "" {
		input.IfMatch = &identity
	}
	var output *s3.GetObjectOutput
	err := s.retrier.Do(ctx, "get object", func(ctx context.Context) error {
		var inErr error
		output, inErr = s.s3Client.GetObject(ctx, input)
		if inErr != nil {
			_, ok := errors.AsType[*s3types.NoSuchKey](inErr)
			if ok {
				inErr = &KeyNotFoundError{
					err: inErr,
				}
			}

			return fmt.Errorf("cannot get object %s from bucket %s: %w", s.key, s.bucket, inErr)
		}

		return nil
	})
	if err != nil {
		return guard.Content{}, err
	}
	if output.Body == nil {
		return guard.Content{}, fmt.Errorf("cannot get object %s from bucket %s: missing body", s.key, s.bucket)
	}

	content := guard.Content{
		ReadCloser: output.Body,
		Size:       -1,
		CanResume:  output.AcceptRanges != nil && *output.AcceptRanges == "bytes",
	}
	if output.ETag != nil {
		content.Identity = *output.ETag
	}
	if output.ContentLength != nil {
		content.Size = *output.ContentLength
	}

	return content, nil
}

func (p *aws) Save(rawState []byte) error {
	if !p.isConfigured() {
		return errors.New("config or ID not set")
	}

	return p.uploadRetrier.Do(context.Background(), "put object", func(ctx context.Context) error {
		return p.retrier.Do(ctx, "put object", func(ctx context.Context) error {
			_, inErr := p.s3Client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:          &p.stateCfg.Bucket,
				Key:             &p.key,
				Body:            bytes.NewReader(rawState),
				ContentEncoding: new("utf-8"),
				ContentType:     new("application/json"),
			})
			if inErr != nil {
				return fmt.Errorf("cannot put object %s to bucket %s: %w", p.key, p.stateCfg.Bucket, inErr)
			}

			return nil
		})
	})
}

func (p *aws) Clear() error {
	if !p.isConfigured() {
		return errors.New("config or ID not set")
	}

	return p.retrier.Do(context.Background(), "delete object", func(ctx context.Context) error {
		_, inErr := p.s3Client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &p.stateCfg.Bucket,
			Key:    &p.key,
		})
		if inErr != nil {
			respErr, ok := errors.AsType[*awshttp.ResponseError](inErr)
			if ok && respErr.HTTPStatusCode() == http.StatusNotFound {
				return nil
			}

			return fmt.Errorf("cannot delete object %s from bucket %s: %w", p.key, p.stateCfg.Bucket, inErr)
		}

		return nil
	})
}

func (p *aws) Configure(rawCfg map[string]any) error {
	err := parseConfig(rawCfg, &p.stateCfg)
	if err != nil {
		return err
	}

	switch {
	case p.stateCfg.Config == "":
		return errors.New("missing config")
	case p.stateCfg.Region == "":
		return errors.New("missing region")
	case p.stateCfg.Bucket == "":
		return errors.New("missing bucket")
	}

	p.retrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
		return int(p.credsGen.Load())
	}), guard.DelegatingTimeoutPolicy{})
	p.uploadRetrier = guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{})

	err = module.RegisterTypeRef[credsprovider.CredsSource](p.Base, p, &p.credsSource)
	if err != nil {
		return fmt.Errorf("cannot register credentials: %w", err)
	}

	return nil
}

func (*aws) Configurables() []module.Configurable {
	return nil
}

func (p *aws) Start(ctx context.Context) error {
	err := p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
		Type:   p.Type(),
		Config: p.stateCfg.Config,
		Role:   "state",
	}, p.applyCredentials)
	if err != nil {
		return fmt.Errorf("cannot acquire credentials for config %s: %w", p.stateCfg.Config, err)
	}

	return nil
}

func (p *aws) Stop(ctx context.Context) error {
	if p.stateCfg.Config != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.stateCfg.Config,
			Role:   "state",
		})
	}

	return nil
}
