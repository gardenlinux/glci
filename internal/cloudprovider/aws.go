package cloudprovider

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	signer "github.com/aws/aws-sdk-go-v2/aws/signer/v4" // Package is named v4, and someone at Amazon needs to learn Go.
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/logging"

	"github.com/gardenlinux/glci/internal/concurrency"
	"github.com/gardenlinux/glci/internal/credsprovider"
	"github.com/gardenlinux/glci/internal/env"
	"github.com/gardenlinux/glci/internal/gardenlinux"
	"github.com/gardenlinux/glci/internal/guard"
	"github.com/gardenlinux/glci/internal/log"
	"github.com/gardenlinux/glci/internal/module"
	"github.com/gardenlinux/glci/internal/ocm/access"
	"github.com/gardenlinux/glci/internal/resilience"
)

const (
	multipartThreshold   int64 = 1024 * 1024 * 16
	multipartPartSize    int64 = 1024 * 1024 * 8
	multipartMaxParts          = 10000
	multipartConcurrency       = 5
)

//nolint:gochecknoinits // Required for automatic registration.
func init() {
	env.Clean("AWS_")
	env.Clean("_X_AMZN_")

	module.RegisterImpl(ObjectSourceCategory, "AWS", func(b *module.Base) ObjectSource {
		return &awsSource{
			base: b,
		}
	})

	module.RegisterImpl(PublishingTargetCategory, "AWS", func(b *module.Base) PublishingTarget {
		return &awsTarget{
			base: b,
		}
	})
}

func (*awsSource) Type() string {
	return "AWS"
}

func (*awsTarget) Type() string {
	return "AWS"
}

func (p *awsTarget) Resources() []string {
	resources := make([]string, 0, 2)
	resources = append(resources, "aws:world")
	if p.enableChina {
		resources = append(resources, "aws:china")
	}

	return resources
}

func (*awsTarget) DestinationKeys() []string {
	return []string{"default"}
}

func (p *awsTarget) PrimarySource() ObjectSource {
	return p.source
}

type awsSource struct {
	base *module.Base

	credsSource credsprovider.CredsSource

	srcCfg awsSourceConfig

	credentialsProvider awsCredentialsProvider
	credsGen            atomic.Int64
	retrier             guard.Retrier
	s3Client            *s3.Client
}

type awsTarget struct {
	nonFusableTarget

	base *module.Base

	credsSource credsprovider.CredsSource
	source      ObjectSource
	sourceChina MirrorObjectSource

	pubCfg      awsPublishingConfig
	enableChina bool

	world awsEnvironment
	china awsEnvironment
}

type awsEnvironment struct {
	credentialsProvider awsCredentialsProvider
	credsGen            atomic.Int64

	retrier guard.Retrier

	ec2Client *ec2.Client
	regions   []string
}

type awsSourceConfig struct {
	Config string `mapstructure:"config"`
	Region string `mapstructure:"region"`
	Bucket string `mapstructure:"bucket"`
}

type awsPublishingConfig struct {
	Source       string       `mapstructure:"source"`
	SourceChina  string       `mapstructure:"source_china,omitzero"`
	Config       string       `mapstructure:"config"`
	ConfigChina  string       `mapstructure:"config_china,omitzero"`
	Region       string       `mapstructure:"region"`
	RegionChina  string       `mapstructure:"region_china,omitzero"`
	Regions      []string     `mapstructure:"regions,omitempty"`
	RegionsChina []string     `mapstructure:"regions_china,omitempty"`
	ImageTags    awsImageTags `mapstructure:"image_tags,omitzero"`
}

type awsImageTags struct {
	IncludeGardenLinuxVersion    bool              `mapstructure:"include_gardenlinux_version,omitzero"`
	IncludeGardenLinuxCommittish bool              `mapstructure:"include_gardenlinux_committish,omitzero"`
	StaticTags                   map[string]string `mapstructure:"static_tags,omitempty"`
}

func (p *awsTarget) isConfigured() bool {
	return p.environment(false).ec2Client != nil
}

type awsOperationState struct {
	China    bool   `json:"china,omitzero"`
	Region   string `json:"region,omitzero"`
	Import   string `json:"import,omitzero"`
	Snapshot string `json:"snapshot,omitzero"`
	ID       string `json:"id,omitzero"`
}

type awsPublishingOutput struct {
	Images []awsPublishedImage `yaml:"published_aws_images,omitempty"`
}

type awsPublishedImage struct {
	Cloud  string `yaml:"cloud"`
	Region string `yaml:"aws_region_id"`
	ID     string `yaml:"ami_id"`
	Image  string `yaml:"image_name"`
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

func (p *awsSource) applyCredentials(ctx context.Context, rawCreds map[string]any) error {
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
	awsCfg, err = config.LoadDefaultConfig(ctx, config.WithLogger(logging.Nop{}), config.WithRegion(p.srcCfg.Region),
		config.WithRetryer(func() awssdk.Retryer {
			return retry.NewStandard(func(o *retry.StandardOptions) {
				o.MaxAttempts = guard.Retries + 1
				o.MaxBackoff = guard.RetryMaxDelay
				o.RateLimiter = ratelimit.None
				o.Retryables = append([]retry.IsErrorRetryable{awsConnectionErrorRetryable{}}, o.Retryables...)
			})
		}), config.WithHTTPClient(awshttp.NewBuildableClient().WithTransportOptions(func(t *http.Transport) {
			t.DialContext = guard.TimeoutDialContext(t.DialContext, guard.Timeout)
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

func (p *awsTarget) applyCredentials(ctx context.Context, rawCreds map[string]any, china bool) error {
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

	environment := p.environment(china)
	region := p.pubCfg.Region
	configuredRegions := p.pubCfg.Regions
	if china {
		region = p.pubCfg.RegionChina
		configuredRegions = p.pubCfg.RegionsChina
	}
	environment.credentialsProvider.credentials.Store(&creds)
	environment.credsGen.Add(1)

	if environment.ec2Client != nil {
		return nil
	}

	var awsCfg awssdk.Config
	awsCfg, err = config.LoadDefaultConfig(ctx, config.WithLogger(logging.Nop{}), config.WithRegion(region),
		config.WithRetryer(func() awssdk.Retryer {
			return retry.NewStandard(func(o *retry.StandardOptions) {
				o.MaxAttempts = guard.Retries + 1
				o.MaxBackoff = guard.RetryMaxDelay
				o.RateLimiter = ratelimit.None
				o.Retryables = append([]retry.IsErrorRetryable{awsConnectionErrorRetryable{}}, o.Retryables...)
			})
		}), config.WithHTTPClient(awshttp.NewBuildableClient().WithTransportOptions(func(t *http.Transport) {
			t.DialContext = guard.TimeoutDialContext(t.DialContext, guard.Timeout)
			t.ResponseHeaderTimeout = guard.Timeout
		})))
	if err != nil {
		return fmt.Errorf("cannot load default AWS config: %w", err)
	}
	awsCfg.Credentials = &environment.credentialsProvider

	ec2Client := ec2.NewFromConfig(awsCfg)

	var regions []string
	regions, err = p.listRegions(ctx, guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{}), ec2Client)
	if err != nil {
		return fmt.Errorf("cannot list regions: %w", err)
	}
	if len(configuredRegions) > 0 {
		regions = subset(regions, configuredRegions)
	}
	if len(regions) == 0 {
		return errors.New("no available regions")
	}
	if !slices.Contains(regions, region) {
		return fmt.Errorf("region %s not available", region)
	}

	environment.ec2Client = ec2Client
	environment.regions = regions

	return nil
}

func (*awsTarget) listRegions(ctx context.Context, retrier guard.Retrier, ec2Client *ec2.Client) ([]string, error) {
	log.Debug(ctx, "Listing available regions")
	var r *ec2.DescribeRegionsOutput
	err := retrier.Do(ctx, "describe regions", func(ctx context.Context) error {
		var inErr error
		r, inErr = ec2Client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
		if inErr != nil {
			return fmt.Errorf("cannot describe regions: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	regions := make([]string, 0, len(r.Regions))
	for _, region := range r.Regions {
		if region.RegionName == nil {
			return nil, errors.New("cannot describe regions: missing region name")
		}
		regions = append(regions, *region.RegionName)
	}

	return regions, nil
}

func overrideRegion(region string) func(o *ec2.Options) {
	return func(o *ec2.Options) {
		o.Region = region
	}
}

func (p *awsTarget) environment(china bool) *awsEnvironment {
	if china {
		return &p.china
	}

	return &p.world
}

func (p *awsTarget) RequiredReplications(manifest *gardenlinux.Manifest) ([]Replication, error) {
	if len(p.Destinations(manifest)) == 0 {
		return nil, nil
	}

	if !p.enableChina || p.sourceChina == nil || p.sourceChina == p.source {
		return nil, nil
	}

	if manifest.SecureBoot {
		return nil, nil
	}

	imagePath, err := manifest.ObjectRefBySuffix(".raw")
	if err != nil {
		return nil, err
	}

	return []Replication{{
		Origin:   p.source,
		OriginID: p.pubCfg.Source,
		Mirror:   p.sourceChina,
		MirrorID: p.pubCfg.SourceChina,
		Key:      imagePath.Key,
	}}, nil
}

func (*awsTarget) imageName(flavor, version, committish string) string {
	return fmt.Sprintf("gardenlinux-%s-%s-%.8s", flavor, version, committish)
}

func (*awsTarget) architecture(arch gardenlinux.Architecture) (ec2types.ArchitectureValues, error) {
	switch arch {
	case gardenlinux.ArchitectureAMD64:
		return ec2types.ArchitectureValuesX8664, nil

	case gardenlinux.ArchitectureARM64:
		return ec2types.ArchitectureValuesArm64, nil

	default:
		return "", fmt.Errorf("unknown architecture %s", arch)
	}
}

func (p *awsSource) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if p.s3Client == nil {
		return nil, errors.New("config not set")
	}
	log.Debug(ctx, "Getting object", "bucket", p.srcCfg.Bucket, "key", key)

	return guard.NewRetryingReader(ctx, guard.CountingRetryPolicy{}, awsContentSource{
		retrier:  p.retrier,
		s3Client: p.s3Client,
		bucket:   p.srcCfg.Bucket,
		key:      key,
	})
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
		return inErr
	})
	if err != nil {
		_, ok := errors.AsType[*s3types.NoSuchKey](err)
		if ok {
			err = &KeyNotFoundError{
				err: err,
			}
		}

		return guard.Content{}, fmt.Errorf("cannot get object %s from bucket %s: %w", s.key, s.bucket, err)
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

func (p *awsSource) GetProperties(ctx context.Context, key string) (ObjectProperties, error) {
	properties, err := p.getS3Properties(ctx, key)
	if err != nil {
		return ObjectProperties{}, err
	}

	return properties.ObjectProperties, nil
}

func (p *awsSource) GetAccess(_ context.Context, key string) (access.Spec, error) {
	return access.S3(p.srcCfg.Bucket, key), nil
}

func (*awsSource) CanProvideURLs() bool {
	return true
}

func (p *awsSource) GetURL(ctx context.Context, key string) (string, error) {
	if p.s3Client == nil {
		return "", errors.New("config not set")
	}
	log.Debug(ctx, "Getting presigned URL", "bucket", p.srcCfg.Bucket, "key", key)
	var presigned *signer.PresignedHTTPRequest
	err := p.retrier.Do(ctx, "presign get object", func(ctx context.Context) error {
		presignClient := s3.NewPresignClient(p.s3Client, func(o *s3.PresignOptions) {
			o.Expires = time.Hour * 7
		})
		var inErr error
		presigned, inErr = presignClient.PresignGetObject(ctx, &s3.GetObjectInput{
			Bucket: &p.srcCfg.Bucket,
			Key:    &key,
		})
		if inErr != nil {
			return fmt.Errorf("cannot get presigned URL: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}

	return presigned.URL, nil
}

type s3Properties struct {
	ObjectProperties

	ETag string
}

func (p *awsSource) HasCopy(ctx context.Context, origin ObjectSource, key string) (bool, error) {
	properties, err := p.getS3Properties(ctx, key)
	if err != nil {
		_, ok := errors.AsType[*KeyNotFoundError](err)
		if ok {
			return false, nil
		}

		return false, fmt.Errorf("cannot get mirror object properties: %w", err)
	}

	var originProperties s3Properties
	originProperties, err = p.getOriginS3Properties(ctx, origin, key)
	if err != nil {
		return false, fmt.Errorf("cannot get origin object properties: %w", err)
	}

	if originProperties.ContentType != properties.ContentType || originProperties.Size != properties.Size {
		return false, nil
	}

	return originProperties.ETag != "" && originProperties.ETag == properties.ETag, nil
}

func (p *awsSource) getS3Properties(ctx context.Context, key string) (s3Properties, error) {
	if p.s3Client == nil {
		return s3Properties{}, errors.New("config not set")
	}
	log.Debug(ctx, "Heading object", "bucket", p.srcCfg.Bucket, "key", key)
	var r *s3.HeadObjectOutput
	err := p.retrier.Do(ctx, "head object", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.s3Client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &p.srcCfg.Bucket,
			Key:    &key,
		})
		if inErr != nil {
			_, ok := errors.AsType[*s3types.NotFound](inErr)
			if ok {
				inErr = &KeyNotFoundError{
					err: inErr,
				}
			}

			return fmt.Errorf("cannot head object %s from bucket %s: %w", key, p.srcCfg.Bucket, inErr)
		}

		return nil
	})
	if err != nil {
		return s3Properties{}, err
	}
	if r.ContentLength == nil {
		return s3Properties{}, fmt.Errorf("cannot head object %s from bucket %s: missing content length", key, p.srcCfg.Bucket)
	}

	properties := s3Properties{
		Size: *r.ContentLength,
	}
	if r.ContentType != nil {
		properties.ContentType = *r.ContentType
	}
	if r.ETag != nil {
		properties.ETag = strings.Trim(*r.ETag, "\"")
	}

	return properties, nil
}

func (p *awsSource) CopyFrom(ctx context.Context, origin ObjectSource, key string) error {
	originProperties, err := p.getOriginS3Properties(ctx, origin, key)
	if err != nil {
		return fmt.Errorf("cannot get origin object properties: %w", err)
	}

	var object io.ReadCloser
	object, err = origin.Get(ctx, key)
	if err != nil {
		return err
	}
	defer func() {
		_ = object.Close()
	}()

	err = p.put(ctx, key, object, originProperties.ContentType, originProperties.ETag)
	if err != nil {
		return err
	}

	err = object.Close()
	if err != nil {
		return fmt.Errorf("cannot close object: %w", err)
	}

	return nil
}

type s3PropertiesSource interface {
	getS3Properties(ctx context.Context, key string) (s3Properties, error)
}

func (*awsSource) getOriginS3Properties(ctx context.Context, origin ObjectSource, key string) (s3Properties, error) {
	s3Origin, ok := origin.(s3PropertiesSource)
	if ok {
		return s3Origin.getS3Properties(ctx, key)
	}

	properties, err := origin.GetProperties(ctx, key)
	if err != nil {
		return s3Properties{}, err
	}

	return s3Properties{
		ObjectProperties: properties,
	}, nil
}

func (p *awsSource) Delete(ctx context.Context, key string, steamroll bool) error {
	if p.s3Client == nil {
		return errors.New("config not set")
	}

	log.Debug(ctx, "Heading object", "bucket", p.srcCfg.Bucket, "key", key)
	err := p.retrier.Do(ctx, "head object", func(ctx context.Context) error {
		_, inErr := p.s3Client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket: &p.srcCfg.Bucket,
			Key:    &key,
		})
		if inErr != nil {
			return fmt.Errorf("cannot head object %s from bucket %s: %w", key, p.srcCfg.Bucket, inErr)
		}

		return nil
	})
	if err != nil {
		_, ok := errors.AsType[*s3types.NotFound](err)
		if steamroll && ok {
			log.Debug(ctx, "Object not found but the steamroller keeps going")
			return nil
		}

		return err
	}

	log.Debug(ctx, "Deleting object", "bucket", p.srcCfg.Bucket, "key", key)
	return p.retrier.Do(ctx, "delete object", func(ctx context.Context) error {
		_, inErr := p.s3Client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: &p.srcCfg.Bucket,
			Key:    &key,
		})
		if inErr != nil {
			return fmt.Errorf("cannot delete object %s from bucket %s: %w", key, p.srcCfg.Bucket, inErr)
		}

		return nil
	})
}

func (p *awsSource) Put(ctx context.Context, key string, object io.Reader, contentType string) error {
	return p.put(ctx, key, object, contentType, "")
}

func (p *awsSource) put(ctx context.Context, key string, object io.Reader, contentType, expectedETag string) error {
	if p.s3Client == nil {
		return errors.New("config not set")
	}

	obj, err := guard.NewRangeSource(object)
	if err != nil {
		_, ok := errors.AsType[*guard.NotRangeableError](err)
		if !ok {
			return fmt.Errorf("cannot open object: %w", err)
		}

		var data []byte
		data, err = io.ReadAll(object)
		if err != nil {
			return fmt.Errorf("cannot read object: %w", err)
		}

		obj = guard.NewBufferRangeSource(data)
	}
	defer func() {
		_ = obj.Close()
	}()

	size := obj.Size()
	ctx = log.WithValues(ctx, "bucket", p.srcCfg.Bucket, "key", key, "size", size)

	log.Debug(ctx, "Putting object")
	if size <= multipartThreshold {
		err = p.putSinglepart(ctx, key, obj, size, contentType, expectedETag)
	} else {
		err = p.putMultipart(ctx, key, obj, size, contentType, expectedETag)
	}
	if err != nil {
		return fmt.Errorf("cannot put object %s to bucket %s: %w", key, p.srcCfg.Bucket, err)
	}

	err = obj.Close()
	if err != nil {
		return fmt.Errorf("cannot close object: %w", err)
	}

	return nil
}

func (p *awsSource) putSinglepart(ctx context.Context, key string, object guard.RangeSource, size int64, contentType, expectedETag string,
) error {
	reader, err := object.OpenRange(ctx, 0, size)
	if err != nil {
		return fmt.Errorf("cannot open object: %w", err)
	}
	defer func() {
		_ = reader.Close()
	}()

	var eTag string
	err = p.retrier.Do(ctx, "put object", func(ctx context.Context) error {
		_, inErr := reader.Seek(0, io.SeekStart)
		if inErr != nil {
			return fmt.Errorf("cannot rewind object: %w", inErr)
		}

		input := &transfermanager.UploadObjectInput{
			Bucket: &p.srcCfg.Bucket,
			Key:    &key,
			Body:   reader,
		}
		if contentType != "" {
			input.ContentType = &contentType
		}

		var r *transfermanager.UploadObjectOutput
		r, inErr = transfermanager.New(p.s3Client).UploadObject(ctx, input)
		if inErr != nil {
			return fmt.Errorf("cannot upload object: %w", inErr)
		}
		if r.ETag == nil {
			return errors.New("cannot upload object: missing ETag")
		}
		eTag = strings.Trim(*r.ETag, "\"")

		return nil
	})
	if err != nil {
		return err
	}

	if expectedETag != "" && expectedETag != eTag {
		return fmt.Errorf("uploaded object has wrong ETag, expected %q, got %q", expectedETag, eTag)
	}

	err = reader.Close()
	if err != nil {
		return fmt.Errorf("cannot close object: %w", err)
	}

	return nil
}

type invalidUploadError struct{}

func (*invalidUploadError) Error() string {
	return "multipart upload contains invalid parts"
}

type invalidUploadAwarePolicy struct {
	policy guard.RetryPolicy
}

func (p invalidUploadAwarePolicy) Begin() guard.RetryDecider {
	return &invalidUploadAwareDecider{
		decider: p.policy.Begin(),
	}
}

type invalidUploadAwareDecider struct {
	decider guard.RetryDecider
}

func (d *invalidUploadAwareDecider) NextRetry(err error) (time.Duration, bool) {
	_, ok := errors.AsType[*invalidUploadError](err)
	if ok {
		return guard.RetryBaseDelay, true
	}

	return d.decider.NextRetry(err)
}

func (p *awsSource) putMultipart(ctx context.Context, key string, object guard.RangeSource, size int64, contentType, expectedETag string,
) error {
	if size > multipartMaxParts*multipartPartSize {
		return fmt.Errorf("object of size %d bytes requires too many parts", size)
	}

	numParts := int((size + multipartPartSize - 1) / multipartPartSize)
	ctx = log.WithValues(ctx, "totalParts", numParts)

	return guard.NewRetrier(invalidUploadAwarePolicy{
		policy: guard.DelegatingRetryPolicy{},
	}, guard.DelegatingTimeoutPolicy{}).Do(ctx, "put object", func(ctx context.Context) error {
		var uploadID string
		var parts []s3types.CompletedPart
		var resumable bool
		var inErr error

		if expectedETag != "" {
			var numCompletedParts int
			uploadID, parts, numCompletedParts, inErr = p.findResumableUpload(ctx, key, numParts, size)
			if inErr != nil {
				return fmt.Errorf("cannot find resumable upload: %w", inErr)
			}
			resumable = uploadID != ""
			if resumable {
				ctx = log.WithValues(ctx, "uploadId", uploadID)
				log.Debug(ctx, "Resuming multipart upload", "completedParts", numCompletedParts)
			}
		}

		if !resumable {
			uploadID, inErr = p.createMultipartUpload(ctx, key, contentType)
			if inErr != nil {
				return inErr
			}
			ctx = log.WithValues(ctx, "uploadId", uploadID)

			parts = make([]s3types.CompletedPart, numParts)
		}

		if parts[0].PartNumber != nil {
			inErr = object.DiscardStart()
			if inErr != nil {
				return fmt.Errorf("cannot close part 0: %w", inErr)
			}
		}

		inErr = p.uploadParts(ctx, key, uploadID, object, parts, size)
		if inErr != nil {
			return inErr
		}

		if expectedETag != "" {
			var assembledETag string
			assembledETag, inErr = p.assembleETag(parts)
			if inErr != nil {
				return fmt.Errorf("cannot assemble uploaded object ETag: %w", inErr)
			}

			if assembledETag != expectedETag {
				if !resumable {
					return fmt.Errorf("uploaded object has wrong ETag, expected %q, got %q", expectedETag, assembledETag)
				}

				inErr = p.abortUpload(ctx, key, uploadID)
				if inErr != nil {
					return inErr
				}

				return &invalidUploadError{}
			}
		}

		return p.completeUpload(ctx, key, uploadID, parts, size)
	})
}

func (p *awsSource) findResumableUpload(ctx context.Context, key string, numParts int, size int64) (string, []s3types.CompletedPart, int,
	error,
) {
	uploadIDs, err := p.listMultipartUploads(ctx, key)
	if err != nil {
		return "", nil, 0, err
	}

	var bestID string
	var bestParts []s3types.CompletedPart
	bestNumCompletedParts := -1
	for _, uploadID := range uploadIDs {
		var parts []s3types.CompletedPart
		var numCompletedParts int
		parts, numCompletedParts, err = p.listCompletedParts(ctx, key, uploadID, numParts, size)
		if err != nil {
			return "", nil, 0, fmt.Errorf("cannot list completed parts for upload %s: %w", uploadID, err)
		}
		if parts == nil {
			continue
		}

		if numCompletedParts > bestNumCompletedParts {
			bestID = uploadID
			bestParts = parts
			bestNumCompletedParts = numCompletedParts
		}
	}
	if bestNumCompletedParts == -1 {
		bestNumCompletedParts = 0
	}

	return bestID, bestParts, bestNumCompletedParts, nil
}

func (p *awsSource) listMultipartUploads(ctx context.Context, key string) ([]string, error) {
	log.Debug(ctx, "Listing multipart uploads")
	input := &s3.ListMultipartUploadsInput{
		Bucket: &p.srcCfg.Bucket,
		Prefix: &key,
	}
	var uploadIDs []string
	for {
		var r *s3.ListMultipartUploadsOutput
		err := p.retrier.Do(ctx, "list multipart uploads", func(ctx context.Context) error {
			var inErr error
			r, inErr = p.s3Client.ListMultipartUploads(ctx, input)
			if inErr != nil {
				return fmt.Errorf("cannot list multipart uploads: %w", inErr)
			}

			return nil
		})
		if err != nil {
			return nil, err
		}

		for _, upload := range r.Uploads {
			if upload.Key != nil && *upload.Key == key && upload.UploadId != nil {
				uploadIDs = append(uploadIDs, *upload.UploadId)
			}
		}
		if r.IsTruncated == nil || !*r.IsTruncated {
			break
		}
		input.KeyMarker = r.NextKeyMarker
		input.UploadIdMarker = r.NextUploadIdMarker
	}

	return uploadIDs, nil
}

func (p *awsSource) listCompletedParts(ctx context.Context, key, uploadID string, numParts int, size int64) ([]s3types.CompletedPart, int,
	error,
) {
	input := &s3.ListPartsInput{
		Bucket:   &p.srcCfg.Bucket,
		Key:      &key,
		UploadId: &uploadID,
	}
	parts := make([]s3types.CompletedPart, numParts)
	numCompletedParts := 0
	for {
		var r *s3.ListPartsOutput
		err := p.retrier.Do(ctx, "list parts", func(ctx context.Context) error {
			var inErr error
			r, inErr = p.s3Client.ListParts(ctx, input)
			if inErr != nil {
				return fmt.Errorf("cannot list parts: %w", inErr)
			}

			return nil
		})
		if err != nil {
			_, ok := errors.AsType[*s3types.NoSuchUpload](err)
			if ok {
				return nil, 0, nil
			}

			return nil, 0, err
		}

		for _, part := range r.Parts {
			if part.PartNumber == nil || part.Size == nil {
				return nil, 0, errors.New("cannot list parts: missing part number or size")
			}

			partNumber := int(*part.PartNumber)
			if partNumber < 1 {
				return nil, 0, fmt.Errorf("cannot list parts: invalid part number %d", partNumber)
			}
			if partNumber > numParts {
				return nil, 0, nil
			}

			expectedPartSize := multipartPartSize
			if partNumber == numParts {
				expectedPartSize = size - int64(partNumber-1)*multipartPartSize
			}
			if *part.Size != expectedPartSize {
				return nil, 0, nil
			}

			parts[partNumber-1] = s3types.CompletedPart{
				ChecksumCRC32: part.ChecksumCRC32,
				ETag:          part.ETag,
				PartNumber:    part.PartNumber,
			}
			numCompletedParts++
		}
		if r.IsTruncated == nil || !*r.IsTruncated {
			break
		}
		input.PartNumberMarker = r.NextPartNumberMarker
	}

	return parts, numCompletedParts, nil
}

func (p *awsSource) createMultipartUpload(ctx context.Context, key, contentType string) (string, error) {
	log.Debug(ctx, "Creating multipart upload")
	input := &s3.CreateMultipartUploadInput{
		Bucket:            &p.srcCfg.Bucket,
		Key:               &key,
		ChecksumAlgorithm: s3types.ChecksumAlgorithmCrc32,
	}
	if contentType != "" {
		input.ContentType = &contentType
	}
	var r *s3.CreateMultipartUploadOutput
	err := p.retrier.Do(ctx, "create multipart upload", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.s3Client.CreateMultipartUpload(ctx, input)
		if inErr != nil {
			return fmt.Errorf("cannot create multipart upload: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	if r.UploadId == nil {
		return "", errors.New("cannot create multipart upload: missing upload ID")
	}

	return *r.UploadId, nil
}

func (p *awsSource) uploadParts(ctx context.Context, key, uploadID string, object guard.RangeSource, parts []s3types.CompletedPart,
	size int64,
) error {
	uploadParts := concurrency.NewLimitedActivity(ctx, multipartConcurrency)
	for i := range parts {
		partNumber := i + 1
		if parts[i].PartNumber != nil {
			continue
		}

		offset := int64(i) * multipartPartSize
		length := multipartPartSize
		if offset+length > size {
			length = size - offset
		}

		uploadParts.Go(func(ctx context.Context) error {
			var r *s3.UploadPartOutput
			inErr := p.retrier.Do(ctx, "upload part", func(ctx context.Context) error {
				obj, inInErr := object.OpenRange(ctx, offset, length)
				if inInErr != nil {
					return fmt.Errorf("cannot open part %d: %w", partNumber, inInErr)
				}
				defer func() {
					_ = obj.Close()
				}()

				r, inInErr = p.s3Client.UploadPart(ctx, &s3.UploadPartInput{
					Bucket:            &p.srcCfg.Bucket,
					Key:               &key,
					PartNumber:        new(int32(partNumber)), //nolint:gosec // partNumber fits in int32, bounded by multipartMaxParts.
					UploadId:          &uploadID,
					Body:              obj,
					ChecksumAlgorithm: s3types.ChecksumAlgorithmCrc32,
					ContentLength:     &length,
				})
				if inInErr != nil {
					return fmt.Errorf("cannot upload part %d: %w", partNumber, inInErr)
				}

				inInErr = obj.Close()
				if inInErr != nil {
					return fmt.Errorf("cannot close part %d: %w", partNumber, inInErr)
				}

				return nil
			})
			if inErr != nil {
				return inErr
			}

			parts[i] = s3types.CompletedPart{
				ChecksumCRC32: r.ChecksumCRC32,
				ETag:          r.ETag,
				PartNumber:    new(int32(partNumber)), //nolint:gosec // partNumber fits in int32, bounded by multipartMaxParts.
			}

			return nil
		})
	}
	return uploadParts.Wait()
}

func (*awsSource) assembleETag(parts []s3types.CompletedPart) (string, error) {
	digest := make([]byte, 0, len(parts)*md5.Size)
	for _, part := range parts {
		if part.ETag == nil {
			return "", errors.New("missing part ETag")
		}

		etag := strings.Trim(*part.ETag, "\"")
		if len(etag) != md5.Size*2 {
			return "", fmt.Errorf("invalid part ETag %q", etag)
		}

		raw, err := hex.DecodeString(etag)
		if err != nil {
			return "", fmt.Errorf("invalid part ETag %q: %w", etag, err)
		}

		digest = append(digest, raw...)
	}
	sum := md5.Sum(digest) //nolint:gosec // S3 multipart ETag is an MD5-based checksum, not a security primitive.

	return fmt.Sprintf("%s-%d", hex.EncodeToString(sum[:]), len(parts)), nil
}

func (p *awsSource) abortUpload(ctx context.Context, key, uploadID string) error {
	log.Debug(ctx, "Aborting multipart upload")
	return p.retrier.Do(ctx, "abort multipart upload", func(ctx context.Context) error {
		_, inErr := p.s3Client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket:   &p.srcCfg.Bucket,
			Key:      &key,
			UploadId: &uploadID,
		})
		if inErr != nil {
			return fmt.Errorf("cannot abort multipart upload: %w", inErr)
		}

		return nil
	})
}

func (p *awsSource) completeUpload(ctx context.Context, key, uploadID string, parts []s3types.CompletedPart, size int64) error {
	log.Debug(ctx, "Completing multipart upload")

	return p.retrier.Do(ctx, "complete multipart upload", func(ctx context.Context) error {
		_, inErr := p.s3Client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket:        &p.srcCfg.Bucket,
			Key:           &key,
			UploadId:      &uploadID,
			MpuObjectSize: &size,
			MultipartUpload: &s3types.CompletedMultipartUpload{
				Parts: parts,
			},
		})
		if inErr != nil {
			return fmt.Errorf("cannot complete multipart upload: %w", inErr)
		}

		return nil
	})
}

func (p *awsTarget) Destinations(manifest *gardenlinux.Manifest) []Destination {
	if manifest.Platform != "aws" {
		return nil
	}

	return []Destination{{
		Target: p.Type(),
		Key:    "default",
	}}
}

func (p *awsTarget) IsPublished(manifest *gardenlinux.Manifest, key string) (bool, error) {
	if !p.isConfigured() {
		return false, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	var awsOutput awsPublishingOutput
	awsOutput, err = publishingOutputFromManifest[awsPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return false, err
	}

	return len(awsOutput.Images) > 0, nil
}

func (p *awsTarget) Publish(ctx context.Context, flavor string, manifest *gardenlinux.Manifest, key string) (PublishingOutput, error) {
	if !p.isConfigured() {
		return nil, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	pl := platform(flavor)
	if pl != "aws" {
		return nil, fmt.Errorf("invalid flavor %s for target %s", flavor, p.Type())
	}
	if pl != manifest.Platform {
		return nil, fmt.Errorf("flavor %s does not match platform %s", flavor, manifest.Platform)
	}

	ctx = log.WithValues(ctx, "source", p.pubCfg.Source)
	if p.pubCfg.SourceChina != "" {
		ctx = log.WithValues(ctx, "sourceChina", p.pubCfg.SourceChina)
	}

	image := p.imageName(flavor, manifest.Version, manifest.BuildCommittish)
	var imagePath gardenlinux.ObjectRef
	imagePath, err = manifest.ObjectRefBySuffix(".raw")
	if err != nil {
		return nil, fmt.Errorf("missing image: %w", err)
	}

	var arch ec2types.ArchitectureValues
	arch, err = p.architecture(manifest.Architecture)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest %s: %w", flavor, err)
	}
	tags := p.prepareTags(manifest)

	var requireUEFI, secureBoot bool
	var uefiData *string
	requireUEFI, secureBoot, uefiData, err = p.prepareSecureBoot(ctx, p.source, manifest)
	if err != nil {
		return nil, fmt.Errorf("cannot prepare secureboot: %w", err)
	}

	ctx = log.WithValues(ctx, "image", image, "architecture", arch, "requireUEFI", requireUEFI, "secureBoot", secureBoot)

	outputImages := make([]awsPublishedImage, 0, 4)
	publish := concurrency.NewActivitySync(ctx)

	publish.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
		ctx = log.WithValues(ctx, "cloud", "public")

		images, inErr := p.publish(ctx, p.source, imagePath.Key, image, tags, arch, requireUEFI, uefiData, false)
		if inErr != nil {
			return nil, inErr
		}
		return func() error {
			outputImages = append(outputImages, images...)

			return nil
		}, nil
	})

	if p.enableChina && !secureBoot {
		publish.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
			ctx = log.WithValues(ctx, "cloud", "china")

			var source ObjectSource = p.sourceChina
			if source == nil {
				source = p.source
			}

			images, inErr := p.publish(ctx, source, imagePath.Key, image, tags, arch, requireUEFI, uefiData, true)
			if inErr != nil {
				return nil, inErr
			}
			return func() error {
				outputImages = append(outputImages, images...)

				return nil
			}, nil
		})
	}

	err = publish.Wait()
	if err != nil {
		return nil, err
	}

	return &awsPublishingOutput{
		Images: outputImages,
	}, nil
}

func (p *awsTarget) publish(ctx context.Context, source ObjectSource, key, image string, tags []ec2types.Tag,
	arch ec2types.ArchitectureValues, requireUEFI bool, uefiData *string, china bool,
) ([]awsPublishedImage, error) {
	cld := "public"
	region := p.pubCfg.Region
	regions := p.environment(china).regions
	taskImage := image
	if china {
		cld = "china"
		region = p.pubCfg.RegionChina
		taskImage += "/china"
	}

	ctx = resilience.BeginOperation(ctx, "publish/"+taskImage+"/"+region, &awsOperationState{
		China:  china,
		Region: region,
	})
	snapshot, err := p.importSnapshot(ctx, source, key, image, china)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot import snapshot from %s for image %s: %w", key, image, err))
	}
	ctx = log.WithValues(ctx, "snapshot", snapshot)

	err = p.attachTags(ctx, snapshot, tags, china)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot attach tags to snapshot %s: %w", snapshot, err))
	}

	var imageID string
	imageID, err = p.registerImage(ctx, snapshot, image, arch, requireUEFI, uefiData, china)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot register image %s from snapshot %s: %w", image, snapshot, err))
	}

	images := make(map[string]string, len(regions))
	publishImages := concurrency.NewActivitySync(ctx)
	for _, toRegion := range regions {
		publishImages.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
			ctx = log.WithValues(ctx, "region", toRegion)
			localID := imageID
			var inErr error

			if toRegion != region {
				ctx = resilience.BeginOperation(ctx, "publish/"+taskImage+"/"+toRegion, &awsOperationState{
					China:  china,
					Region: toRegion,
				})
				localID, inErr = p.copyImage(ctx, image, imageID, region, toRegion, china)
				if inErr != nil {
					return nil, resilience.FailOperation(ctx,
						fmt.Errorf("cannot copy image %s from region %s to region %s: %w", image, region, toRegion, inErr))
				}
			}
			ctx = log.WithValues(ctx, "imageID", localID)

			inErr = p.waitForImage(ctx, localID, toRegion, china)
			if inErr != nil {
				return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot finalize image %s in region %s: %w", image, toRegion, inErr))
			}

			inErr = p.makePublic(ctx, localID, toRegion, china)
			if inErr != nil {
				return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot make image %s public in region %s: %w", image, toRegion,
					inErr))
			}
			resilience.CompleteOperation(ctx)

			return func() error {
				images[toRegion] = localID

				return nil
			}, nil
		})
	}
	err = publishImages.Wait()
	if err != nil {
		return nil, err
	}
	log.Info(ctx, "Images ready", "count", len(images))

	outputImages := make([]awsPublishedImage, 0, len(images))
	for r, id := range images {
		outputImages = append(outputImages, awsPublishedImage{
			Cloud:  cld,
			Region: r,
			ID:     id,
			Image:  image,
		})
	}

	return outputImages, nil
}

func (p *awsTarget) prepareTags(manifest *gardenlinux.Manifest) []ec2types.Tag {
	tags := make([]ec2types.Tag, 0, 2+len(p.pubCfg.ImageTags.StaticTags))

	for k, v := range p.pubCfg.ImageTags.StaticTags {
		tags = append(tags, ec2types.Tag{
			Key:   &k,
			Value: &v,
		})
	}

	if p.pubCfg.ImageTags.IncludeGardenLinuxVersion {
		tags = append(tags, ec2types.Tag{
			Key:   new("gardenlinux-version"),
			Value: &manifest.Version,
		})
	}

	if p.pubCfg.ImageTags.IncludeGardenLinuxCommittish {
		tags = append(tags, ec2types.Tag{
			Key:   new("gardenlinux-committish"),
			Value: &manifest.BuildCommittish,
		})
	}

	return tags
}

func (*awsTarget) prepareSecureBoot(ctx context.Context, source ObjectSource, manifest *gardenlinux.Manifest) (bool, bool, *string, error,
) {
	var uefiData *string

	if manifest.SecureBoot {
		fetchCertificates := concurrency.NewActivity(ctx)

		fetchCertificates.Go(func(ctx context.Context) error {
			efivarsFile, inErr := manifest.ObjectRefBySuffix(".secureboot.aws-efivars")
			if inErr != nil {
				return fmt.Errorf("missing efivars: %w", inErr)
			}

			var efivars []byte
			efivars, inErr = getObjectBytes(ctx, source, efivarsFile.Key)
			if inErr != nil {
				return fmt.Errorf("cannot get efivars: %w", inErr)
			}
			uefiData = new(string(efivars))

			return nil
		})

		err := fetchCertificates.Wait()
		if err != nil {
			return false, false, nil, err
		}
	}

	return manifest.RequireUEFI, manifest.SecureBoot, uefiData, nil
}

func (p *awsTarget) importSnapshot(ctx context.Context, source ObjectSource, key, image string, china bool) (string, error) {
	s3Source, ok := source.(*awsSource)
	if !ok {
		return "", errors.New("source is not an S3 source")
	}

	bucket := s3Source.srcCfg.Bucket
	ctx = log.WithValues(ctx, "key", key)

	log.Info(ctx, "Importing snapshot")
	var r *ec2.ImportSnapshotOutput
	err := p.environment(china).retrier.Do(ctx, "import snapshot", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.environment(china).ec2Client.ImportSnapshot(ctx, &ec2.ImportSnapshotInput{
			DiskContainer: &ec2types.SnapshotDiskContainer{
				Description: &image,
				Format:      new("raw"),
				UserBucket: &ec2types.UserBucket{
					S3Bucket: &bucket,
					S3Key:    &key,
				},
			},
			Encrypted: new(false),
		})
		if inErr != nil {
			return fmt.Errorf("cannot import snapshot in bucket %s: %w", bucket, inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	if r.ImportTaskId == nil {
		return "", fmt.Errorf("cannot import snapshot in bucket %s: missing import task ID", bucket)
	}
	importTaskID := *r.ImportTaskId
	resilience.UpdateOperation(ctx, func(s *awsOperationState) *awsOperationState {
		s.Import = importTaskID
		return s
	})
	ctx = log.WithValues(ctx, "taskId", importTaskID)

	var snapshot string
	status := "active"
	for status == "active" {
		var s *ec2.DescribeImportSnapshotTasksOutput
		err = p.environment(china).retrier.Do(ctx, "describe import snapshot tasks", func(ctx context.Context) error {
			var inErr error
			s, inErr = p.environment(china).ec2Client.DescribeImportSnapshotTasks(ctx, &ec2.DescribeImportSnapshotTasksInput{
				ImportTaskIds: []string{*r.ImportTaskId},
			})
			if inErr != nil {
				return fmt.Errorf("cannot describe import snapshot tasks with ID %s: %w", *r.ImportTaskId, inErr)
			}

			return nil
		})
		if err != nil {
			return "", err
		}
		if len(s.ImportSnapshotTasks) != 1 || s.NextToken != nil {
			return "", fmt.Errorf("cannot describe import snapshot tasks with ID %s: missing import snapshot tasks", *r.ImportTaskId)
		}
		importTask := s.ImportSnapshotTasks[0]
		if importTask.SnapshotTaskDetail == nil || importTask.SnapshotTaskDetail.Status == nil {
			return "", fmt.Errorf("cannot describe import snapshot tasks with ID %s: missing import snapshot task detail", *r.ImportTaskId)
		}
		status = *importTask.SnapshotTaskDetail.Status
		if importTask.SnapshotTaskDetail.SnapshotId != nil {
			snapshot = *importTask.SnapshotTaskDetail.SnapshotId
		}

		if status == "active" {
			select {
			case <-ctx.Done():
				return "", ctx.Err()

			case <-time.After(statusPollInterval):
			}
		}
	}
	if status != "completed" {
		return "", fmt.Errorf("unknown import task status %s in bucket %s", status, bucket)
	}
	if snapshot == "" {
		return "", fmt.Errorf("cannot describe import snapshot tasks with ID %s: missing snapshot ID", *r.ImportTaskId)
	}
	resilience.UpdateOperation(ctx, func(s *awsOperationState) *awsOperationState {
		s.Import = ""
		s.Snapshot = snapshot
		return s
	})
	log.Debug(ctx, "Snapshot imported")

	return snapshot, nil
}

func (p *awsTarget) attachTags(ctx context.Context, obj string, tags []ec2types.Tag, china bool) error {
	log.Debug(ctx, "Attaching tags", "object", obj)
	return p.environment(china).retrier.Do(ctx, "create tags", func(ctx context.Context) error {
		_, inErr := p.environment(china).ec2Client.CreateTags(ctx, &ec2.CreateTagsInput{
			Resources: []string{obj},
			Tags:      tags,
		})
		if inErr != nil {
			return fmt.Errorf("cannot create tags for %s: %w", obj, inErr)
		}

		return nil
	})
}

func (p *awsTarget) registerImage(ctx context.Context, snapshot, image string, arch ec2types.ArchitectureValues, requireUEFI bool,
	uefiData *string, china bool,
) (string, error) {
	params := ec2.RegisterImageInput{
		Name:         &image,
		Architecture: arch,
		BlockDeviceMappings: []ec2types.BlockDeviceMapping{{
			DeviceName: new("/dev/xvda"),
			Ebs: &ec2types.EbsBlockDevice{
				DeleteOnTermination: new(true),
				SnapshotId:          &snapshot,
				VolumeType:          ec2types.VolumeTypeGp3,
			},
		}},
		BootMode:           ec2types.BootModeValuesUefiPreferred,
		EnaSupport:         new(true),
		ImdsSupport:        ec2types.ImdsSupportValuesV20,
		RootDeviceName:     new("/dev/xvda"),
		VirtualizationType: new("hvm"),
	}
	if requireUEFI || arch == ec2types.ArchitectureValuesArm64 {
		params.BootMode = ec2types.BootModeValuesUefi
	}
	if uefiData != nil {
		params.BootMode = ec2types.BootModeValuesUefi
		params.TpmSupport = ec2types.TpmSupportValuesV20
		params.UefiData = uefiData
	}

	log.Info(ctx, "Registering image")
	var r *ec2.RegisterImageOutput
	err := p.environment(china).retrier.Do(ctx, "register image", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.environment(china).ec2Client.RegisterImage(ctx, &params)
		if inErr != nil {
			return fmt.Errorf("cannot register image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	if r.ImageId == nil {
		return "", errors.New("cannot register image: missing image ID")
	}
	imageID := *r.ImageId
	resilience.UpdateOperation(ctx, func(s *awsOperationState) *awsOperationState {
		s.Snapshot = ""
		s.ID = imageID
		return s
	})

	return imageID, nil
}

func (p *awsTarget) copyImage(ctx context.Context, image, imageID, region, toRegion string, china bool) (string, error) {
	log.Info(ctx, "Copying image")
	var r *ec2.CopyImageOutput
	err := p.environment(china).retrier.Do(ctx, "copy image", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.environment(china).ec2Client.CopyImage(ctx, &ec2.CopyImageInput{
			Name:          &image,
			SourceImageId: &imageID,
			SourceRegion:  &region,
			CopyImageTags: new(true),
		}, overrideRegion(toRegion))
		if inErr != nil {
			return fmt.Errorf("cannot copy image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	if r.ImageId == nil {
		return "", errors.New("cannot copy image: missing image ID")
	}
	toImageID := *r.ImageId
	resilience.UpdateOperation(ctx, func(s *awsOperationState) *awsOperationState {
		s.ID = toImageID
		return s
	})

	return toImageID, nil
}

func (p *awsTarget) waitForImage(ctx context.Context, imageID, region string, china bool) error {
	var state ec2types.ImageState
	for state != ec2types.ImageStateAvailable {
		var r *ec2.DescribeImagesOutput
		err := p.environment(china).retrier.Do(ctx, "describe images", func(ctx context.Context) error {
			var inErr error
			r, inErr = p.environment(china).ec2Client.DescribeImages(ctx, &ec2.DescribeImagesInput{
				ImageIds: []string{imageID},
			}, overrideRegion(region))
			if inErr != nil {
				return fmt.Errorf("cannot describe image: %w", inErr)
			}

			return nil
		})
		if err != nil {
			return err
		}
		if len(r.Images) != 1 || r.NextToken != nil {
			return errors.New("cannot describe image: missing images")
		}
		state = r.Images[0].State

		if state != ec2types.ImageStateAvailable {
			if state != ec2types.ImageStatePending {
				return fmt.Errorf("image has state %s", state)
			}

			select {
			case <-ctx.Done():
				return ctx.Err()

			case <-time.After(statusPollInterval):
			}
		}
	}

	return nil
}

func (p *awsTarget) makePublic(ctx context.Context, imageID, region string, china bool) error {
	log.Debug(ctx, "Adding launch permission to image")
	return p.environment(china).retrier.Do(ctx, "modify image attribute", func(ctx context.Context) error {
		_, inErr := p.environment(china).ec2Client.ModifyImageAttribute(ctx, &ec2.ModifyImageAttributeInput{
			ImageId:   &imageID,
			Attribute: new("launchPermission"),
			LaunchPermission: &ec2types.LaunchPermissionModifications{
				Add: []ec2types.LaunchPermission{{
					Group: ec2types.PermissionGroupAll,
				}},
			},
		}, overrideRegion(region))
		if inErr != nil {
			return fmt.Errorf("cannot modify attribute: %w", inErr)
		}

		return nil
	})
}

func (p *awsTarget) ImageAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".raw")
}

func (p *awsTarget) RootfsAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".tar")
}

func (*awsTarget) Reversible(_ *gardenlinux.Manifest, key string) (bool, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (p *awsTarget) Unpublish(ctx context.Context, manifest *gardenlinux.Manifest, key string, steamroll bool) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return err
	}

	if manifest.Platform != "aws" {
		return fmt.Errorf("invalid manifest: invalid platform %s for target %s", manifest.Platform, p.Type())
	}

	var pubOut awsPublishingOutput
	pubOut, err = publishingOutputFromManifest[awsPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if len(pubOut.Images) == 0 {
		return errors.New("invalid manifest: missing published images")
	}

	deregisterImages := concurrency.NewActivity(ctx)
	for _, img := range pubOut.Images {
		deregisterImages.Go(func(ctx context.Context) error {
			lctx := log.WithValues(ctx, "cloud", img.Cloud, "region", img.Region, "imageID", img.ID, "image", img.Image)

			china := img.Cloud == "china"

			inErr := p.deregisterImage(lctx, img.ID, img.Region, steamroll, china)
			if inErr != nil {
				return fmt.Errorf("cannot deregister image ID %s in region %s: %w", img.ID, img.Region, inErr)
			}

			return nil
		})
	}
	return deregisterImages.Wait()
}

func (p *awsTarget) deregisterImage(ctx context.Context, imageID, region string, steamroll, china bool) error {
	log.Info(ctx, "Deregistering image")
	var r *ec2.DeregisterImageOutput
	err := p.environment(china).retrier.Do(ctx, "deregister image", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.environment(china).ec2Client.DeregisterImage(ctx, &ec2.DeregisterImageInput{
			ImageId:                   &imageID,
			DeleteAssociatedSnapshots: new(true),
		}, overrideRegion(region))
		if inErr != nil {
			return fmt.Errorf("cannot deregister image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		apiErr, ok := errors.AsType[*smithy.GenericAPIError](err)
		if steamroll && ok && apiErr.Code == "InvalidAMIID.Unavailable" {
			log.Debug(ctx, "Image not found but the steamroller keeps going")
			return nil
		}
		return err
	}
	if r.Return != nil && !*r.Return {
		return errors.New("cannot deregister image: operation failed")
	}
	errs := make([]error, 0, len(r.DeleteSnapshotResults))
	for _, result := range r.DeleteSnapshotResults {
		if result.ReturnCode != ec2types.SnapshotReturnCodesSuccess && result.ReturnCode != ec2types.SnapshotReturnCodesWarnSkipped {
			errs = append(errs, fmt.Errorf("snapshot deletion result %s", result.ReturnCode))
		}
	}
	err = errors.Join(errs...)
	if err != nil {
		return fmt.Errorf("cannot deregister image: %w", err)
	}

	return nil
}

func (p *awsTarget) RollbackDomain() string {
	if !p.isConfigured() {
		return ""
	}

	return "aws"
}

func (p *awsTarget) Rollback(ctx context.Context, operations map[string]resilience.Operation) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	rollbackTasks := concurrency.NewActivity(ctx)
	for _, op := range operations {
		state, err := resilience.ParseOperationState[*awsOperationState](op.State)
		if err != nil {
			return err
		}

		if state.Region == "" {
			continue
		}

		if state.Import != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "region", state.Region, "importTask", state.Import)

				inErr := p.deleteSnapshotFromImportTask(ctx, state.Import, state.Region, true, state.China)
				if inErr != nil {
					return fmt.Errorf("cannot delete snapshot from task ID %s in region %s: %w", state.Import, state.Region, inErr)
				}

				return nil
			})
		}

		if state.Snapshot != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "region", state.Region, "snapshot", state.Snapshot)

				inErr := p.deleteSnapshot(ctx, state.Snapshot, state.Region, true, state.China)
				if inErr != nil {
					return fmt.Errorf("cannot delete snapshot %s in region %s: %w", state.Snapshot, state.Region, inErr)
				}

				return nil
			})
		}

		if state.ID != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "region", state.Region, "imageID", state.ID)

				inErr := p.deregisterImage(ctx, state.ID, state.Region, true, state.China)
				if inErr != nil {
					return fmt.Errorf("cannot delete image ID %s in region %s: %w", state.ID, state.Region, inErr)
				}

				return nil
			})
		}
	}
	return rollbackTasks.Wait()
}

func (p *awsTarget) deleteSnapshotFromImportTask(ctx context.Context, importTaskID, region string, steamroll, china bool) error {
	log.Debug(ctx, "Determining snapshot")
	var snapshot string
	status := "active"
	for status == "active" {
		var s *ec2.DescribeImportSnapshotTasksOutput
		err := p.environment(china).retrier.Do(ctx, "describe import snapshot tasks", func(ctx context.Context) error {
			var inErr error
			s, inErr = p.environment(china).ec2Client.DescribeImportSnapshotTasks(ctx, &ec2.DescribeImportSnapshotTasksInput{
				ImportTaskIds: []string{importTaskID},
			}, overrideRegion(region))
			if inErr != nil {
				return fmt.Errorf("cannot describe import snapshot tasks: %w", inErr)
			}

			return nil
		})
		if err != nil {
			return err
		}
		if len(s.ImportSnapshotTasks) == 0 && steamroll {
			log.Debug(ctx, "Import task not found but the steamroller keeps going")
			return nil
		}
		if len(s.ImportSnapshotTasks) != 1 || s.NextToken != nil {
			return errors.New("cannot describe import snapshot tasks: missing import snapshot tasks")
		}
		importTask := s.ImportSnapshotTasks[0]
		if importTask.SnapshotTaskDetail == nil || importTask.SnapshotTaskDetail.Status == nil {
			return errors.New("cannot describe import snapshot tasks: missing import snapshot task detail")
		}
		status = *importTask.SnapshotTaskDetail.Status
		if importTask.SnapshotTaskDetail.SnapshotId != nil {
			snapshot = *importTask.SnapshotTaskDetail.SnapshotId
			if snapshot != "" {
				break
			}
		}

		if status == "active" {
			select {
			case <-ctx.Done():
				return ctx.Err()

			case <-time.After(statusPollInterval):
			}
		}
	}
	if snapshot == "" {
		if steamroll {
			log.Debug(ctx, "Snapshot not determinable but the steamroller keeps going")
			return nil
		}
		return errors.New("cannot describe import snapshot tasks: missing snapshot ID")
	}
	ctx = log.WithValues(ctx, "snapshot", snapshot)

	return p.deleteSnapshot(ctx, snapshot, region, steamroll, china)
}

func (p *awsTarget) deleteSnapshot(ctx context.Context, snapshot, region string, steamroll, china bool) error {
	log.Info(ctx, "Deleting snapshot")
	err := p.environment(china).retrier.Do(ctx, "delete snapshot", func(ctx context.Context) error {
		_, inErr := p.environment(china).ec2Client.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{
			SnapshotId: &snapshot,
		}, overrideRegion(region))
		if inErr != nil {
			return fmt.Errorf("cannot delete snapshot: %w", inErr)
		}

		return nil
	})
	if err != nil {
		apiErr, ok := errors.AsType[*smithy.GenericAPIError](err)
		if steamroll && ok && apiErr.Code == "InvalidSnapshot.NotFound" {
			log.Debug(ctx, "Snapshot not found but the steamroller keeps going")
			return nil
		}
		return err
	}

	return nil
}

func (p *awsSource) Configure(rawCfg map[string]any) error {
	err := parseConfig(rawCfg, &p.srcCfg)
	if err != nil {
		return err
	}

	switch {
	case p.srcCfg.Config == "":
		return errors.New("missing config")
	case p.srcCfg.Region == "":
		return errors.New("missing region")
	case p.srcCfg.Bucket == "":
		return errors.New("missing bucket")
	}

	p.retrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
		return int(p.credsGen.Load())
	}), guard.DelegatingTimeoutPolicy{})

	err = p.base.RegisterTypeRef[credsprovider.CredsSource](p, &p.credsSource)
	if err != nil {
		return fmt.Errorf("cannot register credentials: %w", err)
	}

	return nil
}

func (*awsSource) Configurables() []module.Configurable {
	return nil
}

func (p *awsSource) Start(ctx context.Context) error {
	err := p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
		Type:   p.Type(),
		Config: p.srcCfg.Config,
		Role:   "source",
	}, p.applyCredentials)
	if err != nil {
		return fmt.Errorf("cannot acquire credentials for config %s: %w", p.srcCfg.Config, err)
	}

	return nil
}

func (p *awsSource) Stop(ctx context.Context) error {
	if p.srcCfg.Config != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.srcCfg.Config,
			Role:   "source",
		})
	}

	return nil
}

func (p *awsTarget) Configure(rawCfg map[string]any) error {
	err := parseConfig(rawCfg, &p.pubCfg)
	if err != nil {
		return err
	}

	switch {
	case p.pubCfg.Source == "":
		return errors.New("missing source")
	case p.pubCfg.Config == "":
		return errors.New("missing config")
	case p.pubCfg.Region == "":
		return errors.New("missing region")
	}

	if len(p.pubCfg.Regions) > 0 {
		if !slices.Contains(p.pubCfg.Regions, p.pubCfg.Region) {
			return fmt.Errorf("region %s missing from list of regions", p.pubCfg.Region)
		}
	}

	if p.pubCfg.ConfigChina != "" {
		if p.pubCfg.RegionChina == "" {
			return errors.New("missing region")
		}

		if len(p.pubCfg.RegionsChina) > 0 {
			if !slices.Contains(p.pubCfg.RegionsChina, p.pubCfg.RegionChina) {
				return fmt.Errorf("region %s missing from list of regions", p.pubCfg.RegionChina)
			}
		}

		p.enableChina = true
	}

	worldEnv := p.environment(false)
	worldEnv.retrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
		return int(worldEnv.credsGen.Load())
	}), guard.DelegatingTimeoutPolicy{})

	if p.enableChina {
		chinaEnv := p.environment(true)
		chinaEnv.retrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
			return int(chinaEnv.credsGen.Load())
		}), guard.DelegatingTimeoutPolicy{})
	}

	err = p.base.RegisterTypeRef[credsprovider.CredsSource](p, &p.credsSource)
	if err != nil {
		return fmt.Errorf("cannot register credentials: %w", err)
	}

	err = p.base.RegisterRef[ObjectSource](p, &p.source, p.pubCfg.Source)
	if err != nil {
		return fmt.Errorf("cannot register source: %w", err)
	}

	if p.pubCfg.SourceChina != "" {
		err = p.base.RegisterRef[MirrorObjectSource](p, &p.sourceChina, p.pubCfg.SourceChina)
		if err != nil {
			return fmt.Errorf("cannot register source: %w", err)
		}
	}

	return nil
}

func (*awsTarget) Configurables() []module.Configurable {
	return nil
}

func (p *awsTarget) Start(ctx context.Context) error {
	err := p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
		Type:   p.Type(),
		Config: p.pubCfg.Config,
		Role:   "target",
	}, func(ctx context.Context, creds map[string]any) error {
		return p.applyCredentials(ctx, creds, false)
	})
	if err != nil {
		return fmt.Errorf("cannot acquire credentials for config %s: %w", p.pubCfg.Config, err)
	}

	if p.enableChina {
		err = p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.pubCfg.ConfigChina,
			Role:   "target",
		}, func(ctx context.Context, creds map[string]any) error {
			return p.applyCredentials(ctx, creds, true)
		})
		if err != nil {
			return fmt.Errorf("cannot acquire credentials for config %s: %w", p.pubCfg.ConfigChina, err)
		}
	}

	return nil
}

func (p *awsTarget) Stop(ctx context.Context) error {
	if p.pubCfg.Config != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.pubCfg.Config,
			Role:   "target",
		})
	}

	if p.pubCfg.ConfigChina != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.pubCfg.ConfigChina,
			Role:   "target",
		})
	}

	return nil
}
