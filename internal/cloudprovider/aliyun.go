package cloudprovider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	"github.com/alibabacloud-go/ecs-20140526/v7/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	osscredentials "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/retry"
	"github.com/aliyun/credentials-go/credentials"
	"github.com/aliyun/credentials-go/credentials/providers"
	"github.com/google/uuid"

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
	aliyunImageWaitTimeout = time.Minute * 21
)

//nolint:gochecknoinits // Required for automatic registration.
func init() {
	var invalidDebug bool
	for flag := range strings.SplitSeq(os.Getenv("DEBUG"), ",") {
		switch flag {
		case "credential", "dara", "tea":
			invalidDebug = true
		}
	}

	env.Clean("ALIBABA_")
	env.Clean("DEBUG")
	env.Clean("OSS_")

	module.RegisterImpl(PublishingTargetCategory, "Aliyun", func(b *module.Base) PublishingTarget {
		return &aliyun{
			Base:         b,
			invalidDebug: invalidDebug,
		}
	})
}

func (*aliyun) Type() string {
	return "Aliyun"
}

func (*aliyun) Resources() []string {
	return []string{"aliyun:world"}
}

func (*aliyun) DestinationKeys() []string {
	return []string{"default"}
}

func (p *aliyun) PrimarySource() ObjectSource {
	return p.source
}

type aliyun struct {
	*module.Base
	nonFusableTarget
	noReplicationsTarget

	invalidDebug bool

	credsSource credsprovider.CredsSource
	source      ObjectSource

	pubCfg aliyunPublishingConfig

	world aliyunEnvironment
}

type aliyunEnvironment struct {
	credentialsProvider aliyunCredentialsProvider
	credsGen            atomic.Int64

	retrier            guard.Retrier
	storageRetrier     guard.Retrier
	uploadRetrier      guard.Retrier
	imageRetrier       guard.Retrier
	deleteImageRetrier guard.Retrier

	runtimeOptions *dara.RuntimeOptions

	ossClient  *oss.Client
	ecsClients map[string]*client.Client
}

type aliyunPublishingConfig struct {
	Source  string   `mapstructure:"source"`
	Config  string   `mapstructure:"config"`
	Region  string   `mapstructure:"region"`
	Regions []string `mapstructure:"regions,omitempty"`
	Bucket  string   `mapstructure:"bucket"`
}

func (p *aliyun) isConfigured() bool {
	environment := p.environment()

	return environment.ossClient != nil && len(environment.ecsClients) > 0
}

type aliyunOperationState struct {
	Region     string   `json:"region,omitzero"`
	Blob       string   `json:"blob,omitzero"`
	ID         string   `json:"id,omitzero"`
	ImportTask string   `json:"import_task,omitzero"`
	Snapshots  []string `json:"snapshots,omitempty"`
	Public     bool     `json:"public,omitzero"`
}

type aliyunPublishingOutput struct {
	Images []aliyunPublishedImage `yaml:"published_alicloud_images,omitempty"`
}

type aliyunPublishedImage struct {
	Region    string   `yaml:"region_id"`
	ID        string   `yaml:"image_id"`
	Image     string   `yaml:"image_name"`
	Snapshots []string `yaml:"snapshot_ids"`
}

type aliyunCredentials struct {
	AccessKey     string `mapstructure:"access_key"`
	SecretKey     string `mapstructure:"secret_key"`
	SecurityToken string `mapstructure:"security_token"`
}

type aliyunCredentialsProvider struct {
	credentials atomic.Pointer[aliyunCredentials]
}

func (p *aliyunCredentialsProvider) GetCredentials(context.Context) (osscredentials.Credentials, error) {
	creds := p.credentials.Load()
	if creds == nil {
		return osscredentials.Credentials{}, errors.New("credentials not set")
	}

	return osscredentials.Credentials{
		AccessKeyID:     creds.AccessKey,
		AccessKeySecret: creds.SecretKey,
		SecurityToken:   creds.SecurityToken,
	}, nil
}

type aliyunECSCredentialsProvider struct {
	provider *aliyunCredentialsProvider
}

func (p aliyunECSCredentialsProvider) GetCredentials() (*providers.Credentials, error) {
	creds, err := p.provider.GetCredentials(context.Background())
	if err != nil {
		return nil, err
	}

	return &providers.Credentials{
		AccessKeyId:     creds.AccessKeyID,
		AccessKeySecret: creds.AccessKeySecret,
		SecurityToken:   creds.SecurityToken,
		ProviderName:    "GL",
	}, nil
}

func (aliyunECSCredentialsProvider) GetProviderName() string {
	return "GL"
}

type aliyunConnectionErrorRetryable struct{}

func (aliyunConnectionErrorRetryable) IsErrorRetryable(err error) bool {
	return guard.IsConnectionError(err)
}

func (p *aliyun) applyCredentials(ctx context.Context, rawCreds map[string]any) error {
	var creds aliyunCredentials
	err := parseCredentials(rawCreds, &creds)
	if err != nil {
		return err
	}
	switch {
	case creds.AccessKey == "":
		return errors.New("invalid credentials: missing access key")
	case creds.SecretKey == "":
		return errors.New("invalid credentials: missing secret key")
	case creds.SecurityToken == "":
		return errors.New("invalid credentials: missing security token")
	}

	environment := p.environment()
	environment.credentialsProvider.credentials.Store(&creds)
	environment.credsGen.Add(1)

	if environment.ossClient != nil && len(environment.ecsClients) > 0 {
		return nil
	}

	ossClient := oss.NewClient(oss.LoadDefaultConfig().WithCredentialsProvider(&environment.credentialsProvider).
		WithRegion(p.pubCfg.Region).WithConnectTimeout(guard.Timeout).WithReadWriteTimeout(guard.Timeout).
		WithRetryer(retry.NewStandard(func(o *retry.RetryOptions) {
			o.MaxAttempts = guard.Retries + 1
			o.MaxBackoff = guard.RetryMaxDelay
			o.BaseDelay = guard.RetryBaseDelay
			o.ErrorRetryables = append(o.ErrorRetryables, aliyunConnectionErrorRetryable{})
		})))

	ecsCredential := credentials.FromCredentialsProvider("sts", aliyunECSCredentialsProvider{
		provider: &environment.credentialsProvider,
	})

	var transport http.RoundTripper
	transport, err = guard.NewRetryTransport()
	if err != nil {
		return err
	}

	ecsHTTPClient := aliyunHTTPClient{
		client: &http.Client{
			Transport: transport,
		},
	}

	var ecsClient *client.Client
	ecsClient, err = client.NewClient(&utils.Config{
		RegionId:   &p.pubCfg.Region,
		Credential: ecsCredential,
		HttpClient: ecsHTTPClient,
	})
	if err != nil {
		return fmt.Errorf("cannot create ecs client: %w", err)
	}

	var regions []string
	regions, err = p.listRegions(ctx, guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{}), ecsClient)
	if err != nil {
		return fmt.Errorf("cannot list regions: %w", err)
	}
	if len(p.pubCfg.Regions) > 0 {
		regions = subset(regions, p.pubCfg.Regions)
	}
	if len(regions) == 0 {
		return errors.New("no available regions")
	}
	if !slices.Contains(regions, p.pubCfg.Region) {
		return fmt.Errorf("region %s not available", p.pubCfg.Region)
	}

	ecsClients := make(map[string]*client.Client, len(regions))
	for _, region := range regions {
		if region == p.pubCfg.Region {
			ecsClients[region] = ecsClient
			continue
		}

		ecsClients[region], err = client.NewClient(&utils.Config{
			RegionId:   &region,
			Credential: ecsCredential,
			HttpClient: ecsHTTPClient,
		})
		if err != nil {
			return fmt.Errorf("cannot create client for region %s: %w", region, err)
		}
	}

	environment.ossClient = ossClient
	environment.ecsClients = ecsClients

	return nil
}

type aliyunHTTPClient struct {
	client *http.Client
}

func (c aliyunHTTPClient) Call(req *http.Request, _ *http.Transport) (*http.Response, error) {
	return c.client.Do(req)
}

func (p *aliyun) listRegions(ctx context.Context, retrier guard.Retrier, c *client.Client) ([]string, error) {
	unusableRegions := []string{
		"cn-fuzhou",
		"cn-nanjing",
	}

	log.Debug(ctx, "Describing regions")
	var r *client.DescribeRegionsResponse
	err := retrier.Do(ctx, "describe regions", func(context.Context) error {
		var inErr error
		r, inErr = c.DescribeRegionsWithOptions(&client.DescribeRegionsRequest{}, p.environment().runtimeOptions)
		if inErr != nil {
			return fmt.Errorf("cannot describe regions: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}
	if r.Body == nil {
		return nil, errors.New("cannot describe regions: missing body")
	}
	if r.Body.Regions == nil {
		return nil, errors.New("cannot describe regions: missing regions")
	}

	regions := make([]string, 0, len(r.Body.Regions.Region))
	for _, region := range r.Body.Regions.Region {
		if region == nil {
			return nil, errors.New("cannot describe regions: missing region")
		}
		if region.RegionId == nil {
			return nil, errors.New("cannot describe regions: missing region ID")
		}
		if slices.Contains(unusableRegions, *region.RegionId) {
			continue
		}

		regions = append(regions, *region.RegionId)
	}

	return regions, nil
}

func (p *aliyun) environment() *aliyunEnvironment {
	return &p.world
}

func (*aliyun) imageName(flavor, version, committish string) string {
	return fmt.Sprintf("gardenlinux-%s-%s-%.8s", flavor, version, committish)
}

func (*aliyun) architecture(arch gardenlinux.Architecture) (string, error) {
	switch arch {
	case gardenlinux.ArchitectureAMD64:
		return "x86_64", nil

	case gardenlinux.ArchitectureARM64:
		return "arm64", nil

	default:
		return "", fmt.Errorf("unknown architecture %s", arch)
	}
}

func (p *aliyun) Destinations(manifest *gardenlinux.Manifest) []Destination {
	if manifest.Platform != "ali" {
		return nil
	}

	return []Destination{{
		Target: p.Type(),
		Key:    "default",
	}}
}

func (p *aliyun) IsPublished(manifest *gardenlinux.Manifest, key string) (bool, error) {
	if !p.isConfigured() {
		return false, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	var aliyunOutput aliyunPublishingOutput
	aliyunOutput, err = publishingOutputFromManifest[aliyunPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return false, err
	}

	return len(aliyunOutput.Images) > 0, nil
}

func (p *aliyun) Publish(ctx context.Context, flavor string, manifest *gardenlinux.Manifest, key string) (PublishingOutput, error) {
	if !p.isConfigured() {
		return nil, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	pl := platform(flavor)
	if pl != "ali" {
		return nil, fmt.Errorf("invalid flavor %s for target %s", flavor, p.Type())
	}
	if pl != manifest.Platform {
		return nil, fmt.Errorf("flavor %s does not match platform %s", flavor, manifest.Platform)
	}

	image := p.imageName(flavor, manifest.Version, manifest.BuildCommittish)
	var imagePath gardenlinux.ObjectRef
	imagePath, err = manifest.ObjectRefBySuffix(".qcow2")
	if err != nil {
		return nil, fmt.Errorf("missing image: %w", err)
	}
	var arch string
	arch, err = p.architecture(manifest.Architecture)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest %s: %w", flavor, err)
	}
	region := p.pubCfg.Region
	ctx = log.WithValues(ctx, "image", image, "architecture", arch, "source", p.pubCfg.Source)

	ctx = resilience.BeginOperation(ctx, "publish/"+image+"/"+region, &aliyunOperationState{
		Region: region,
	})
	var blob string
	blob, err = p.uploadBlob(ctx, p.source, imagePath.Key, image)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot upload blob for image %s: %w", image, err))
	}

	var imageID string
	var snapshots []string
	imageID, snapshots, err = p.importImage(ctx, blob, image, arch, manifest.RequireUEFI)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot import image %s from blob %s: %w", image, blob, err))
	}

	err = p.deleteBlob(ctx, image+".qcow2")
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot delete blob %s: %w", image, err))
	}

	ecsClients := p.environment().ecsClients
	outputImages := make([]aliyunPublishedImage, 0, len(ecsClients))
	publishImages := concurrency.NewActivitySync(ctx)
	for toRegion := range ecsClients {
		publishImages.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
			ctx = log.WithValues(ctx, "region", toRegion)
			localID := imageID
			localSnapshots := snapshots
			var inErr error

			if toRegion == region {
				ctx = log.WithValues(ctx, "imageID", localID)
			} else {
				ctx = resilience.BeginOperation(ctx, "publish/"+image+"/"+toRegion, &aliyunOperationState{
					Region: toRegion,
				})
				localID, inErr = p.copyImage(ctx, image, imageID, region, toRegion)
				if inErr != nil {
					return nil, resilience.FailOperation(ctx,
						fmt.Errorf("cannot copy image %s from region %s to region %s: %w", image, region, toRegion, inErr))
				}
				ctx = log.WithValues(ctx, "imageID", localID)

				localSnapshots, inErr = p.waitForImage(ctx, localID, toRegion)
				if inErr != nil {
					return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot finalize image %s in region %s: %w", image, toRegion,
						inErr))
				}
			}

			inErr = p.makePublic(ctx, localID, toRegion, true, false)
			if inErr != nil {
				return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot make image %s in region %s public: %w", image, toRegion,
					inErr))
			}
			resilience.CompleteOperation(ctx)

			return func() error {
				outputImages = append(outputImages, aliyunPublishedImage{
					Region:    toRegion,
					ID:        localID,
					Image:     image,
					Snapshots: localSnapshots,
				})

				return nil
			}, nil
		})
	}
	err = publishImages.Wait()
	if err != nil {
		return nil, err
	}
	log.Info(ctx, "Images ready", "count", len(outputImages))

	return &aliyunPublishingOutput{
		Images: outputImages,
	}, nil
}

func (p *aliyun) uploadBlob(ctx context.Context, source ObjectSource, key, image string) (string, error) {
	ossKey := image + ".qcow2"
	ctx = log.WithValues(ctx, "bucket", p.pubCfg.Bucket, "key", key, "blob", ossKey)

	obj, err := getSeekableObject(ctx, source, key)
	if err != nil {
		return "", fmt.Errorf("cannot get blob: %w", err)
	}
	defer func() {
		_ = obj.Close()
	}()

	type sizer interface {
		Size() int64
	}

	var contentLength *int64
	s, ok := obj.(sizer)
	if ok {
		size := s.Size()
		if size >= 0 {
			contentLength = &size
		}
	}

	resilience.UpdateOperation(ctx, func(s *aliyunOperationState) *aliyunOperationState {
		s.Blob = ossKey
		return s
	})
	log.Info(ctx, "Uploading blob")
	err = p.environment().uploadRetrier.Do(ctx, "put object", func(ctx context.Context) error {
		inErr := func() error {
			_, inInErr := obj.Seek(0, io.SeekStart)
			if inInErr != nil {
				return fmt.Errorf("cannot rewind object: %w", inInErr)
			}

			_, inInErr = p.environment().ossClient.PutObject(ctx, &oss.PutObjectRequest{
				Bucket:        &p.pubCfg.Bucket,
				Key:           &ossKey,
				Body:          obj,
				ContentLength: contentLength,
			})

			return inInErr
		}()
		if inErr != nil {
			return fmt.Errorf("cannot put object %s in bucket %s: %w", ossKey, p.pubCfg.Bucket, inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	log.Debug(ctx, "Blob uploaded")

	err = obj.Close()
	if err != nil {
		return "", fmt.Errorf("cannot close blob: %w", err)
	}

	return ossKey, nil
}

func (p *aliyun) importImage(ctx context.Context, blob, image, arch string, requireUEFI bool) (string, []string, error) {
	ctx = log.WithValues(ctx, "blob", blob, "region", p.pubCfg.Region)

	var bootMode *string
	if requireUEFI || arch == "arm64" {
		bootMode = new("UEFI")
	}

	log.Info(ctx, "Importing image")
	clientToken := uuid.NewString()
	var r *client.ImportImageResponse
	err := p.environment().retrier.Do(ctx, "import image", func(context.Context) error {
		var inErr error
		r, inErr = p.environment().ecsClients[p.pubCfg.Region].ImportImageWithOptions(&client.ImportImageRequest{
			Architecture: &arch,
			BootMode:     bootMode,
			ClientToken:  &clientToken,
			DiskDeviceMapping: []*client.ImportImageRequestDiskDeviceMapping{
				{
					DiskImageSize: new(int32(20)),
					Format:        new("qcow2"),
					OSSBucket:     &p.pubCfg.Bucket,
					OSSObject:     &blob,
				},
			},
			Features: &client.ImportImageRequestFeatures{
				NvmeSupport: new("supported"),
			},
			ImageName: &image,
			RegionId:  &p.pubCfg.Region,
		}, p.environment().runtimeOptions)
		if inErr != nil {
			return fmt.Errorf("cannot import image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", nil, err
	}
	if r.Body == nil {
		return "", nil, errors.New("cannot import image: missing body")
	}
	if r.Body.ImageId == nil {
		return "", nil, errors.New("cannot import image: missing image ID")
	}
	if r.Body.TaskId == nil {
		return "", nil, errors.New("cannot import image: missing import task ID")
	}
	imageID := *r.Body.ImageId
	importTaskID := *r.Body.TaskId
	resilience.UpdateOperation(ctx, func(s *aliyunOperationState) *aliyunOperationState {
		s.ID = imageID
		s.ImportTask = importTaskID
		return s
	})
	ctx = log.WithValues(ctx, "imageID", imageID, "importTaskID", importTaskID)

	var snapshots []string
	snapshots, err = p.waitForImage(ctx, imageID, p.pubCfg.Region)
	if err != nil {
		return "", nil, err
	}
	resilience.UpdateOperation(ctx, func(s *aliyunOperationState) *aliyunOperationState {
		s.ImportTask = ""
		return s
	})
	log.Debug(ctx, "Image ready")

	return imageID, snapshots, nil
}

func (p *aliyun) deleteBlob(ctx context.Context, blob string) error {
	ctx = log.WithValues(ctx, "bucket", p.pubCfg.Bucket, "blob", blob)

	log.Info(ctx, "Deleting blob")
	err := p.environment().storageRetrier.Do(ctx, "delete object", func(ctx context.Context) error {
		_, inErr := p.environment().ossClient.DeleteObject(ctx, &oss.DeleteObjectRequest{
			Bucket: &p.pubCfg.Bucket,
			Key:    &blob,
		})
		if inErr != nil {
			return fmt.Errorf("cannot delete object %s in bucket %s: %w", blob, p.pubCfg.Bucket, inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}
	resilience.UpdateOperation(ctx, func(s *aliyunOperationState) *aliyunOperationState {
		s.Blob = ""
		return s
	})

	return nil
}

func (p *aliyun) copyImage(ctx context.Context, image, imageID, region, toRegion string) (string, error) {
	log.Info(ctx, "Copying image")
	clientToken := uuid.NewString()
	var r *client.CopyImageResponse
	err := p.environment().retrier.Do(ctx, "copy image", func(context.Context) error {
		var inErr error
		r, inErr = p.environment().ecsClients[region].CopyImageWithOptions(&client.CopyImageRequest{
			ClientToken:          &clientToken,
			DestinationImageName: &image,
			DestinationRegionId:  &toRegion,
			ImageId:              &imageID,
			RegionId:             &region,
		}, p.environment().runtimeOptions)
		if inErr != nil {
			return fmt.Errorf("cannot copy image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	if r.Body == nil {
		return "", errors.New("cannot copy image: missing body")
	}
	if r.Body.ImageId == nil {
		return "", errors.New("cannot copy image: missing image ID")
	}
	toImageID := *r.Body.ImageId
	resilience.UpdateOperation(ctx, func(s *aliyunOperationState) *aliyunOperationState {
		s.ID = toImageID
		return s
	})

	return toImageID, nil
}

func (p *aliyun) waitForImage(ctx context.Context, imageID, region string) ([]string, error) {
	var snapshots []string
	log.Debug(ctx, "Describing images")
	err := p.environment().imageRetrier.Do(ctx, "wait for image", func(ctx context.Context) error {
		var status string
		for status != "Available" {
			image, inErr := p.describeImage(ctx, imageID, region)
			if inErr != nil {
				return fmt.Errorf("cannot describe image: %w", inErr)
			}
			if image != nil {
				if image.Status == nil {
					return errors.New("cannot describe image: missing status")
				}
				status = *image.Status

				imageSnapshots := p.imageSnapshots(image)
				if !slices.Equal(imageSnapshots, snapshots) {
					snapshots = imageSnapshots
					resilience.UpdateOperation(ctx, func(s *aliyunOperationState) *aliyunOperationState {
						s.Snapshots = imageSnapshots
						return s
					})
				}
			}

			if status != "Available" {
				if status != "" && status != "Creating" && status != "Waiting" {
					return fmt.Errorf("invalid image status: expected Creating, Waiting or Available, got %q", status)
				}

				select {
				case <-ctx.Done():
					return ctx.Err()

				case <-time.After(statusPollInterval):
				}
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return snapshots, nil
}

func (p *aliyun) describeImage(ctx context.Context, imageID, region string) (*client.DescribeImagesResponseBodyImagesImage, error) {
	var r *client.DescribeImagesResponse
	err := p.environment().retrier.Do(ctx, "describe images", func(context.Context) error {
		var inErr error
		r, inErr = p.environment().ecsClients[region].DescribeImagesWithOptions(&client.DescribeImagesRequest{
			ImageId:  &imageID,
			RegionId: &region,
			Status:   new("Creating,Waiting,Available,UnAvailable,CreateFailed,Deprecated"),
		}, p.environment().runtimeOptions)
		if inErr != nil {
			return inErr
		}

		return nil
	})
	if err != nil {
		return nil, err
	}
	if r.Body == nil {
		return nil, errors.New("missing body")
	}
	if r.Body.Images == nil || len(r.Body.Images.Image) > 1 {
		return nil, errors.New("missing images")
	}
	if len(r.Body.Images.Image) == 0 {
		return nil, nil
	}
	if r.Body.Images.Image[0] == nil {
		return nil, errors.New("missing image")
	}

	return r.Body.Images.Image[0], nil
}

func (*aliyun) imageSnapshots(image *client.DescribeImagesResponseBodyImagesImage) []string {
	if image.DiskDeviceMappings == nil {
		return nil
	}

	snapshots := make([]string, 0, len(image.DiskDeviceMappings.DiskDeviceMapping))
	for _, mapping := range image.DiskDeviceMappings.DiskDeviceMapping {
		if mapping != nil && mapping.SnapshotId != nil && *mapping.SnapshotId != "" {
			snapshots = append(snapshots, *mapping.SnapshotId)
		}
	}

	return snapshots
}

func (p *aliyun) makePublic(ctx context.Context, imageID, region string, public, steamroll bool) error {
	ctx = log.WithValues(ctx, "public", public)
	log.Debug(ctx, "Modifying image share permission")
	err := p.environment().retrier.Do(ctx, "modify image share permission", func(context.Context) error {
		_, inErr := p.environment().ecsClients[region].ModifyImageSharePermissionWithOptions(&client.ModifyImageSharePermissionRequest{
			ImageId:  &imageID,
			IsPublic: &public,
			RegionId: &region,
		}, p.environment().runtimeOptions)
		if inErr != nil {
			code := p.errorCode(inErr)
			if (public && code == "Image.Public") || (!public && code == "Image.NotPublic") {
				return nil
			}

			sdkErr, ok := errors.AsType[*tea.SDKError](inErr)
			if steamroll && ok && sdkErr.StatusCode != nil && *sdkErr.StatusCode == http.StatusNotFound {
				log.Debug(ctx, "Image not found but the steamroller keeps going")
				return nil
			}

			return fmt.Errorf("cannot modify share permission: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}
	resilience.UpdateOperation(ctx, func(s *aliyunOperationState) *aliyunOperationState {
		s.Public = public
		return s
	})

	return nil
}

func (p *aliyun) ImageAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".qcow2")
}

func (p *aliyun) RootfsAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".tar")
}

func (*aliyun) Reversible(_ *gardenlinux.Manifest, key string) (bool, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (p *aliyun) Unpublish(ctx context.Context, manifest *gardenlinux.Manifest, key string, steamroll bool) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return err
	}

	if manifest.Platform != "ali" {
		return fmt.Errorf("invalid manifest: invalid platform %s for target %s", manifest.Platform, p.Type())
	}

	var pubOut aliyunPublishingOutput
	pubOut, err = publishingOutputFromManifest[aliyunPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if len(pubOut.Images) == 0 {
		return errors.New("invalid manifest: missing published images")
	}

	removeImages := concurrency.NewActivity(ctx)
	for _, img := range pubOut.Images {
		if p.environment().ecsClients[img.Region] == nil {
			return fmt.Errorf("image ID %s in unknown region %s", img.ID, img.Region)
		}

		removeImages.Go(func(ctx context.Context) error {
			ctx = log.WithValues(ctx, "imageID", img.ID, "region", img.Region)

			inErr := p.unpublishAndDeleteImage(ctx, img, steamroll)
			if inErr != nil {
				return fmt.Errorf("cannot delete image ID %s in region %s: %w", img.ID, img.Region, inErr)
			}

			return nil
		})
	}
	return removeImages.Wait()
}

func (p *aliyun) unpublishAndDeleteImage(ctx context.Context, img aliyunPublishedImage, steamroll bool) error {
	log.Debug(ctx, "Describing images")
	image, err := p.describeImage(ctx, img.ID, img.Region)
	if err != nil {
		return fmt.Errorf("cannot describe image: %w", err)
	}
	if image == nil {
		if steamroll {
			log.Debug(ctx, "Image not found but the steamroller keeps going")
			err = p.deleteSnapshots(ctx, img.Snapshots, img.Region)
			if err != nil {
				return fmt.Errorf("cannot delete snapshots: %w", err)
			}

			return nil
		}

		return errors.New("missing image")
	}
	if image.IsPublic == nil {
		return errors.New("cannot describe image: missing status")
	}
	if !*image.IsPublic && !steamroll {
		return errors.New("image not public")
	}

	err = p.makePublic(ctx, img.ID, img.Region, false, steamroll)
	if err != nil {
		return fmt.Errorf("cannot make image not public: %w", err)
	}

	err = p.deleteImage(ctx, img.ID, img.Region)
	if err != nil {
		return fmt.Errorf("cannot delete image: %w", err)
	}

	err = p.deleteSnapshots(ctx, img.Snapshots, img.Region)
	if err != nil {
		return fmt.Errorf("cannot delete snapshots: %w", err)
	}

	return nil
}

type aliyunBlockedDeleteError struct{}

func (*aliyunBlockedDeleteError) Error() string {
	return "image deletion blocked"
}

type aliyunBlockedDeleteAwarePolicy struct {
	policy guard.RetryPolicy
}

func (p aliyunBlockedDeleteAwarePolicy) Begin() guard.RetryDecider {
	return &aliyunBlockedDeleteAwareDecider{
		decider: p.policy.Begin(),
	}
}

type aliyunBlockedDeleteAwareDecider struct {
	decider guard.RetryDecider
}

func (d *aliyunBlockedDeleteAwareDecider) NextRetry(err error) (time.Duration, bool) {
	_, ok := errors.AsType[*aliyunBlockedDeleteError](err)
	if ok {
		return guard.RetryBaseDelay, true
	}

	return d.decider.NextRetry(err)
}

func (p *aliyun) deleteImage(ctx context.Context, imageID, region string) error {
	log.Info(ctx, "Deleting image")
	return p.environment().deleteImageRetrier.Do(ctx, "delete image", func(context.Context) error {
		_, inErr := p.environment().ecsClients[region].DeleteImageWithOptions(&client.DeleteImageRequest{
			ImageId:  &imageID,
			RegionId: &region,
		}, p.environment().runtimeOptions)
		if inErr != nil {
			if p.errorCode(inErr) != "OperationDenied.ImageCopying" {
				return fmt.Errorf("cannot delete image: %w", inErr)
			}

			cancelErr := p.cancelCopyImage(ctx, imageID, region)
			if cancelErr != nil {
				return fmt.Errorf("cannot delete image: %w", errors.Join(inErr, cancelErr))
			}

			return &aliyunBlockedDeleteError{}
		}

		return nil
	})
}

func (*aliyun) errorCode(err error) string {
	sdkErr, ok := errors.AsType[*tea.SDKError](err)
	if !ok || sdkErr.Code == nil {
		return ""
	}

	return *sdkErr.Code
}

func (p *aliyun) cancelCopyImage(ctx context.Context, imageID, region string) error {
	log.Debug(ctx, "Cancelling image copy")
	_, err := p.environment().ecsClients[region].CancelCopyImageWithOptions(&client.CancelCopyImageRequest{
		ImageId:  &imageID,
		RegionId: &region,
	}, p.environment().runtimeOptions)
	if err != nil {
		switch p.errorCode(err) {
		case "InvalidImageId.NotFound", "IncorrectImageStatus":
			return nil
		}

		return fmt.Errorf("cannot cancel image copy: %w", err)
	}

	return nil
}

func (p *aliyun) cancelImportTask(ctx context.Context, importTaskID, region string) error {
	ctx = log.WithValues(ctx, "importTaskID", importTaskID)

	log.Debug(ctx, "Cancelling task")
	err := p.environment().retrier.Do(ctx, "cancel task", func(context.Context) error {
		_, inErr := p.environment().ecsClients[region].CancelTaskWithOptions(&client.CancelTaskRequest{
			RegionId: &region,
			TaskId:   &importTaskID,
		}, p.environment().runtimeOptions)
		if inErr != nil {
			switch p.errorCode(inErr) {
			case "InvalidTaskId.NotFound", "InvalidTaskId.IncorrectTaskStatus":
				return nil
			}

			return fmt.Errorf("cannot cancel task: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

func (p *aliyun) deleteSnapshots(ctx context.Context, snapshots []string, region string) error {
	for _, snapshot := range slices.Compact(slices.Sorted(slices.Values(snapshots))) {
		snapshotCtx := log.WithValues(ctx, "snapshot", snapshot)

		log.Info(snapshotCtx, "Deleting snapshot")
		err := p.environment().retrier.Do(snapshotCtx, "delete snapshot", func(context.Context) error {
			_, inErr := p.environment().ecsClients[region].DeleteSnapshotWithOptions(&client.DeleteSnapshotRequest{
				SnapshotId: &snapshot,
				Force:      new(true),
			}, p.environment().runtimeOptions)
			if inErr != nil {
				if p.errorCode(inErr) == "InvalidSnapshotId.NotFound" {
					return nil
				}

				return fmt.Errorf("cannot delete snapshot %s: %w", snapshot, inErr)
			}

			return nil
		})
		if err != nil {
			return err
		}
	}

	return nil
}

func (p *aliyun) RollbackDomain() string {
	if !p.isConfigured() {
		return ""
	}

	return "aliyun"
}

func (p *aliyun) Rollback(ctx context.Context, operations map[string]resilience.Operation) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	rollbackTasks := concurrency.NewActivity(ctx)
	for _, op := range operations {
		state, err := resilience.ParseOperationState[*aliyunOperationState](op.State)
		if err != nil {
			return err
		}

		if state.Region == "" {
			continue
		}

		if state.Blob != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "region", state.Region)

				inErr := p.deleteBlob(ctx, state.Blob)
				if inErr != nil {
					return fmt.Errorf("cannot delete blob %s: %w", state.Blob, inErr)
				}

				return nil
			})
		}

		if state.ID != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "region", state.Region, "imageID", state.ID)

				if p.environment().ecsClients[state.Region] == nil {
					return fmt.Errorf("image ID %s in unknown region %s", state.ID, state.Region)
				}

				log.Debug(ctx, "Describing images")
				image, inErr := p.describeImage(ctx, state.ID, state.Region)
				if inErr != nil {
					return fmt.Errorf("cannot describe image ID %s in region %s: %w", state.ID, state.Region, inErr)
				}

				snapshots := state.Snapshots
				if image != nil {
					snapshots = slices.Concat(state.Snapshots, p.imageSnapshots(image))
				}

				if state.ImportTask != "" {
					inErr = p.cancelImportTask(ctx, state.ImportTask, state.Region)
					if inErr != nil {
						return fmt.Errorf("cannot cancel import task %s in region %s: %w", state.ImportTask, state.Region, inErr)
					}
				}

				if state.Public {
					inErr = p.makePublic(ctx, state.ID, state.Region, false, true)
					if inErr != nil {
						return fmt.Errorf("cannot make image ID %s in region %s not public: %w", state.ID, state.Region, inErr)
					}
				}

				inErr = p.deleteImage(ctx, state.ID, state.Region)
				if inErr != nil {
					return fmt.Errorf("cannot delete image ID %s in region %s: %w", state.ID, state.Region, inErr)
				}

				if len(snapshots) > 0 {
					inErr = p.deleteSnapshots(ctx, snapshots, state.Region)
					if inErr != nil {
						return fmt.Errorf("cannot delete snapshots of image ID %s in region %s: %w", state.ID, state.Region, inErr)
					}
				}

				return nil
			})
		}
	}
	return rollbackTasks.Wait()
}

func (p *aliyun) Configure(rawCfg map[string]any) error {
	if p.invalidDebug {
		return errors.New("invalid DEBUG")
	}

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
	case p.pubCfg.Bucket == "":
		return errors.New("missing bucket")
	}

	if len(p.pubCfg.Regions) > 0 {
		if !slices.Contains(p.pubCfg.Regions, p.pubCfg.Region) {
			return fmt.Errorf("region %s missing from list of regions", p.pubCfg.Region)
		}
	}

	environment := p.environment()
	environment.runtimeOptions = &dara.RuntimeOptions{}
	environment.retrier = guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{})
	environment.storageRetrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
		return int(environment.credsGen.Load())
	}), guard.DelegatingTimeoutPolicy{})
	environment.uploadRetrier = guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{})
	environment.imageRetrier = guard.NewRetrier(guard.DelegatingRetryPolicy{}, guard.NewCustomTimeoutPolicy(aliyunImageWaitTimeout))
	environment.deleteImageRetrier = guard.NewRetrier(aliyunBlockedDeleteAwarePolicy{
		policy: guard.CountingRetryPolicy{},
	}, guard.DelegatingTimeoutPolicy{})

	err = module.RegisterTypeRef[credsprovider.CredsSource](p.Base, p, &p.credsSource)
	if err != nil {
		return fmt.Errorf("cannot register credentials: %w", err)
	}

	err = module.RegisterRef[ObjectSource](p.Base, p, &p.source, p.pubCfg.Source)
	if err != nil {
		return fmt.Errorf("cannot register source: %w", err)
	}

	return nil
}

func (*aliyun) Configurables() []module.Configurable {
	return nil
}

func (p *aliyun) Start(ctx context.Context) error {
	err := p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
		Type:   p.Type(),
		Config: p.pubCfg.Config,
		Role:   "target",
	}, p.applyCredentials)
	if err != nil {
		return fmt.Errorf("cannot acquire credentials for config %s: %w", p.pubCfg.Config, err)
	}

	return nil
}

func (p *aliyun) Stop(ctx context.Context) error {
	if p.pubCfg.Config != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.pubCfg.Config,
			Role:   "target",
		})
	}

	return nil
}
