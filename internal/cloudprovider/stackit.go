package cloudprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/stackitcloud/stackit-sdk-go/core/clients"
	"github.com/stackitcloud/stackit-sdk-go/core/config"
	"github.com/stackitcloud/stackit-sdk-go/core/oapierror"
	iaas "github.com/stackitcloud/stackit-sdk-go/services/iaas/v2api"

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
	stackitImageWaitTimeout = time.Minute * 7
)

//nolint:gochecknoinits // Required for automatic registration.
func init() {
	env.Clean("STACKIT_")

	module.RegisterImpl(PublishingTargetCategory, "StackIT", func(b *module.Base) PublishingTarget {
		return &stackit{
			Base: b,
		}
	})
}

func (*stackit) Type() string {
	return "StackIT"
}

func (*stackit) Resources() []string {
	return []string{"stackit:all"}
}

func (*stackit) DestinationKeys() []string {
	return []string{"default"}
}

func (p *stackit) PrimarySource() ObjectSource {
	return p.source
}

type stackit struct {
	*module.Base
	nonFusableTarget
	noReplicationsTarget

	credsSource credsprovider.CredsSource
	source      ObjectSource

	pubCfg stackitPublishingConfig

	world stackitEnvironment
}

type stackitPublishingConfig struct {
	Source  string   `mapstructure:"source"`
	Config  string   `mapstructure:"config"`
	Regions []string `mapstructure:"regions"`
	Test    bool     `mapstructure:"test,omitzero"`
}

type stackitEnvironment struct {
	transport http.RoundTripper

	roundTripper stackitRoundTripper

	retrier       guard.Retrier
	uploadRetrier guard.Retrier
	imageRetrier  guard.Retrier

	uploadClient *http.Client
	client       *iaas.APIClient
}

func (p *stackit) isConfigured() bool {
	environment := p.environment()

	return environment.client != nil && environment.uploadClient != nil
}

type stackitOperationState struct {
	Region       string `json:"region,omitzero"`
	PublishToken string `json:"publish_token,omitzero"`
	ID           string `json:"id,omitzero"`
}

type stackitPublishingOutput struct {
	Images []stackitPublishedImage `yaml:"published_stackit_images,omitempty"`
}

type stackitPublishedImage struct {
	Region string `yaml:"region_name"`
	ID     string `yaml:"image_id"`
	Image  string `yaml:"image_name"`
}

type stackitCredentials struct {
	ProjectID         string `mapstructure:"project_id"`
	ServiceAccountKey string `mapstructure:"service_account_key"`
}

type stackitRoundTripper struct {
	auth atomic.Pointer[stackitAuth]
}

func (t *stackitRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	a := t.auth.Load()
	if a == nil {
		return nil, errors.New("credentials not set")
	}

	return a.RoundTrip(req)
}

func (t *stackitRoundTripper) projectID() string {
	a := t.auth.Load()
	if a == nil {
		return ""
	}

	return a.projectID
}

type stackitAuth struct {
	projectID string
	transport http.RoundTripper
}

func (a *stackitAuth) RoundTrip(req *http.Request) (*http.Response, error) {
	return a.transport.RoundTrip(req)
}

func (p *stackit) applyCredentials(_ context.Context, rawCreds map[string]any) error {
	var creds stackitCredentials
	err := parseCredentials(rawCreds, &creds)
	if err != nil {
		return err
	}
	switch {
	case creds.ProjectID == "":
		return errors.New("invalid credentials: missing project ID")
	case creds.ServiceAccountKey == "":
		return errors.New("invalid credentials: missing service account key")
	}

	var serviceAccountKey clients.ServiceAccountKeyResponse
	err = json.Unmarshal([]byte(creds.ServiceAccountKey), &serviceAccountKey)
	if err != nil {
		return fmt.Errorf("cannot parse service account key: %w", err)
	}
	if serviceAccountKey.Credentials == nil || serviceAccountKey.Credentials.PrivateKey == nil ||
		*serviceAccountKey.Credentials.PrivateKey == "" {
		return errors.New("invalid credentials: missing private key")
	}

	environment := p.environment()

	authTransport := &clients.KeyFlow{}
	err = authTransport.Init(&clients.KeyFlowConfig{
		ServiceAccountKey: &serviceAccountKey,
		PrivateKey:        *serviceAccountKey.Credentials.PrivateKey,
		HTTPTransport:     environment.transport,
		AuthHTTPClient: &http.Client{
			Transport: environment.transport,
		},
	})
	if err != nil {
		return fmt.Errorf("cannot create transport: %w", err)
	}

	environment.roundTripper.auth.Store(&stackitAuth{
		projectID: creds.ProjectID,
		transport: authTransport,
	})

	if environment.uploadClient != nil && environment.client != nil {
		return nil
	}

	uploadClient := &http.Client{
		Transport: environment.transport,
	}

	var client *iaas.APIClient
	client, err = iaas.NewAPIClient(config.WithCustomAuth(&environment.roundTripper))
	if err != nil {
		return fmt.Errorf("cannot create client: %w", err)
	}

	environment.uploadClient = uploadClient
	environment.client = client

	return nil
}

func (p *stackit) environment() *stackitEnvironment {
	return &p.world
}

func (p *stackit) imageName(flavor, version, committish string) string {
	if p.pubCfg.Test {
		flavor += "-test"
	}
	return fmt.Sprintf("gardenlinux-%s-%s-%.8s", flavor, version, committish)
}

func (*stackit) architecture(arch gardenlinux.Architecture) (string, error) {
	switch arch {
	case gardenlinux.ArchitectureAMD64:
		return "x86", nil

	case gardenlinux.ArchitectureARM64:
		return "arm64", nil

	default:
		return "", fmt.Errorf("unknown architecture %s", arch)
	}
}

func (p *stackit) Destinations(manifest *gardenlinux.Manifest) []Destination {
	if manifest.Platform != "stackit" {
		return nil
	}

	return []Destination{{
		Target: p.Type(),
		Key:    "default",
	}}
}

func (p *stackit) IsPublished(manifest *gardenlinux.Manifest, key string) (bool, error) {
	if !p.isConfigured() {
		return false, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	var stackitOutput stackitPublishingOutput
	stackitOutput, err = publishingOutputFromManifest[stackitPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return false, err
	}

	return len(stackitOutput.Images) > 0, nil
}

func (p *stackit) Publish(ctx context.Context, flavor string, manifest *gardenlinux.Manifest, key string) (PublishingOutput, error) {
	if !p.isConfigured() {
		return nil, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	pl := platform(flavor)
	if pl != "stackit" {
		return nil, fmt.Errorf("invalid flavor %s for target %s", flavor, p.Type())
	}
	if pl != manifest.Platform {
		return nil, fmt.Errorf("flavor %s does not match platform %s", flavor, manifest.Platform)
	}

	image := p.imageName(flavor, manifest.Version, manifest.BuildCommittish)
	var imagePath gardenlinux.ObjectRef
	imagePath, err = manifest.ObjectRefBySuffix(".raw")
	if err != nil {
		return nil, fmt.Errorf("missing image: %w", err)
	}

	var arch string
	arch, err = p.architecture(manifest.Architecture)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest %s: %w", flavor, err)
	}

	ctx = log.WithValues(ctx, "image", image, "architecture", arch, "source", p.pubCfg.Source, "project",
		p.environment().roundTripper.projectID())

	outputImages := make([]stackitPublishedImage, 0, len(p.pubCfg.Regions))
	publishImages := concurrency.NewActivitySync(ctx)
	for _, region := range p.pubCfg.Regions {
		publishImages.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
			ctx = log.WithValues(ctx, "region", region)

			publishToken := uuid.NewString()
			ctx = resilience.BeginOperation(ctx, "publish/"+image+"/"+region, &stackitOperationState{
				Region:       region,
				PublishToken: publishToken,
			})
			imageID, uploadURL, inErr := p.createImage(ctx, region, publishToken, image, arch, manifest.RequireUEFI, manifest.SecureBoot)
			if inErr != nil {
				return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot create image for region %s: %w", region, inErr))
			}
			ctx = log.WithValues(ctx, "imageID", imageID)

			inErr = p.putImageData(ctx, uploadURL, p.source, imagePath.Key)
			if inErr != nil {
				return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot upload image ID %s in region %s: %w", imageID, region, inErr))
			}

			inErr = p.waitForImage(ctx, region, imageID)
			if inErr != nil {
				return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot finalize image ID %s in region %s: %w", imageID, region,
					inErr))
			}
			resilience.CompleteOperation(ctx)

			return func() error {
				outputImages = append(outputImages, stackitPublishedImage{
					Region: region,
					ID:     imageID,
					Image:  image,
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

	return &stackitPublishingOutput{
		Images: outputImages,
	}, nil
}

func (p *stackit) createImage(ctx context.Context, region, publishToken, image, arch string, requireUEFI, secureBoot bool) (string, string,
	error,
) {
	var uefi *bool
	if requireUEFI {
		uefi = new(true)
	}

	payload := iaas.CreateImagePayload{
		Config: &iaas.ImageConfig{
			Architecture: new(arch),
			SecureBoot:   new(secureBoot),
			Uefi:         uefi,
		},
		DiskFormat: "raw",
		Labels: map[string]any{
			"publish_token": publishToken,
		},
		Name: image,
	}

	log.Info(ctx, "Creating image")
	var r *iaas.ImageCreateResponse
	err := p.environment().retrier.Do(ctx, "create image", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.environment().client.DefaultAPI.CreateImage(ctx, p.environment().roundTripper.projectID(),
			region).CreateImagePayload(payload).Execute()
		if inErr != nil {
			return fmt.Errorf("cannot create image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", "", err
	}
	resilience.UpdateOperation(ctx, func(s *stackitOperationState) *stackitOperationState {
		s.ID = r.Id
		return s
	})
	ctx = log.WithValues(ctx, "imageID", r.Id)

	err = p.removePublishToken(ctx, region, r.Id)
	if err != nil {
		return "", "", fmt.Errorf("cannot remove publish token from image ID %s: %w", r.Id, err)
	}

	err = p.deleteImages(ctx, region, publishToken)
	if err != nil {
		return "", "", fmt.Errorf("cannot delete images with publish token %s: %w", publishToken, err)
	}
	resilience.UpdateOperation(ctx, func(s *stackitOperationState) *stackitOperationState {
		s.PublishToken = ""
		return s
	})

	return r.Id, r.UploadUrl, nil
}

func (p *stackit) removePublishToken(ctx context.Context, region, imageID string) error {
	log.Debug(ctx, "Updating image")
	return p.environment().retrier.Do(ctx, "update image", func(ctx context.Context) error {
		_, inErr := p.environment().client.DefaultAPI.UpdateImage(ctx, p.environment().roundTripper.projectID(), region,
			imageID).UpdateImagePayload(iaas.UpdateImagePayload{
			Labels: map[string]any{
				"publish_token": nil,
			},
		}).Execute()
		if inErr != nil {
			return fmt.Errorf("cannot update image: %w", inErr)
		}

		return nil
	})
}

func (p *stackit) putImageData(ctx context.Context, uploadURL string, source ObjectSource, key string) error {
	ctx = log.WithValues(ctx, "key", key)

	properties, err := source.GetProperties(ctx, key)
	if err != nil {
		return fmt.Errorf("cannot get object properties: %w", err)
	}

	var obj io.ReadSeekCloser
	obj, err = getSeekableObject(ctx, source, key)
	if err != nil {
		return fmt.Errorf("cannot get object: %w", err)
	}
	defer func() {
		_ = obj.Close()
	}()

	log.Debug(ctx, "Uploading image data")
	err = p.environment().uploadRetrier.Do(ctx, "upload image", func(ctx context.Context) error {
		_, inErr := obj.Seek(0, io.SeekStart)
		if inErr != nil {
			return fmt.Errorf("cannot rewind object: %w", inErr)
		}

		var req *http.Request
		req, inErr = http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, obj)
		if inErr != nil {
			return fmt.Errorf("cannot create upload request: %w", inErr)
		}

		req.Header.Set("Content-Type", "application/octet-stream")
		req.ContentLength = properties.Size

		var resp *http.Response
		resp, inErr = p.environment().uploadClient.Do(req)
		if inErr != nil {
			return fmt.Errorf("cannot upload image data: %w", inErr)
		}
		defer func() {
			_ = resp.Body.Close()
		}()

		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return fmt.Errorf("invalid response status: expected 2xx, got %d", resp.StatusCode)
		}

		inErr = resp.Body.Close()
		if inErr != nil {
			return fmt.Errorf("cannot close response body: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	err = obj.Close()
	if err != nil {
		return fmt.Errorf("cannot close object: %w", err)
	}

	return nil
}

func (p *stackit) waitForImage(ctx context.Context, region, imageID string) error {
	log.Debug(ctx, "Getting image")
	return p.environment().imageRetrier.Do(ctx, "wait for image", func(ctx context.Context) error {
		var status string
		for status != "AVAILABLE" {
			var img *iaas.Image
			inErr := p.environment().retrier.Do(ctx, "get image", func(ctx context.Context) error {
				var inInErr error
				img, inInErr = p.environment().client.DefaultAPI.GetImage(ctx, p.environment().roundTripper.projectID(), region,
					imageID).Execute()
				if inInErr != nil {
					return fmt.Errorf("cannot get image ID %s in region %s: %w", imageID, region, inInErr)
				}

				return nil
			})
			if inErr != nil {
				return inErr
			}
			status = img.GetStatus()

			if status != "AVAILABLE" {
				if status != "CREATING" {
					return fmt.Errorf("invalid image status: expected CREATING or AVAILABLE, got %q", status)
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
}

func (p *stackit) ImageAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".raw")
}

func (p *stackit) RootfsAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".tar")
}

func (*stackit) Reversible(_ *gardenlinux.Manifest, key string) (bool, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (p *stackit) Unpublish(ctx context.Context, manifest *gardenlinux.Manifest, key string, steamroll bool) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return err
	}

	if manifest.Platform != "stackit" {
		return fmt.Errorf("invalid manifest: invalid platform %s for target %s", manifest.Platform, p.Type())
	}

	var pubOut *stackitPublishingOutput
	pubOut, err = publishingOutputFromManifest[*stackitPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if pubOut == nil || len(pubOut.Images) == 0 {
		return errors.New("invalid manifest: missing published images")
	}

	removeImages := concurrency.NewActivity(ctx)
	for _, img := range pubOut.Images {
		removeImages.Go(func(ctx context.Context) error {
			ctx = log.WithValues(ctx, "region", img.Region, "imageID", img.ID)

			exists, inErr := p.imageExists(ctx, img.Region, img.ID)
			if inErr != nil {
				return fmt.Errorf("cannot check existence of image ID %s in region %s: %w", img.ID, img.Region, inErr)
			}

			if !exists {
				if steamroll {
					log.Debug(ctx, "Image not found but the steamroller keeps going")
					return nil
				}

				return fmt.Errorf("missing image ID %s in region %s", img.ID, img.Region)
			}

			inErr = p.deleteImage(ctx, img.Region, img.ID)
			if inErr != nil {
				return fmt.Errorf("cannot delete image ID %s in region %s: %w", img.ID, img.Region, inErr)
			}

			return nil
		})
	}
	return removeImages.Wait()
}

func (p *stackit) imageExists(ctx context.Context, region, imageID string) (bool, error) {
	log.Debug(ctx, "Getting image")
	var exists bool
	err := p.environment().retrier.Do(ctx, "get image", func(ctx context.Context) error {
		_, inErr := p.environment().client.DefaultAPI.GetImage(ctx, p.environment().roundTripper.projectID(), region, imageID).Execute()
		if inErr != nil {
			apiErr, ok := errors.AsType[*oapierror.GenericOpenAPIError](inErr)
			if ok && apiErr.StatusCode == http.StatusNotFound {
				return nil
			}

			return fmt.Errorf("cannot get image: %w", inErr)
		}

		exists = true

		return nil
	})
	if err != nil {
		return false, err
	}

	return exists, nil
}

func (p *stackit) deleteImage(ctx context.Context, region, imageID string) error {
	log.Info(ctx, "Deleting image")
	return p.environment().retrier.Do(ctx, "delete image", func(ctx context.Context) error {
		inErr := p.environment().client.DefaultAPI.DeleteImage(ctx, p.environment().roundTripper.projectID(), region, imageID).Execute()
		if inErr != nil {
			apiErr, ok := errors.AsType[*oapierror.GenericOpenAPIError](inErr)
			if ok && apiErr.StatusCode == http.StatusNotFound {
				return nil
			}

			return fmt.Errorf("cannot delete image: %w", inErr)
		}

		return nil
	})
}

func (p *stackit) RollbackDomain() string {
	if !p.isConfigured() {
		return ""
	}

	return "stackit"
}

func (p *stackit) Rollback(ctx context.Context, operations map[string]resilience.Operation) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	rollbackTasks := concurrency.NewActivity(ctx)
	for _, op := range operations {
		state, err := resilience.ParseOperationState[*stackitOperationState](op.State)
		if err != nil {
			return err
		}

		if state.Region == "" {
			continue
		}

		rollbackTasks.Go(func(ctx context.Context) error {
			ctx = log.WithValues(ctx, "region", state.Region)

			var inErr error
			if state.ID != "" {
				ctx = log.WithValues(ctx, "imageID", state.ID)

				inErr = p.deleteImage(ctx, state.Region, state.ID)
				if inErr != nil {
					return fmt.Errorf("cannot delete image ID %s in region %s: %w", state.ID, state.Region, inErr)
				}
			}

			if state.PublishToken != "" {
				ctx = log.WithValues(ctx, "publishToken", state.PublishToken)

				inErr = p.deleteImages(ctx, state.Region, state.PublishToken)
				if inErr != nil {
					return fmt.Errorf("cannot delete images with publish token %s in region %s: %w", state.PublishToken, state.Region,
						inErr)
				}
			}

			return nil
		})
	}

	return rollbackTasks.Wait()
}

func (p *stackit) deleteImages(ctx context.Context, region, publishToken string) error {
	log.Debug(ctx, "Listing images")
	var r *iaas.ImageListResponse
	err := p.environment().retrier.Do(ctx, "list images", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.environment().client.DefaultAPI.ListImages(ctx, p.environment().roundTripper.projectID(),
			region).LabelSelector("publish_token=" + publishToken).Execute()
		if inErr != nil {
			return fmt.Errorf("cannot list images: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	for _, img := range r.Items {
		imageID := img.GetId()
		imageCtx := log.WithValues(ctx, "strayImageID", imageID)

		err = p.deleteImage(imageCtx, region, imageID)
		if err != nil {
			return fmt.Errorf("cannot delete image ID %s: %w", imageID, err)
		}
	}

	return nil
}

func (p *stackit) Configure(rawCfg map[string]any) error {
	err := parseConfig(rawCfg, &p.pubCfg)
	if err != nil {
		return err
	}

	switch {
	case p.pubCfg.Source == "":
		return errors.New("missing source")
	case p.pubCfg.Config == "":
		return errors.New("missing config")
	case len(p.pubCfg.Regions) == 0:
		return errors.New("missing regions")
	}

	rs := make(map[string]struct{}, len(p.pubCfg.Regions))
	for _, region := range p.pubCfg.Regions {
		_, ok := rs[region]
		if ok {
			return fmt.Errorf("duplicate region %s", region)
		}
		rs[region] = struct{}{}
	}

	environment := p.environment()
	environment.retrier = guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{})
	environment.uploadRetrier = guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{})
	environment.imageRetrier = guard.NewRetrier(guard.DelegatingRetryPolicy{}, guard.NewCustomTimeoutPolicy(stackitImageWaitTimeout))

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

func (*stackit) Configurables() []module.Configurable {
	return nil
}

func (p *stackit) Start(ctx context.Context) error {
	var err error
	p.world.transport, err = guard.NewRetryTransport()
	if err != nil {
		return fmt.Errorf("cannot create transport: %w", err)
	}

	err = p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
		Type:   p.Type(),
		Config: p.pubCfg.Config,
		Role:   "target",
	}, p.applyCredentials)
	if err != nil {
		return fmt.Errorf("cannot acquire credentials for config %s: %w", p.pubCfg.Config, err)
	}

	return nil
}

func (p *stackit) Stop(ctx context.Context) error {
	if p.pubCfg.Config != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.pubCfg.Config,
			Role:   "target",
		})
	}

	return nil
}
