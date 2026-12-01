package cloudprovider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/stackitcloud/stackit-sdk-go/core/auth"
	"github.com/stackitcloud/stackit-sdk-go/core/config"
	"github.com/stackitcloud/stackit-sdk-go/core/oapierror"
	iaas "github.com/stackitcloud/stackit-sdk-go/services/iaas/v1api"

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
			base: b,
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

type stackit struct {
	nonFusableTarget
	noReplicationsTarget

	base *module.Base

	credsSource credsprovider.CredsSource
	source      ArtifactSource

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
	roundTripper stackitRoundTripper
	credsGen     atomic.Int64

	retrier       guard.Retrier
	uploadRetrier guard.Retrier
	imageRetrier  guard.Retrier

	uploadClient *http.Client
	clients      map[string]*iaas.APIClient
}

func (p *stackit) isConfigured() bool {
	environment := p.environment()
	if len(environment.clients) == 0 || environment.uploadClient == nil {
		return false
	}

	for _, client := range environment.clients {
		if client == nil {
			return false
		}
	}

	return true
}

type stackitOperationState struct {
	Region string `json:"region,omitzero"`
	ID     string `json:"id,omitzero"`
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

	environment := p.environment()

	var transport http.RoundTripper
	transport, err = newRetryTransport()
	if err != nil {
		return err
	}

	var authTransport http.RoundTripper
	authTransport, err = auth.KeyAuth(&config.Configuration{
		ServiceAccountKey: creds.ServiceAccountKey,
		HTTPClient: &http.Client{
			Transport: transport,
		},
	})
	if err != nil {
		return fmt.Errorf("cannot create transport: %w", err)
	}

	environment.roundTripper.auth.Store(&stackitAuth{
		projectID: creds.ProjectID,
		transport: authTransport,
	})
	environment.credsGen.Add(1)

	if environment.uploadClient != nil && len(environment.clients) > 0 {
		return nil
	}

	uploadClient := &http.Client{
		Transport: transport,
	}

	clients := make(map[string]*iaas.APIClient, len(p.pubCfg.Regions))
	for _, region := range p.pubCfg.Regions {
		var client *iaas.APIClient
		client, err = iaas.NewAPIClient(config.WithCustomAuth(&environment.roundTripper),
			config.WithEndpoint(fmt.Sprintf("https://iaas.api.%s.stackit.cloud", region)))
		if err != nil {
			return fmt.Errorf("cannot create client for region %s: %w", region, err)
		}

		clients[region] = client
	}

	environment.uploadClient = uploadClient
	environment.clients = clients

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
	var imagePath gardenlinux.S3ReleaseFile
	imagePath, err = manifest.PathBySuffix(".raw")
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

	outImages := make(map[string]string, len(p.environment().clients))
	publishImages := concurrency.NewActivitySync(ctx)
	for _, region := range p.pubCfg.Regions {
		publishImages.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
			ctx = log.WithValues(ctx, "region", region)

			ctx = resilience.BeginOperation(ctx, "publish/"+image+"/"+region, &stackitOperationState{
				Region: region,
			})
			imageID, uploadURL, inErr := p.createImage(ctx, region, image, arch, manifest.RequireUEFI, manifest.SecureBoot)
			if inErr != nil {
				return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot create image for region %s: %w", region, inErr))
			}

			inErr = p.putImageData(ctx, uploadURL, p.source, imagePath.S3Key)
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
				outImages[region] = imageID

				return nil
			}, nil
		})
	}
	err = publishImages.Wait()
	if err != nil {
		return nil, err
	}
	log.Info(ctx, "Images ready", "count", len(outImages))

	outputImages := make([]stackitPublishedImage, 0, len(outImages))
	for region, imageID := range outImages {
		outputImages = append(outputImages, stackitPublishedImage{
			Region: region,
			ID:     imageID,
			Image:  image,
		})
	}

	return &stackitPublishingOutput{
		Images: outputImages,
	}, nil
}

func (p *stackit) createImage(ctx context.Context, region, image, arch string, requireUEFI, secureBoot bool) (string, string, error) {
	var uefi *bool
	if requireUEFI {
		uefi = new(true)
	}

	payload := iaas.CreateImagePayload{
		Config: &iaas.ImageConfig{
			Architecture: new(arch),
			BootMenu:     new(false),
			SecureBoot:   new(secureBoot),
			Uefi:         uefi,
			VirtioScsi:   new(true),
		},
		DiskFormat: "raw",
		Name:       image,
		Scope:      new("local"),
	}

	log.Info(ctx, "Creating image")
	var r *iaas.ImageCreateResponse
	err := p.environment().retrier.Do(ctx, "create image", func(ctx context.Context) error {
		var inErr error
		r, inErr = p.environment().clients[region].DefaultAPI.CreateImage(ctx,
			p.environment().roundTripper.projectID()).CreateImagePayload(payload).Execute()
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

	return r.Id, r.UploadUrl, nil
}

func (p *stackit) putImageData(ctx context.Context, uploadURL string, source ArtifactSource, key string) error {
	properties, err := source.GetObjectProperties(ctx, key)
	if err != nil {
		return fmt.Errorf("cannot get properties of object %s: %w", key, err)
	}

	var obj io.ReadSeekCloser
	obj, err = getSeekableObject(ctx, source, key)
	if err != nil {
		return fmt.Errorf("cannot get object %s: %w", key, err)
	}
	defer func() {
		_ = obj.Close()
	}()
	ctx = log.WithValues(ctx, "key", key)

	log.Info(ctx, "Uploading image data")
	err = p.environment().uploadRetrier.Do(ctx, "upload image", func(ctx context.Context) error {
		req, inErr := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, obj)
		if inErr != nil {
			return fmt.Errorf("cannot create upload request: %w", inErr)
		}

		req.Header.Set("Content-Type", "application/octet-stream")
		req.GetBody = func() (io.ReadCloser, error) {
			_, inInErr := obj.Seek(0, io.SeekStart)
			if inInErr != nil {
				return nil, fmt.Errorf("cannot rewind object: %w", inInErr)
			}

			return io.NopCloser(obj), nil
		}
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
			return fmt.Errorf("upload failed with status %s", resp.Status)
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
	return p.environment().imageRetrier.Do(ctx, "wait for image", func(ctx context.Context) error {
		var status string
		for status != "AVAILABLE" {
			var img *iaas.Image
			inErr := p.environment().retrier.Do(ctx, "get image", func(ctx context.Context) error {
				var inInErr error
				img, inInErr = p.environment().clients[region].DefaultAPI.GetImage(ctx, p.environment().roundTripper.projectID(),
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
					return fmt.Errorf("image ID %s in region %s has status %s", imageID, region, status)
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
		if p.environment().clients[img.Region] == nil {
			return fmt.Errorf("image ID %s is in unknown region %s", img.ID, img.Region)
		}

		removeImages.Go(func(ctx context.Context) error {
			ctx = log.WithValues(ctx, "region", img.Region, "imageID", img.ID)

			inErr := p.deleteImage(ctx, img.Region, img.ID, steamroll)
			if inErr != nil {
				return fmt.Errorf("cannot delete image ID %s in region %s: %w", img.ID, img.Region, inErr)
			}

			return nil
		})
	}
	return removeImages.Wait()
}

func (p *stackit) deleteImage(ctx context.Context, region, id string, steamroll bool) error {
	if p.environment().clients[region] == nil {
		return fmt.Errorf("unknown region %s", region)
	}

	log.Info(ctx, "Deleting image")
	err := p.environment().retrier.Do(ctx, "delete image", func(ctx context.Context) error {
		inErr := p.environment().clients[region].DefaultAPI.DeleteImage(ctx, p.environment().roundTripper.projectID(), id).Execute()
		if inErr != nil {
			return fmt.Errorf("cannot delete image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		apiErr, ok := errors.AsType[*oapierror.GenericOpenAPIError](err)
		if steamroll && ok && apiErr.StatusCode == http.StatusNotFound {
			log.Debug(ctx, "Image not found but the steamroller keeps going")
			return nil
		}

		return err
	}

	return nil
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

		if state.ID != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "region", state.Region, "imageID", state.ID)

				inErr := p.deleteImage(ctx, state.Region, state.ID, true)
				if inErr != nil {
					return fmt.Errorf("cannot delete image ID %s in region %s: %w", state.ID, state.Region, inErr)
				}

				return nil
			})
		}
	}

	return rollbackTasks.Wait()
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
	environment.retrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
		return int(environment.credsGen.Load())
	}), guard.DelegatingTimeoutPolicy{})
	environment.uploadRetrier = guard.NewRetrier(guard.DelegatingRetryPolicy{}, guard.DelegatingTimeoutPolicy{})
	environment.imageRetrier = guard.NewRetrier(guard.DelegatingRetryPolicy{}, guard.NewCustomTimeoutPolicy(stackitImageWaitTimeout))

	err = p.base.RegisterTypeRef[credsprovider.CredsSource](p, &p.credsSource)
	if err != nil {
		return fmt.Errorf("cannot register credentials: %w", err)
	}

	err = p.base.RegisterRef[ArtifactSource](p, &p.source, p.pubCfg.Source)
	if err != nil {
		return fmt.Errorf("cannot register source: %w", err)
	}

	return nil
}

func (*stackit) Configurables() []module.Configurable {
	return nil
}

func (p *stackit) Start(ctx context.Context) error {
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
