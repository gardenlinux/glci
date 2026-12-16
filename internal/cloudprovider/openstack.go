package cloudprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud/v2"
	openstacksdk "github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/imageimport"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"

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
	openstackImageWaitTimeout = time.Minute * 7
)

//nolint:gochecknoinits // Required for automatic registration.
func init() {
	env.Clean("OS_")

	module.RegisterImpl(PublishingTargetCategory, "OpenStack", func(b *module.Base) PublishingTarget {
		return &openstack{
			Base: b,
		}
	})
}

func (*openstack) Type() string {
	return "OpenStack"
}

func (*openstack) Resources() []string {
	return []string{"openstack:all"}
}

func (*openstack) DestinationKeys() []string {
	return []string{"default"}
}

func (p *openstack) PrimarySource() ObjectSource {
	return p.source
}

type openstack struct {
	*module.Base
	nonFusableTarget

	credsSource credsprovider.CredsSource
	source      ObjectSource
	sourceChina MirrorObjectSource

	pubCfg openstackPublishingConfig

	environments map[string]*openstackEnvironment
}

type openstackPublishingConfig struct {
	Source      string                            `mapstructure:"source"`
	SourceChina string                            `mapstructure:"source_china,omitzero"`
	Configs     []openstackPublishingConfigConfig `mapstructure:"configs"`
	Test        bool                              `mapstructure:"test,omitzero"`
}

type openstackPublishingConfigConfig struct {
	Config  string   `mapstructure:"config"`
	Domain  string   `mapstructure:"domain"`
	Regions []string `mapstructure:"regions"`
}

type openstackVariant string

const (
	openstackVariantVMware openstackVariant = "vmware"
	openstackVariantMetal  openstackVariant = "metal"
)

func (p *openstack) isConfigured() bool {
	if len(p.environments) == 0 {
		return false
	}

	for _, environment := range p.environments {
		if environment.imagesClient == nil {
			return false
		}
	}

	return true
}

type openstackOperationState struct {
	Region string `json:"region,omitzero"`
	ID     string `json:"id,omitzero"`
}

type openstackPublishingOutput struct {
	Images []openstackPublishedImage `yaml:"published_openstack_images,omitempty"`
}

type openstackPublishedImage struct {
	Region  string `yaml:"region_name"`
	ID      string `yaml:"image_id"`
	Image   string `yaml:"image_name"`
	Variant string `yaml:"variant"`
}

type openstackCredentials struct {
	AuthURL                     string `mapstructure:"auth_url"`
	ApplicationCredentialID     string `mapstructure:"application_credential_id"`
	ApplicationCredentialSecret string `mapstructure:"application_credential_secret"`
}

type openstackCredentialsHandle struct {
	credentials atomic.Pointer[openstackCredentials]
}

type openstackEnvironment struct {
	credentialsHandle openstackCredentialsHandle

	retrier      guard.Retrier
	imageRetrier guard.Retrier
	imagesClient *gophercloud.ServiceClient
}

func (p *openstack) applyCredentials(ctx context.Context, region string, rawCreds map[string]any) error {
	var creds openstackCredentials
	err := parseCredentials(rawCreds, &creds)
	if err != nil {
		return err
	}
	switch {
	case creds.AuthURL == "":
		return errors.New("invalid credentials: missing auth URL")
	case creds.ApplicationCredentialID == "":
		return errors.New("invalid credentials: missing application credential ID")
	case creds.ApplicationCredentialSecret == "":
		return errors.New("invalid credentials: missing application credential secret")
	}

	environment := p.environment(region)
	environment.credentialsHandle.credentials.Store(&creds)

	if environment.imagesClient != nil {
		return nil
	}

	var transport http.RoundTripper
	transport, err = guard.NewRetryTransport()
	if err != nil {
		return err
	}

	var providerClient *gophercloud.ProviderClient
	providerClient, err = openstacksdk.NewClient(creds.AuthURL)
	if err != nil {
		return fmt.Errorf("cannot create provider client for region %s: %w", region, err)
	}
	providerClient.HTTPClient = http.Client{
		Transport: transport,
	}

	ctx = log.WithValues(ctx, "region", region)
	log.Debug(ctx, "Authenticating")
	err = environment.retrier.Do(ctx, "authenticate", func(ctx context.Context) error {
		inErr := openstacksdk.Authenticate(ctx, providerClient, gophercloud.AuthOptions{
			IdentityEndpoint:            creds.AuthURL,
			ApplicationCredentialID:     creds.ApplicationCredentialID,
			ApplicationCredentialSecret: creds.ApplicationCredentialSecret,
		})
		if inErr != nil {
			return fmt.Errorf("cannot authenticate for region %s: %w", region, inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	providerClient.ReauthFunc = func(ctx context.Context) error {
		currentCreds := environment.credentialsHandle.credentials.Load()
		if currentCreds == nil {
			return errors.New("credentials not set")
		}

		log.Debug(ctx, "Authenticating")
		return openstacksdk.Authenticate(ctx, providerClient, gophercloud.AuthOptions{
			IdentityEndpoint:            currentCreds.AuthURL,
			ApplicationCredentialID:     currentCreds.ApplicationCredentialID,
			ApplicationCredentialSecret: currentCreds.ApplicationCredentialSecret,
		})
	}

	var imagesClient *gophercloud.ServiceClient
	imagesClient, err = openstacksdk.NewImageV2(providerClient, gophercloud.EndpointOpts{
		Region: region,
	})
	if err != nil {
		return fmt.Errorf("cannot create images client for region %s: %w", region, err)
	}

	environment.imagesClient = imagesClient

	return nil
}

func (p *openstack) environment(region string) *openstackEnvironment {
	return p.environments[region]
}

func (p *openstack) RequiredReplications(manifest *gardenlinux.Manifest) ([]Replication, error) {
	if len(p.Destinations(manifest)) == 0 {
		return nil, nil
	}

	if p.sourceChina == nil || p.sourceChina == p.source {
		return nil, nil
	}

	if !slices.ContainsFunc(p.pubCfg.Configs, func(config openstackPublishingConfigConfig) bool {
		return slices.ContainsFunc(config.Regions, func(region string) bool {
			return strings.HasPrefix(region, "ap-cn-")
		})
	}) {
		return nil, nil
	}

	imagePath, err := manifest.ObjectRefBySuffix(".vmdk")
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

func (p *openstack) imageName(flavor, version, committish string) string {
	if p.pubCfg.Test {
		flavor += "-test"
	}
	return fmt.Sprintf("gardenlinux-%s-%s-%.8s", flavor, version, committish)
}

func (*openstack) variant(platform, variant string) (openstackVariant, error) {
	if variant == "" {
		switch platform {
		case "openstack":
			return openstackVariantVMware, nil

		case "openstackbaremetal":
			return openstackVariantMetal, nil

		default:
		}
	}

	switch variant {
	case string(openstackVariantVMware):
		return openstackVariantVMware, nil

	case string(openstackVariantMetal):
		return openstackVariantMetal, nil

	default:
		return "", fmt.Errorf("invalid variant %s", variant)
	}
}

func (*openstack) architecture(arch gardenlinux.Architecture) (string, error) {
	switch arch {
	case gardenlinux.ArchitectureAMD64:
		return "AMD64", nil

	case gardenlinux.ArchitectureARM64:
		return "ARM64", nil

	default:
		return "", fmt.Errorf("unknown architecture %s", arch)
	}
}

func (p *openstack) Destinations(manifest *gardenlinux.Manifest) []Destination {
	if manifest.Platform != "openstack" && manifest.Platform != "openstackbaremetal" {
		return nil
	}

	_, err := p.variant(manifest.Platform, manifest.PlatformVariant)
	if err != nil {
		return nil
	}

	return []Destination{{
		Target: p.Type(),
		Key:    "default",
	}}
}

func (p *openstack) IsPublished(manifest *gardenlinux.Manifest, key string) (bool, error) {
	if !p.isConfigured() {
		return false, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	_, err = p.variant(manifest.Platform, manifest.PlatformVariant)
	if err != nil {
		return false, fmt.Errorf("invalid manifest: %w", err)
	}

	var openstackOutput openstackPublishingOutput
	openstackOutput, err = publishingOutputFromManifest[openstackPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return false, err
	}

	return len(openstackOutput.Images) > 0, nil
}

func (p *openstack) Publish(ctx context.Context, flavor string, manifest *gardenlinux.Manifest, key string) (PublishingOutput, error) {
	if !p.isConfigured() {
		return nil, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	if platform(flavor) != manifest.Platform {
		return nil, fmt.Errorf("flavor %s does not match platform %s", flavor, manifest.Platform)
	}
	var variant openstackVariant
	variant, err = p.variant(manifest.Platform, manifest.PlatformVariant)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}

	image := p.imageName(flavor, manifest.Version, manifest.BuildCommittish)
	var imagePath gardenlinux.ObjectRef
	imagePath, err = manifest.ObjectRefBySuffix(".vmdk")
	if err != nil {
		return nil, fmt.Errorf("missing image: %w", err)
	}
	var arch string
	arch, err = p.architecture(manifest.Architecture)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest %s: %w", flavor, err)
	}
	ctx = log.WithValues(ctx, "image", image, "variant", variant, "architecture", arch, "source", p.pubCfg.Source)

	if p.pubCfg.SourceChina != "" {
		ctx = log.WithValues(ctx, "sourceChina", p.pubCfg.SourceChina)
	}

	outputImages := make([]openstackPublishedImage, 0, len(p.environments))
	publishImages := concurrency.NewActivitySync(ctx)
	for _, config := range p.pubCfg.Configs {
		for _, region := range config.Regions {
			source := p.source
			if strings.HasPrefix(region, "ap-cn-") && p.sourceChina != nil {
				source = p.sourceChina
			}

			publishImages.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
				imageID := uuid.NewString()
				ctx = log.WithValues(ctx, "region", region, "imageID", imageID)

				ctx = resilience.BeginOperation(ctx, "publish/"+image+"/"+region, &openstackOperationState{
					Region: region,
					ID:     imageID,
				})

				inErr := p.createImage(ctx, region, imageID, image, variant, arch, manifest.RequireUEFI)
				if inErr != nil {
					return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot create image for region %s: %w", region, inErr))
				}

				inErr = p.importImage(ctx, region, source, imagePath.Key, imageID)
				if inErr != nil {
					return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot import image for region %s: %w", region, inErr))
				}

				inErr = p.waitForImage(ctx, imageID, region)
				if inErr != nil {
					return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot finalize image ID %s in region %s: %w", imageID, region,
						inErr))
				}
				resilience.CompleteOperation(ctx)

				return func() error {
					outputImages = append(outputImages, openstackPublishedImage{
						Region:  region,
						ID:      imageID,
						Image:   image,
						Variant: string(variant),
					})

					return nil
				}, nil
			})
		}
	}
	err = publishImages.Wait()
	if err != nil {
		return nil, err
	}
	log.Info(ctx, "Images ready", "count", len(outputImages))

	return &openstackPublishingOutput{
		Images: outputImages,
	}, nil
}

func (p *openstack) createImage(ctx context.Context, region, imageID, image string, variant openstackVariant, arch string, requireUEFI bool,
) error {
	var properties map[string]string
	visibility := images.ImageVisibilityCommunity
	switch variant {
	case openstackVariantVMware:
		properties = map[string]string{
			"hw_firmware_type":          "uefi",
			"hw_supported_disk_buses":   "scsi,virtio",
			"hw_supported_scsi_models":  "virtio-scsi,vmpvscsi",
			"hw_supported_vif_models":   "virtio,vmxnet3",
			"hw_video_ram":              "16",
			"hw_vif_multiqueue_enabled": "true",
			"hw_vm_mode":                "hvm",
			"vmware:hv_enabled":         "true",
			"vmware_disktype":           "streamOptimized",
			"vmware_ostype":             "debian10_64Guest",
		}
		visibility = images.ImageVisibilityPublic
	case openstackVariantMetal:
		properties = map[string]string{
			"hypervisor_type":  "baremetal",
			"os_distro":        "debian10_64Guest",
			"img_config_drive": "mandatory",
		}
	default:
		return fmt.Errorf("unsupported variant %s", variant)
	}
	if requireUEFI || arch == "ARM64" {
		properties["hw_firmware_type"] = "uefi"
	}

	environment := p.environment(region)

	log.Info(ctx, "Creating image")
	return environment.retrier.Do(ctx, "create image", func(ctx context.Context) error {
		_, inErr := images.Create(ctx, environment.imagesClient, images.CreateOpts{
			Name:            image,
			ID:              imageID,
			Visibility:      &visibility,
			ContainerFormat: "bare",
			DiskFormat:      "vmdk",
			Properties:      properties,
		}).Extract()
		if inErr != nil {
			if gophercloud.ResponseCodeIs(inErr, http.StatusConflict) {
				log.Debug(ctx, "Getting image")
				_, getErr := images.Get(ctx, environment.imagesClient, imageID).Extract()
				if getErr == nil {
					return nil
				}
			}

			return fmt.Errorf("cannot create image: %w", inErr)
		}

		return nil
	})
}

func (p *openstack) importImage(ctx context.Context, region string, source ObjectSource, key, imageID string) error {
	ctx = log.WithValues(ctx, "key", key)

	url, err := source.GetURL(ctx, key)
	if err != nil {
		return fmt.Errorf("cannot get image URL for %s: %w", key, err)
	}

	environment := p.environment(region)

	log.Debug(ctx, "Importing image")
	return environment.retrier.Do(ctx, "import image", func(ctx context.Context) error {
		inErr := imageimport.Create(ctx, environment.imagesClient, imageID, imageimport.CreateOpts{
			Name: imageimport.WebDownloadMethod,
			URI:  url,
		}).ExtractErr()
		if inErr != nil {
			if gophercloud.ResponseCodeIs(inErr, http.StatusConflict) {
				log.Debug(ctx, "Getting image")
				img, getErr := images.Get(ctx, environment.imagesClient, imageID).Extract()

				if getErr == nil && (img.Status == images.ImageStatusImporting || img.Status == images.ImageStatusActive) {
					return nil
				}
			}

			return fmt.Errorf("cannot import image: %w", inErr)
		}

		return nil
	})
}

func (p *openstack) waitForImage(ctx context.Context, imageID, region string) error {
	environment := p.environment(region)

	log.Debug(ctx, "Getting image")
	return environment.imageRetrier.Do(ctx, "wait for image", func(ctx context.Context) error {
		var status images.ImageStatus
		for status != images.ImageStatusActive {
			var img *images.Image
			inErr := environment.retrier.Do(ctx, "get image", func(ctx context.Context) error {
				var inInErr error
				img, inInErr = images.Get(ctx, environment.imagesClient, imageID).Extract()
				if inInErr != nil {
					return fmt.Errorf("cannot get image ID %s in region %s: %w", imageID, region, inInErr)
				}

				return nil
			})
			if inErr != nil {
				return inErr
			}
			status = img.Status

			if status != images.ImageStatusActive {
				failedStores, _ := img.Properties["os_glance_failed_import"].(string)
				importTask, _ := img.Properties["os_glance_import_task"].(string)
				if status == images.ImageStatusQueued && failedStores != "" && importTask == "" {
					return fmt.Errorf("cannot import image into %q", failedStores)
				}

				if status != images.ImageStatusQueued && status != images.ImageStatusSaving && status != images.ImageStatusImporting {
					return fmt.Errorf("invalid image status: expected queued, saving, importing or active, got %q", status)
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

func (p *openstack) ImageAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".vmdk")
}

func (p *openstack) RootfsAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".tar")
}

func (*openstack) Reversible(_ *gardenlinux.Manifest, key string) (bool, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (p *openstack) Unpublish(ctx context.Context, manifest *gardenlinux.Manifest, key string, steamroll bool) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return err
	}

	var variant openstackVariant
	variant, err = p.variant(manifest.Platform, manifest.PlatformVariant)
	if err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}

	var pubOut *openstackPublishingOutput
	pubOut, err = publishingOutputFromManifest[*openstackPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if pubOut == nil || len(pubOut.Images) == 0 {
		return errors.New("invalid manifest: missing published images")
	}

	ctx = log.WithValues(ctx, "variant", variant)

	removeImages := concurrency.NewActivity(ctx)
	for _, img := range pubOut.Images {
		if p.environment(img.Region) == nil {
			return fmt.Errorf("image ID %s in unknown region %s", img.ID, img.Region)
		}

		removeImages.Go(func(ctx context.Context) error {
			ctx = log.WithValues(ctx, "region", img.Region, "imageID", img.ID)

			exists, inErr := p.imageExists(ctx, img.ID, img.Region)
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

			inErr = p.deleteImage(ctx, img.ID, img.Region)
			if inErr != nil {
				return fmt.Errorf("cannot delete image ID %s in region %s: %w", img.ID, img.Region, inErr)
			}

			return nil
		})
	}
	return removeImages.Wait()
}

func (p *openstack) imageExists(ctx context.Context, imageID, region string) (bool, error) {
	environment := p.environment(region)

	log.Debug(ctx, "Getting image")
	var exists bool
	err := environment.retrier.Do(ctx, "get image", func(ctx context.Context) error {
		_, inErr := images.Get(ctx, environment.imagesClient, imageID).Extract()
		if inErr != nil {
			if gophercloud.ResponseCodeIs(inErr, http.StatusNotFound) {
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

func (p *openstack) deleteImage(ctx context.Context, imageID, region string) error {
	environment := p.environment(region)
	if environment == nil {
		return fmt.Errorf("unknown region %s", region)
	}

	log.Info(ctx, "Deleting image")
	return environment.retrier.Do(ctx, "delete image", func(ctx context.Context) error {
		inErr := images.Delete(ctx, environment.imagesClient, imageID).ExtractErr()
		if inErr != nil {
			if gophercloud.ResponseCodeIs(inErr, http.StatusNotFound) {
				return nil
			}

			return fmt.Errorf("cannot delete image: %w", inErr)
		}

		return nil
	})
}

func (p *openstack) RollbackDomain() string {
	if !p.isConfigured() {
		return ""
	}

	return "openstack"
}

func (p *openstack) Rollback(ctx context.Context, operations map[string]resilience.Operation) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	rollbackTasks := concurrency.NewActivity(ctx)
	for _, op := range operations {
		state, err := resilience.ParseOperationState[*openstackOperationState](op.State)
		if err != nil {
			return err
		}

		if state.Region == "" || state.ID == "" {
			continue
		}

		rollbackTasks.Go(func(ctx context.Context) error {
			ctx = log.WithValues(ctx, "region", state.Region, "imageID", state.ID)

			inErr := p.deleteImage(ctx, state.ID, state.Region)
			if inErr != nil {
				return fmt.Errorf("cannot delete image ID %s in region %s: %w", state.ID, state.Region, inErr)
			}

			return nil
		})
	}
	return rollbackTasks.Wait()
}

func (p *openstack) Configure(rawCfg map[string]any) error {
	err := parseConfig(rawCfg, &p.pubCfg)
	if err != nil {
		return err
	}

	switch {
	case p.pubCfg.Source == "":
		return errors.New("missing source")
	case len(p.pubCfg.Configs) == 0:
		return errors.New("missing configs")
	}

	cs := make(map[string]struct{}, len(p.pubCfg.Configs))
	rs := make(map[string]struct{})
	for _, config := range p.pubCfg.Configs {
		_, ok := cs[config.Config]
		switch {
		case config.Config == "":
			return errors.New("invalid config")
		case ok:
			return fmt.Errorf("duplicate config %s", config.Config)
		case config.Domain == "":
			return fmt.Errorf("missing domain for config %s", config.Config)
		case len(config.Regions) == 0:
			return fmt.Errorf("missing regions for config %s", config.Config)
		}

		cs[config.Config] = struct{}{}
		for _, r := range config.Regions {
			_, ok = rs[r]
			if ok {
				return fmt.Errorf("duplicate region %s", r)
			}
			rs[r] = struct{}{}
		}
	}

	p.environments = make(map[string]*openstackEnvironment, len(rs))
	for _, config := range p.pubCfg.Configs {
		for _, region := range config.Regions {
			p.environments[region] = &openstackEnvironment{
				retrier:      guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{}),
				imageRetrier: guard.NewRetrier(guard.DelegatingRetryPolicy{}, guard.NewCustomTimeoutPolicy(openstackImageWaitTimeout)),
			}
		}
	}

	err = module.RegisterTypeRef[credsprovider.CredsSource](p.Base, p, &p.credsSource)
	if err != nil {
		return fmt.Errorf("cannot register credentials: %w", err)
	}

	err = module.RegisterRef[ObjectSource](p.Base, p, &p.source, p.pubCfg.Source)
	if err != nil {
		return fmt.Errorf("cannot register source: %w", err)
	}

	if p.pubCfg.SourceChina != "" {
		err = module.RegisterRef[MirrorObjectSource](p.Base, p, &p.sourceChina, p.pubCfg.SourceChina)
		if err != nil {
			return fmt.Errorf("cannot register source: %w", err)
		}
	}

	return nil
}

func (*openstack) Configurables() []module.Configurable {
	return nil
}

func (p *openstack) Start(ctx context.Context) error {
	initClients := concurrency.NewActivity(ctx)
	for _, config := range p.pubCfg.Configs {
		for _, region := range config.Regions {
			initClients.Go(func(ctx context.Context) error {
				err := p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
					Type:      p.Type(),
					Config:    config.Config,
					Qualifier: region + "/" + config.Domain,
					Role:      "target",
				}, func(ctx context.Context, creds map[string]any) error {
					return p.applyCredentials(ctx, region, creds)
				})
				if err != nil {
					return fmt.Errorf("cannot acquire credentials for config %s region %s: %w", config.Config, region, err)
				}

				return nil
			})
		}
	}
	return initClients.Wait()
}

func (p *openstack) Stop(ctx context.Context) error {
	for _, config := range p.pubCfg.Configs {
		for _, region := range config.Regions {
			p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
				Type:      p.Type(),
				Config:    config.Config,
				Qualifier: region + "/" + config.Domain,
				Role:      "target",
			})
		}
	}

	return nil
}
