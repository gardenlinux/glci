package cloudprovider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armsubscriptions/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Masterminds/semver/v3"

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

//nolint:gochecknoinits // Required for automatic registration.
func init() {
	env.Clean("AZURE_")
	env.Clean("DEFAULT_")
	env.Clean("IDENTITY_")
	env.Clean("IMDS_")
	env.Clean("MSAL_")
	env.Clean("MSI_")
	env.Clean("REGION_")
	env.Clean("SYSTEM_")

	module.RegisterImpl(PublishingTargetCategory, "Azure", func(b *module.Base) PublishingTarget {
		return &azure{
			base: b,
		}
	})
}

func (*azure) Type() string {
	return "Azure"
}

func (p *azure) Resources() []string {
	resources := make([]string, 0, 2)
	resources = append(resources, "azure:world")
	if p.enableChina {
		resources = append(resources, "azure:china")
	}

	return resources
}

func (*azure) DestinationKeys() []string {
	return []string{"default"}
}

type azure struct {
	nonFusableTarget

	base *module.Base

	credsSource credsprovider.CredsSource
	source      ArtifactSource
	sourceChina ArtifactSource

	pubCfg      azurePublishingConfig
	enableChina bool

	world azureEnvironment
	china azureEnvironment
}

type azureEnvironment struct {
	tokenCredential azureTokenCredential
	credsGen        atomic.Int64
	retrier         guard.Retrier

	storageCreds    *azblob.SharedKeyCredential
	storageCredsGen atomic.Int64
	storageRetrier  guard.Retrier
	storageClient   *azblob.Client

	subscriptionID                      string
	subscriptionsClient                 *armsubscriptions.Client
	imagesClient                        *armcompute.ImagesClient
	galleryImagesClient                 *armcompute.GalleryImagesClient
	galleryImageVersionsClient          *armcompute.GalleryImageVersionsClient
	galleriesClient                     *armcompute.GalleriesClient
	communityGalleryImageVersionsClient *armcompute.CommunityGalleryImageVersionsClient
	// Azure SDK issue 27470 workaround (temporary). Remove this block, and every block bracketed by this note, once
	// locations/communityGalleries serves the SDK native API version — getPublicID hard-fails then to flag that this is due for removal.
	communityGalleryImageVersionsClientOverride *armcompute.CommunityGalleryImageVersionsClient
	// End Azure SDK issue 27470 workaround.
	regions []string
}

type azurePublishingConfig struct {
	Source           string   `mapstructure:"source"`
	SourceChina      string   `mapstructure:"source_china,omitzero"`
	Config           string   `mapstructure:"config"`
	ConfigChina      string   `mapstructure:"config_china,omitzero"`
	StorageContainer string   `mapstructure:"storage_container"`
	ResourceGroup    string   `mapstructure:"resource_group"`
	Gallery          string   `mapstructure:"gallery"`
	Region           string   `mapstructure:"region"`
	RegionChina      string   `mapstructure:"region_china,omitzero"`
	Regions          []string `mapstructure:"regions,omitempty"`
	RegionsChina     []string `mapstructure:"regions_china,omitempty"`
	ImagePrefix      string   `mapstructure:"image_prefix"`
	ImageDescription string   `mapstructure:"image_description"`
	ImageEULA        string   `mapstructure:"image_eula"`
	ImageReleaseNote string   `mapstructure:"image_release_note"`
	ImagePublisher   string   `mapstructure:"image_publisher"`
	ImageOffer       string   `mapstructure:"image_offer"`
	ImageSKUPrefix   string   `mapstructure:"image_sku_prefix"`
}

func (p *azure) isConfigured() bool {
	environment := p.environment(false)

	return environment.storageClient != nil && environment.subscriptionsClient != nil && environment.imagesClient != nil &&
		environment.galleryImagesClient != nil && environment.galleryImageVersionsClient != nil && environment.galleriesClient != nil &&
		environment.communityGalleryImageVersionsClient != nil
}

type azureOperationState struct {
	China   bool                       `json:"china,omitzero"`
	Blob    string                     `json:"blob,omitzero"`
	Image   string                     `json:"image,omitzero"`
	Version azureOperationStateVersion `json:"version,omitzero"`
}

type azureOperationStateVersion struct {
	Version    string `json:"version,omitzero"`
	Definition string `json:"definition,omitzero"`
}

type azurePublishingOutput struct {
	Images []azurePublishedImage `yaml:"published_gallery_images,omitempty"`
}

type azurePublishedImage struct {
	Cloud string `yaml:"azure_cloud"`
	ID    string `yaml:"community_gallery_image_id"`
	Gen   string `yaml:"hyper_v_generation"`
}

type azureCredentials struct {
	TenantID       string `mapstructure:"tenant_id"`
	SubscriptionID string `mapstructure:"subscription_id"`
	ClientID       string `mapstructure:"client_id"`
	ClientSecret   string `mapstructure:"client_secret"`
}

type azureStorageCredentials struct {
	AccessKey      string `mapstructure:"access_key"`
	StorageAccount string `mapstructure:"storage_account"`
}

type azureTokenCredential struct {
	credential atomic.Pointer[azidentity.ClientSecretCredential]
}

func (c *azureTokenCredential) GetToken(ctx context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	credential := c.credential.Load()
	if credential == nil {
		return azcore.AccessToken{}, errors.New("credentials not set")
	}

	return credential.GetToken(ctx, opts)
}

func (p *azure) applyStorageCredentials(_ context.Context, rawCreds map[string]any, china bool) error {
	var creds azureStorageCredentials
	err := parseCredentials(rawCreds, &creds)
	if err != nil {
		return err
	}
	switch {
	case creds.AccessKey == "":
		return errors.New("invalid credentials: missing access key")
	case creds.StorageAccount == "":
		return errors.New("invalid credentials: missing storage account")
	}

	environment := p.environment(china)
	if environment.storageCreds == nil {
		environment.storageCreds, err = azblob.NewSharedKeyCredential(creds.StorageAccount, creds.AccessKey)
		if err != nil {
			return fmt.Errorf("cannot create shared key credential: %w", err)
		}
	} else {
		err = environment.storageCreds.SetAccountKey(creds.AccessKey)
		if err != nil {
			return fmt.Errorf("cannot set account key: %w", err)
		}
	}
	environment.storageCredsGen.Add(1)

	if environment.storageClient != nil {
		return nil
	}

	apiEndpoint := "core.windows.net"
	copts := &azblob.ClientOptions{
		Retry: policy.RetryOptions{
			MaxRetries:    guard.Retries,
			TryTimeout:    guard.Timeout,
			RetryDelay:    guard.RetryBaseDelay,
			MaxRetryDelay: guard.RetryMaxDelay,
		},
	}
	if china {
		apiEndpoint = "core.chinacloudapi.cn"
		copts.Cloud = cloud.AzureChina
	}
	url := fmt.Sprintf("https://%s.blob.%s/", creds.StorageAccount, apiEndpoint)
	var storageClient *azblob.Client
	storageClient, err = azblob.NewClientWithSharedKeyCredential(url, environment.storageCreds, copts)
	if err != nil {
		return fmt.Errorf("cannot create blob client: %w", err)
	}

	environment.storageClient = storageClient

	return nil
}

func (p *azure) applyCredentials(ctx context.Context, rawCreds map[string]any, china bool) error {
	var creds azureCredentials
	err := parseCredentials(rawCreds, &creds)
	if err != nil {
		return err
	}
	switch {
	case creds.TenantID == "":
		return errors.New("invalid credentials: missing tenant ID")
	case creds.SubscriptionID == "":
		return errors.New("invalid credentials: missing subscription ID")
	case creds.ClientID == "":
		return errors.New("invalid credentials: missing client ID")
	case creds.ClientSecret == "":
		return errors.New("invalid credentials: missing client secret")
	}

	environment := p.environment(china)
	if environment.subscriptionID != "" && environment.subscriptionID != creds.SubscriptionID {
		return fmt.Errorf("invalid subscription ID: expected %q, got %q", environment.subscriptionID, creds.SubscriptionID)
	}

	region := p.pubCfg.Region
	configuredRegions := p.pubCfg.Regions
	if china {
		region = p.pubCfg.RegionChina
		configuredRegions = p.pubCfg.RegionsChina
	}
	var cscopts *azidentity.ClientSecretCredentialOptions
	if china {
		cscopts = &azidentity.ClientSecretCredentialOptions{
			Cloud: cloud.AzureChina,
		}
	}
	var csc *azidentity.ClientSecretCredential
	csc, err = azidentity.NewClientSecretCredential(creds.TenantID, creds.ClientID, creds.ClientSecret, cscopts)
	if err != nil {
		return fmt.Errorf("cannot create client secret credential: %w", err)
	}
	environment.tokenCredential.credential.Store(csc)
	environment.credsGen.Add(1)

	if environment.subscriptionsClient != nil && environment.imagesClient != nil && environment.galleryImagesClient != nil &&
		environment.galleryImageVersionsClient != nil && environment.galleriesClient != nil &&
		environment.communityGalleryImageVersionsClient != nil {
		return nil
	}

	copts := &arm.ClientOptions{
		Retry: policy.RetryOptions{
			MaxRetries:    guard.Retries,
			TryTimeout:    guard.Timeout,
			RetryDelay:    guard.RetryBaseDelay,
			MaxRetryDelay: guard.RetryMaxDelay,
		},
	}
	if china {
		copts.Cloud = cloud.AzureChina
	}

	var sf *armsubscriptions.ClientFactory
	sf, err = armsubscriptions.NewClientFactory(&environment.tokenCredential, copts)
	if err != nil {
		return fmt.Errorf("cannot create subscriptions client: %w", err)
	}
	var cf *armcompute.ClientFactory
	cf, err = armcompute.NewClientFactory(creds.SubscriptionID, &environment.tokenCredential, copts)
	if err != nil {
		return fmt.Errorf("cannot create compute client: %w", err)
	}
	subscriptionsClient := sf.NewClient()
	imagesClient := cf.NewImagesClient()
	galleryImagesClient := cf.NewGalleryImagesClient()
	galleryImageVersionsClient := cf.NewGalleryImageVersionsClient()
	galleriesClient := cf.NewGalleriesClient()
	communityGalleryImageVersionsClient := cf.NewCommunityGalleryImageVersionsClient()

	// Azure SDK issue 27470 workaround (temporary). Remove this block, and every block bracketed by this note, once
	// locations/communityGalleries serves the SDK native API version — getPublicID hard-fails then to flag that this is due for removal.
	overrideCopts := *copts
	overrideCopts.APIVersion = "2026-03-01"
	var cfOverride *armcompute.ClientFactory
	cfOverride, err = armcompute.NewClientFactory(creds.SubscriptionID, &environment.tokenCredential, &overrideCopts)
	if err != nil {
		return fmt.Errorf("cannot create compute client: %w", err)
	}
	communityGalleryImageVersionsClientOverride := cfOverride.NewCommunityGalleryImageVersionsClient()
	// End Azure SDK issue 27470 workaround.

	var regions []string
	regions, err = p.listRegions(ctx, guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{}), subscriptionsClient,
		creds.SubscriptionID)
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

	environment.subscriptionID = creds.SubscriptionID
	environment.subscriptionsClient = subscriptionsClient
	environment.imagesClient = imagesClient
	environment.galleryImagesClient = galleryImagesClient
	environment.galleryImageVersionsClient = galleryImageVersionsClient
	environment.galleriesClient = galleriesClient
	environment.communityGalleryImageVersionsClient = communityGalleryImageVersionsClient
	// Azure SDK issue 27470 workaround (temporary). Remove this block, and every block bracketed by this note, once
	// locations/communityGalleries serves the SDK native API version — getPublicID hard-fails then to flag that this is due for removal.
	environment.communityGalleryImageVersionsClientOverride = communityGalleryImageVersionsClientOverride
	// End Azure SDK issue 27470 workaround.
	environment.regions = regions

	return nil
}

func (*azure) listRegions(ctx context.Context, retrier guard.Retrier, subscriptionsClient *armsubscriptions.Client, subscriptionID string,
) ([]string, error) {
	unusableRegions := []string{
		"jioindiacentral",
		"jioindiawest",
		"taiwannorth",
		"chinaeast",
		"chinanorth",
	}

	log.Debug(ctx, "Listing available locations")
	var locations []*armsubscriptions.Location
	err := retrier.Do(ctx, "list locations", func(ctx context.Context) error {
		pager := subscriptionsClient.NewListLocationsPager(subscriptionID, nil)

		locations = nil
		for pager.More() {
			page, inErr := pager.NextPage(ctx)
			if inErr != nil {
				return fmt.Errorf("cannot list locations: %w", inErr)
			}

			locations = append(locations, page.Value...)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	regions := make([]string, 0, len(locations))
	for _, location := range locations {
		if location == nil {
			return nil, errors.New("cannot list locations: missing location")
		}
		if location.Name == nil {
			return nil, errors.New("cannot list locations: missing location name")
		}
		if location.Metadata == nil || location.Metadata.RegionType == nil {
			return nil, errors.New("cannot list locations: missing region type")
		}
		if *location.Metadata.RegionType == armsubscriptions.RegionTypeLogical {
			continue
		}
		if slices.Contains(unusableRegions, *location.Name) {
			continue
		}
		if strings.HasSuffix(*location.Name, "euap") || strings.HasSuffix(*location.Name, "usstg") {
			continue
		}

		regions = append(regions, *location.Name)
	}

	return regions, nil
}

func (p *azure) environment(china bool) *azureEnvironment {
	if china {
		return &p.china
	}

	return &p.world
}

func (p *azure) RequiredReplications(manifest *gardenlinux.Manifest) ([]Replication, error) {
	if len(p.Destinations(manifest)) == 0 {
		return nil, nil
	}

	if !p.enableChina || p.sourceChina == nil || p.sourceChina == p.source {
		return nil, nil
	}

	imagePath, err := manifest.PathBySuffix(".vhd")
	if err != nil {
		return nil, err
	}

	return []Replication{{
		Origin:        p.source,
		OriginID:      p.pubCfg.Source,
		Destination:   p.sourceChina,
		DestinationID: p.pubCfg.SourceChina,
		Key:           imagePath.S3Key,
	}}, nil
}

func (*azure) imageName(flavor, version, committish string) string {
	return fmt.Sprintf("gardenlinux-%s-%s-%.8s", flavor, version, committish)
}

func (*azure) version(version string) (string, error) {
	ver, err := semver.NewVersion(version)
	if err != nil {
		return "", fmt.Errorf("invalid version %s: %w", version, err)
	}
	return ver.String(), nil
}

func (*azure) architecture(arch gardenlinux.Architecture) (armcompute.Architecture, error) {
	switch arch {
	case gardenlinux.ArchitectureAMD64:
		return armcompute.ArchitectureX64, nil

	case gardenlinux.ArchitectureARM64:
		return armcompute.ArchitectureArm64, nil

	default:
		return "", fmt.Errorf("unknown architecture %s", arch)
	}
}

func (*azure) sku(base, flavor string, bios bool) string {
	suffix := strings.TrimPrefix(flavor, "azure-")
	if bios {
		suffix += "-bios"
	}
	return fmt.Sprintf("%s-%s", base, suffix)
}

func (p *azure) Destinations(manifest *gardenlinux.Manifest) []Destination {
	if manifest.Platform != "azure" {
		return nil
	}

	return []Destination{{
		Target: p.Type(),
		Key:    "default",
	}}
}

func (p *azure) IsPublished(manifest *gardenlinux.Manifest, key string) (bool, error) {
	if !p.isConfigured() {
		return false, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	var azureOutput azurePublishingOutput
	azureOutput, err = publishingOutputFromManifest[azurePublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return false, err
	}

	return len(azureOutput.Images) > 0, nil
}

func (p *azure) Publish(ctx context.Context, flavor string, manifest *gardenlinux.Manifest, key string) (PublishingOutput, error) {
	if !p.isConfigured() {
		return nil, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	pl := platform(flavor)
	if pl != "azure" {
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
	var imageVersion string
	imageVersion, err = p.version(manifest.Version)
	if err != nil {
		return nil, fmt.Errorf("invalid version %s: %w", manifest.Version, err)
	}
	var imagePath gardenlinux.S3ReleaseFile
	imagePath, err = manifest.PathBySuffix(".vhd")
	if err != nil {
		return nil, fmt.Errorf("missing image: %w", err)
	}

	var arch armcompute.Architecture
	arch, err = p.architecture(manifest.Architecture)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest %s: %w", flavor, err)
	}

	var requireUEFI, secureBoot bool
	var pk, kek, db string
	requireUEFI, secureBoot, pk, kek, db, err = p.prepareSecureBoot(ctx, p.source, manifest)
	if err != nil {
		return nil, fmt.Errorf("cannot prepare secureboot: %w", err)
	}
	bios := arch == armcompute.ArchitectureX64 && !requireUEFI && !secureBoot

	ctx = log.WithValues(ctx, "image", image, "architecture", arch, "requireUEFI", requireUEFI, "secureBoot", secureBoot)

	outputImages := make([]azurePublishedImage, 0, 4)
	publish := concurrency.NewActivitySync(ctx)

	publish.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
		ctx = log.WithValues(ctx, "cloud", "public")

		images, inErr := p.publish(ctx, flavor, p.source, imagePath.S3Key, image, imageVersion, arch, bios, secureBoot, pk, kek, db, false)
		if inErr != nil {
			return nil, inErr
		}
		return func() error {
			outputImages = append(outputImages, images...)

			return nil
		}, nil
	})

	if p.enableChina {
		publish.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
			ctx = log.WithValues(ctx, "cloud", "china")

			source := p.sourceChina
			if source == nil {
				source = p.source
			}

			images, inErr := p.publish(ctx, flavor, source, imagePath.S3Key, image, imageVersion, arch, bios, secureBoot, pk, kek, db,
				true)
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

	return &azurePublishingOutput{
		Images: outputImages,
	}, nil
}

func (p *azure) publish(ctx context.Context, flavor string, source ArtifactSource, key, image, imageVersion string,
	arch armcompute.Architecture, bios, secureBoot bool, pk, kek, db string, china bool,
) ([]azurePublishedImage, error) {
	cld := "public"
	taskImage := image
	if china {
		cld = "china"
		taskImage += "/china"
	}

	imageDefinition := p.sku(p.pubCfg.ImagePrefix, flavor, false)
	var imageDefinitionBIOS string

	bctx := ctx
	if bios {
		bctx = resilience.BeginOperation(bctx, "publish/"+taskImage+"/bios", &azureOperationState{
			China: china,
		})
	}
	ctx = resilience.BeginOperation(ctx, "publish/"+taskImage, &azureOperationState{
		China: china,
	})
	createBlobAndImage := concurrency.NewActivity(ctx)

	if bios {
		createBlobAndImage.Go(func(_ context.Context) error {
			imageDefinitionBIOS = p.sku(p.pubCfg.ImagePrefix, flavor, true)

			inErr := p.createImageDefinition(bctx, imageDefinitionBIOS, flavor, arch, true, false, china)
			if inErr != nil {
				return resilience.FailOperation(bctx,
					fmt.Errorf("cannot create image definition %s for image %s: %w", imageDefinitionBIOS, image, inErr))
			}

			return nil
		})
	}

	createBlobAndImage.Go(func(ctx context.Context) error {
		inErr := p.createImageDefinition(ctx, imageDefinition, flavor, arch, false, secureBoot, china)
		if inErr != nil {
			return resilience.FailOperation(ctx,
				fmt.Errorf("cannot create image definition %s for image %s: %w", imageDefinition, image, inErr))
		}

		return nil
	})

	var blob, blobURL string
	createBlobAndImage.Go(func(ctx context.Context) error {
		var inErr error
		blob, blobURL, inErr = p.importBlob(ctx, source, key, image, china)
		if inErr != nil {
			return resilience.FailOperation(ctx, fmt.Errorf("cannot upload blob for image %s: %w", image, inErr))
		}

		return nil
	})

	err := createBlobAndImage.Wait()
	if err != nil {
		return nil, resilience.FailOperation(ctx, err)
	}

	outputImages := make([]azurePublishedImage, 0, 2)
	createImageVersion := concurrency.NewActivitySync(ctx)
	var blobUsed sync.WaitGroup
	blobUsed.Add(1)

	if bios {
		blobUsed.Add(1)
		createImageVersion.Go(func(_ context.Context) (concurrency.ResultSyncFunc, error) {
			imageID, inErr := func() (string, error) {
				defer blobUsed.Done()
				return p.createImage(bctx, blobURL, image, true, china)
			}()
			if inErr != nil {
				return nil, resilience.FailOperation(bctx, fmt.Errorf("cannot create image %s: %w", image, inErr))
			}

			inErr = p.createImageVersion(bctx, imageDefinitionBIOS, imageVersion, imageID, false, "", "", "", china)
			if inErr != nil {
				return nil, resilience.FailOperation(bctx,
					fmt.Errorf("cannot create image version %s for image %s: %w", imageVersion, image, inErr))
			}

			var publicID string
			publicID, inErr = p.getPublicID(bctx, imageDefinitionBIOS, imageVersion, china)
			if inErr != nil {
				return nil, resilience.FailOperation(bctx,
					fmt.Errorf("cannot get public ID of %s for image %s: %w", imageVersion, image, inErr))
			}
			resilience.CompleteOperation(bctx)

			return func() error {
				outputImages = append(outputImages, azurePublishedImage{
					Cloud: cld,
					ID:    publicID,
					Gen:   "V1",
				})

				return nil
			}, nil
		})
	}

	createImageVersion.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
		imageID, inErr := func() (string, error) {
			defer blobUsed.Done()
			return p.createImage(ctx, blobURL, image, false, china)
		}()
		if inErr != nil {
			return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot create image %s: %w", image, inErr))
		}

		inErr = p.createImageVersion(ctx, imageDefinition, imageVersion, imageID, secureBoot, pk, kek, db, china)
		if inErr != nil {
			return nil, resilience.FailOperation(ctx,
				fmt.Errorf("cannot create image version %s for image %s: %w", imageVersion, image, inErr))
		}

		var publicID string
		publicID, inErr = p.getPublicID(ctx, imageDefinition, imageVersion, china)
		if inErr != nil {
			return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot get public ID of %s for image %s: %w", imageVersion, image, inErr))
		}

		return func() error {
			outputImages = append(outputImages, azurePublishedImage{
				Cloud: cld,
				ID:    publicID,
				Gen:   "V2",
			})

			return nil
		}, nil
	})

	createImageVersion.Go(func(ctx context.Context) (concurrency.ResultSyncFunc, error) {
		blobUsed.Wait()

		inErr := p.deleteBlob(ctx, blob, false, china)
		if inErr != nil {
			return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot delete blob %s for image %s: %w", blob, image, inErr))
		}

		return nil, nil
	})

	err = createImageVersion.Wait()
	if err != nil {
		return nil, resilience.FailOperation(ctx, err)
	}
	resilience.CompleteOperation(ctx)
	log.Info(ctx, "Image ready")

	return outputImages, nil
}

func (*azure) prepareSecureBoot(ctx context.Context, source ArtifactSource, manifest *gardenlinux.Manifest) (bool, bool, string, string,
	string, error,
) {
	var pk, kek, db string

	if manifest.SecureBoot {
		fetchCertificates := concurrency.NewActivity(ctx)

		fetchCertificates.Go(func(ctx context.Context) error {
			pkFile, inErr := manifest.PathBySuffix(".secureboot.pk.der")
			if inErr != nil {
				return fmt.Errorf("missing secureboot PK: %w", inErr)
			}

			var rawPK []byte
			rawPK, inErr = getObjectBytes(ctx, source, pkFile.S3Key)
			if inErr != nil {
				return fmt.Errorf("cannot get PK: %w", inErr)
			}
			pk = base64.StdEncoding.EncodeToString(rawPK)

			return nil
		})

		fetchCertificates.Go(func(ctx context.Context) error {
			kekFile, inErr := manifest.PathBySuffix(".secureboot.kek.der")
			if inErr != nil {
				return fmt.Errorf("missing KEK: %w", inErr)
			}

			var rawKEK []byte
			rawKEK, inErr = getObjectBytes(ctx, source, kekFile.S3Key)
			if inErr != nil {
				return fmt.Errorf("cannot get KEK: %w", inErr)
			}
			kek = base64.StdEncoding.EncodeToString(rawKEK)

			return nil
		})

		fetchCertificates.Go(func(ctx context.Context) error {
			dbFile, inErr := manifest.PathBySuffix(".secureboot.db.der")
			if inErr != nil {
				return fmt.Errorf("missing DB: %w", inErr)
			}

			var rawDB []byte
			rawDB, inErr = getObjectBytes(ctx, source, dbFile.S3Key)
			if inErr != nil {
				return fmt.Errorf("cannot get DB: %w", inErr)
			}
			db = base64.StdEncoding.EncodeToString(rawDB)

			return nil
		})

		err := fetchCertificates.Wait()
		if err != nil {
			return false, false, "", "", "", err
		}
	}

	return manifest.RequireUEFI, manifest.SecureBoot, pk, kek, db, nil
}

func (p *azure) createImageDefinition(ctx context.Context, imageDefinition, flavor string, arch armcompute.Architecture, bios,
	secureBoot bool, china bool,
) error {
	gen := armcompute.HyperVGenerationV2
	features := []*armcompute.GalleryImageFeature{
		{
			Name:  new("IsAcceleratedNetworkSupported"),
			Value: new("True"),
		},
		{
			Name:  new("DiskControllerTypes"),
			Value: new("NVMe, SCSI"),
		},
	}
	if bios {
		gen = armcompute.HyperVGenerationV1
	}
	if secureBoot {
		features = append(features, &armcompute.GalleryImageFeature{
			Name:  new("SecurityType"),
			Value: new("TrustedLaunchSupported"),
		})
	}
	ctx = log.WithValues(ctx, "imageDefinition", imageDefinition)

	region := p.pubCfg.Region
	if china {
		region = p.pubCfg.RegionChina
	}

	log.Debug(ctx, "Getting image definition")
	exists := true
	err := p.environment(china).retrier.Do(ctx, "get image definition", func(ctx context.Context) error {
		_, inErr := p.environment(china).galleryImagesClient.Get(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery, imageDefinition, nil)
		if inErr != nil {
			return fmt.Errorf("cannot get image definition %s: %w", imageDefinition, inErr)
		}

		return nil
	})
	if err != nil {
		respErr, ok := errors.AsType[*azcore.ResponseError](err)
		if !ok || respErr.StatusCode != http.StatusNotFound {
			return err
		}

		exists = false
	}
	if exists {
		return nil
	}

	log.Info(ctx, "Creating image definition")
	var resumeToken string
	err = p.environment(china).retrier.Do(ctx, "create image definition", func(ctx context.Context) error {
		poller, inErr := p.environment(china).galleryImagesClient.BeginCreateOrUpdate(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, armcompute.GalleryImage{
				Location: &region,
				Properties: &armcompute.GalleryImageProperties{
					Identifier: &armcompute.GalleryImageIdentifier{
						Offer:     &p.pubCfg.ImageOffer,
						Publisher: &p.pubCfg.ImagePublisher,
						SKU:       new(p.sku(p.pubCfg.ImageSKUPrefix, flavor, bios)),
					},
					OSState:          new(armcompute.OperatingSystemStateTypesGeneralized),
					OSType:           new(armcompute.OperatingSystemTypesLinux),
					Architecture:     &arch,
					Description:      &p.pubCfg.ImageDescription,
					Eula:             &p.pubCfg.ImageEULA,
					Features:         features,
					HyperVGeneration: &gen,
					ReleaseNoteURI:   &p.pubCfg.ImageReleaseNote,
				},
			}, nil)
		if inErr != nil {
			return fmt.Errorf("cannot create or update image definition %s: %w", imageDefinition, inErr)
		}

		if poller.Done() {
			_, inErr = poller.Result(ctx)
			if inErr != nil {
				return fmt.Errorf("cannot create or update image definition %s: %w", imageDefinition, inErr)
			}

			return nil
		}

		resumeToken, inErr = poller.ResumeToken()
		if inErr != nil {
			return fmt.Errorf("cannot create or update image definition %s: %w", imageDefinition, inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if resumeToken == "" {
		return nil
	}

	err = p.environment(china).retrier.Do(ctx, "await image definition", func(ctx context.Context) error {
		poller, inErr := p.environment(china).galleryImagesClient.BeginCreateOrUpdate(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, armcompute.GalleryImage{}, &armcompute.GalleryImagesClientBeginCreateOrUpdateOptions{
				ResumeToken: resumeToken,
			})
		if inErr != nil {
			return fmt.Errorf("cannot create or update image definition %s: %w", imageDefinition, inErr)
		}

		_, inErr = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{
			Frequency: statusPollInterval,
		})
		if inErr != nil {
			return fmt.Errorf("cannot create or update image definition %s: %w", imageDefinition, inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

func (p *azure) importBlob(ctx context.Context, source ArtifactSource, key, image string, china bool) (string, string, error) {
	blob := image + ".vhd"
	properties, err := source.GetObjectProperties(ctx, key)
	if err != nil {
		return "", "", fmt.Errorf("cannot get object properties: %w", err)
	}
	ctx = log.WithValues(ctx, "key", key, "container", p.pubCfg.StorageContainer, "blob", blob, "size", properties.Size)

	log.Info(ctx, "Uploading blob")
	var url string
	url, err = source.GetObjectURL(ctx, key)
	if err != nil {
		return "", "", fmt.Errorf("cannot get image URL for %s: %w", key, err)
	}

	err = p.environment(china).storageRetrier.Do(ctx, "create blob", func(ctx context.Context) error {
		_, inErr := p.environment(china).storageClient.ServiceClient().NewContainerClient(p.pubCfg.StorageContainer).
			NewPageBlobClient(blob).Create(ctx, properties.Size, nil)
		if inErr != nil {
			return fmt.Errorf("cannot create blob: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", "", err
	}
	resilience.UpdateOperation(ctx, func(s *azureOperationState) *azureOperationState {
		s.Blob = blob
		return s
	})
	var offset int64
	for offset < properties.Size {
		block := min(properties.Size-offset, 4*1024*1024)
		err = p.environment(china).storageRetrier.Do(ctx, "upload blob pages", func(ctx context.Context) error {
			_, inErr := p.environment(china).storageClient.ServiceClient().NewContainerClient(p.pubCfg.StorageContainer).
				NewPageBlobClient(blob).UploadPagesFromURL(ctx, url, offset, offset, block, nil)
			if inErr != nil {
				return fmt.Errorf("cannot upload to blob %s in container %s: %w", blob, p.pubCfg.StorageContainer, inErr)
			}

			return nil
		})
		if err != nil {
			return "", "", err
		}
		offset += block
	}
	log.Debug(ctx, "Blob uploaded")

	return blob,
		p.environment(china).storageClient.ServiceClient().NewContainerClient(p.pubCfg.StorageContainer).NewPageBlobClient(blob).URL(), nil
}

func (p *azure) createImage(ctx context.Context, blobURL, image string, bios, china bool) (string, error) {
	imageName := image
	gen := armcompute.HyperVGenerationTypesV2
	if bios {
		imageName += "-bios"
		gen = armcompute.HyperVGenerationTypesV1
	}
	imageName += ".vhd"
	ctx = log.WithValues(ctx, "imageName", imageName)

	region := p.pubCfg.Region
	if china {
		region = p.pubCfg.RegionChina
	}

	log.Info(ctx, "Creating image")
	var resumeToken string
	var r armcompute.ImagesClientCreateOrUpdateResponse
	err := p.environment(china).retrier.Do(ctx, "create image", func(ctx context.Context) error {
		poller, inErr := p.environment(china).imagesClient.BeginCreateOrUpdate(ctx, p.pubCfg.ResourceGroup, imageName, armcompute.Image{
			Location: &region,
			Properties: &armcompute.ImageProperties{
				HyperVGeneration: &gen,
				StorageProfile: &armcompute.ImageStorageProfile{
					OSDisk: &armcompute.ImageOSDisk{
						OSState: new(armcompute.OperatingSystemStateTypesGeneralized),
						OSType:  new(armcompute.OperatingSystemTypesLinux),
						BlobURI: &blobURL,
						Caching: new(armcompute.CachingTypesReadWrite),
					},
				},
			},
		}, nil)
		if inErr != nil {
			return fmt.Errorf("cannot create or update image %s: %w", imageName, inErr)
		}

		if poller.Done() {
			r, inErr = poller.Result(ctx)
			if inErr != nil {
				return fmt.Errorf("cannot create or update image %s: %w", imageName, inErr)
			}

			return nil
		}

		resumeToken, inErr = poller.ResumeToken()
		if inErr != nil {
			return fmt.Errorf("cannot create or update image %s: %w", imageName, inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	resilience.UpdateOperation(ctx, func(s *azureOperationState) *azureOperationState {
		s.Image = imageName
		return s
	})

	if resumeToken != "" {
		err = p.environment(china).retrier.Do(ctx, "await image", func(ctx context.Context) error {
			poller, inErr := p.environment(china).imagesClient.BeginCreateOrUpdate(ctx, p.pubCfg.ResourceGroup, imageName,
				armcompute.Image{}, &armcompute.ImagesClientBeginCreateOrUpdateOptions{
					ResumeToken: resumeToken,
				})
			if inErr != nil {
				return fmt.Errorf("cannot create or update image %s: %w", imageName, inErr)
			}

			r, inErr = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{
				Frequency: statusPollInterval,
			})
			if inErr != nil {
				return fmt.Errorf("cannot create or update image %s: %w", imageName, inErr)
			}

			return nil
		})
		if err != nil {
			return "", err
		}
	}

	if r.ID == nil {
		return "", fmt.Errorf("cannot create or update image %s: missing ID", imageName)
	}

	return *r.ID, nil
}

func (p *azure) createImageVersion(ctx context.Context, imageDefinition, imageVersion, imageID string, secureBoot bool, _, kek, db string,
	china bool,
) error {
	var security *armcompute.ImageVersionSecurityProfile
	if secureBoot {
		security = &armcompute.ImageVersionSecurityProfile{
			UefiSettings: &armcompute.GalleryImageVersionUefiSettings{
				AdditionalSignatures: &armcompute.UefiKeySignatures{
					Db: []*armcompute.UefiKey{
						{
							Type: new(armcompute.UefiKeyTypeX509),
							Value: []*string{
								&db,
							},
						},
					},
					Kek: []*armcompute.UefiKey{
						{
							Type: new(armcompute.UefiKeyTypeX509),
							Value: []*string{
								&kek,
							},
						},
					},
					// Currently supplying a PK and using UefiSignatureTemplateNameNoSignatureTemplate does not work.
					// Pk: &armcompute.UefiKey{
					// 	Type: ptr.P(armcompute.UefiKeyTypeX509),
					// 	Value: []*string{
					// 		&pk,
					// 	},
					// },
				},
				SignatureTemplateNames: []*armcompute.UefiSignatureTemplateName{
					new(armcompute.UefiSignatureTemplateNameMicrosoftUefiCertificateAuthorityTemplate),
				},
			},
		}
	}

	region := p.pubCfg.Region
	regions := p.environment(china).regions
	if china {
		region = p.pubCfg.RegionChina
	}

	targetRegions := make([]*armcompute.TargetRegion, 0, len(regions))
	for _, r := range regions {
		targetRegions = append(targetRegions, &armcompute.TargetRegion{
			Name: &r,
		})
	}
	ctx = log.WithValues(ctx, "imageDefinition", imageDefinition, "imageVersion", imageVersion)

	log.Info(ctx, "Creating image version")
	var resumeToken string
	err := p.environment(china).retrier.Do(ctx, "create image version", func(ctx context.Context) error {
		poller, inErr := p.environment(china).galleryImageVersionsClient.BeginCreateOrUpdate(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, imageVersion, armcompute.GalleryImageVersion{
				Location: &region,
				Properties: &armcompute.GalleryImageVersionProperties{
					StorageProfile: &armcompute.GalleryImageVersionStorageProfile{
						Source: &armcompute.GalleryArtifactVersionFullSource{
							ID: &imageID,
						},
					},
					PublishingProfile: &armcompute.GalleryImageVersionPublishingProfile{
						ReplicaCount:       new(int32(1)),
						StorageAccountType: new(armcompute.StorageAccountTypeStandardLRS),
						TargetRegions:      targetRegions,
					},
					SafetyProfile: &armcompute.GalleryImageVersionSafetyProfile{
						BlockDeletionBeforeEndOfLife: new(false),
					},
					SecurityProfile: security,
				},
				Tags: map[string]*string{
					"component": new("gardenlinux"),
				},
			}, nil)
		if inErr != nil {
			return fmt.Errorf("cannot create or update image version: %w", inErr)
		}

		if poller.Done() {
			_, inErr = poller.Result(ctx)
			if inErr != nil {
				return fmt.Errorf("cannot create or update image version: %w", inErr)
			}

			return nil
		}

		resumeToken, inErr = poller.ResumeToken()
		if inErr != nil {
			return fmt.Errorf("cannot create or update image version: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}
	resilience.UpdateOperation(ctx, func(s *azureOperationState) *azureOperationState {
		s.Version.Version = imageVersion
		s.Version.Definition = imageDefinition
		return s
	})

	if resumeToken == "" {
		return nil
	}

	err = p.environment(china).retrier.Do(ctx, "await image version", func(ctx context.Context) error {
		poller, inErr := p.environment(china).galleryImageVersionsClient.BeginCreateOrUpdate(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, imageVersion, armcompute.GalleryImageVersion{},
			&armcompute.GalleryImageVersionsClientBeginCreateOrUpdateOptions{
				ResumeToken: resumeToken,
			})
		if inErr != nil {
			return fmt.Errorf("cannot create or update image version: %w", inErr)
		}

		_, inErr = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{
			Frequency: statusPollInterval,
		})
		if inErr != nil {
			return fmt.Errorf("cannot create or update image version: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

func (p *azure) getPublicID(ctx context.Context, imageDefinition, imageVersion string, china bool) (string, error) {
	region := p.pubCfg.Region
	if china {
		region = p.pubCfg.RegionChina
	}

	log.Debug(ctx, "Getting gallery")
	var gr armcompute.GalleriesClientGetResponse
	err := p.environment(china).retrier.Do(ctx, "get gallery", func(ctx context.Context) error {
		var inErr error
		gr, inErr = p.environment(china).galleriesClient.Get(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery, nil)
		if inErr != nil {
			return fmt.Errorf("cannot get gallery: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	if gr.Properties == nil || gr.Properties.SharingProfile == nil || gr.Properties.SharingProfile.CommunityGalleryInfo == nil ||
		len(gr.Properties.SharingProfile.CommunityGalleryInfo.PublicNames) != 1 ||
		gr.Properties.SharingProfile.CommunityGalleryInfo.PublicNames[0] == nil {
		return "", errors.New("cannot get gallery: missing public name")
	}
	publicName := *gr.Properties.SharingProfile.CommunityGalleryInfo.PublicNames[0]

	log.Debug(ctx, "Getting image version")
	var givr armcompute.CommunityGalleryImageVersionsClientGetResponse
	err = p.environment(china).retrier.Do(ctx, "get community gallery image version", func(ctx context.Context) error {
		var inErr error
		givr, inErr = p.environment(china).communityGalleryImageVersionsClient.Get(ctx, region, publicName, imageDefinition, imageVersion,
			nil)
		if inErr != nil {
			return fmt.Errorf("cannot get community gallery image version: %w", inErr)
		}

		return nil
	})
	// Azure SDK issue 27470 workaround (temporary). Remove this block, and every block bracketed by this note, once
	// locations/communityGalleries serves the SDK native API version — getPublicID hard-fails then to flag that this is due for removal.
	if err == nil {
		return "", errors.New("community gallery API version workaround for Azure SDK issue 27470 is obsolete and must be removed")
	}
	respErr, ok := errors.AsType[*azcore.ResponseError](err)
	if ok && respErr.StatusCode == http.StatusBadRequest && respErr.ErrorCode == "NoRegisteredProviderFound" {
		err = p.environment(china).retrier.Do(ctx, "get community gallery image version with API version override",
			func(ctx context.Context) error {
				var inErr error
				givr, inErr = p.environment(china).communityGalleryImageVersionsClientOverride.Get(ctx, region, publicName,
					imageDefinition, imageVersion, nil)
				if inErr != nil {
					return fmt.Errorf("cannot get community gallery image version: %w", inErr)
				}

				return nil
			})
	}
	// End Azure SDK issue 27470 workaround.
	if err != nil {
		return "", err
	}
	if givr.Identifier == nil || givr.Identifier.UniqueID == nil {
		return "", errors.New("cannot get community gallery image version: missing unique ID")
	}

	return *givr.Identifier.UniqueID, nil
}

func (p *azure) deleteBlob(ctx context.Context, blob string, steamroll, china bool) error {
	ctx = log.WithValues(ctx, "container", p.pubCfg.StorageContainer, "blob", blob)

	log.Info(ctx, "Deleting blob")
	err := p.environment(china).storageRetrier.Do(ctx, "delete blob", func(ctx context.Context) error {
		_, inErr := p.environment(china).storageClient.ServiceClient().NewContainerClient(p.pubCfg.StorageContainer).
			NewPageBlobClient(blob).Delete(ctx, &azblob.DeleteBlobOptions{
			DeleteSnapshots: new(azblob.DeleteSnapshotsOptionTypeInclude),
		})
		if inErr != nil {
			return fmt.Errorf("cannot delete blob: %w", inErr)
		}

		return nil
	})
	if err != nil {
		respErr, ok := errors.AsType[*azcore.ResponseError](err)
		if steamroll && ok && respErr.StatusCode == http.StatusNotFound {
			log.Debug(ctx, "Blob not found but the steamroller keeps going")
			return nil
		}
		return err
	}
	resilience.UpdateOperation(ctx, func(s *azureOperationState) *azureOperationState {
		s.Blob = ""
		return s
	})

	return nil
}

func (p *azure) ImageAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".vhd")
}

func (p *azure) RootfsAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".tar")
}

func (*azure) Reversible(_ *gardenlinux.Manifest, key string) (bool, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (p *azure) Unpublish(ctx context.Context, manifest *gardenlinux.Manifest, key string, steamroll bool) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return err
	}

	if manifest.Platform != "azure" {
		return fmt.Errorf("invalid manifest: invalid platform %s for target %s", manifest.Platform, p.Type())
	}

	var pubOut azurePublishingOutput
	pubOut, err = publishingOutputFromManifest[azurePublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if len(pubOut.Images) == 0 {
		return errors.New("invalid manifest: missing published images")
	}

	deleteImages := concurrency.NewActivity(ctx)
	for _, img := range pubOut.Images {
		deleteImages.Go(func(ctx context.Context) error {
			ctx = log.WithValues(ctx, "cloud", img.Cloud, "imageID", img.ID)

			china := img.Cloud == "china"

			imageDefinition, image, imageVersion, inErr := p.getMetadata(ctx, img.ID, china)
			if inErr != nil {
				respErr, ok := errors.AsType[*azcore.ResponseError](inErr)
				if steamroll && ok && respErr.StatusCode == http.StatusNotFound {
					log.Debug(ctx, "Image not found but the steamroller keeps going")
					return nil
				}
				return fmt.Errorf("cannot get metadata: %w", inErr)
			}
			ctx = log.WithValues(ctx, "imageDefinition", imageDefinition, "imageVersion", imageVersion, "image", image)

			inErr = p.deleteImageVersion(ctx, imageDefinition, imageVersion, steamroll, china)
			if inErr != nil {
				return fmt.Errorf("cannot delete image version %s for image definition %s: %w", imageVersion, imageDefinition, inErr)
			}

			inErr = p.deleteImage(ctx, image, steamroll, china)
			if inErr != nil {
				return fmt.Errorf("cannot delete image %s: %w", image, inErr)
			}

			inErr = p.deleteEmptyImageDefinition(ctx, imageDefinition, china)
			if inErr != nil {
				return fmt.Errorf("cannot delete image definition %s: %w", imageDefinition, inErr)
			}

			return nil
		})
	}
	return deleteImages.Wait()
}

func (p *azure) getMetadata(ctx context.Context, imageID string, china bool) (string, string, string, error) {
	parts := strings.Split(imageID, "/")
	if len(parts) != 7 {
		return "", "", "", fmt.Errorf("invalid image ID %s", imageID)
	}
	imageGallery := parts[2]
	imageDefinition := parts[4]
	imageVersion := parts[6]

	log.Debug(ctx, "Getting gallery")
	var gr armcompute.GalleriesClientGetResponse
	err := p.environment(china).retrier.Do(ctx, "get gallery", func(ctx context.Context) error {
		var inErr error
		gr, inErr = p.environment(china).galleriesClient.Get(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery, nil)
		if inErr != nil {
			return fmt.Errorf("cannot get gallery %s: %w", p.pubCfg.Gallery, inErr)
		}

		return nil
	})
	if err != nil {
		return "", "", "", err
	}
	if gr.Properties == nil || gr.Properties.SharingProfile == nil || gr.Properties.SharingProfile.CommunityGalleryInfo == nil {
		return "", "", "", fmt.Errorf("cannot get gallery %s: missing public names", p.pubCfg.Gallery)
	}
	found := false
	for _, name := range gr.Properties.SharingProfile.CommunityGalleryInfo.PublicNames {
		if name == nil {
			return "", "", "", fmt.Errorf("cannot get gallery %s: missing public name", p.pubCfg.Gallery)
		}
		if *name == imageGallery {
			found = true
			break
		}
	}
	if !found {
		return "", "", "", fmt.Errorf("cannot get gallery %s: no public name matches gallery %s", p.pubCfg.Gallery, imageGallery)
	}

	log.Debug(ctx, "Getting gallery image version")
	var givr armcompute.GalleryImageVersionsClientGetResponse
	err = p.environment(china).retrier.Do(ctx, "get gallery image version", func(ctx context.Context) error {
		var inErr error
		givr, inErr = p.environment(china).galleryImageVersionsClient.Get(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery, imageDefinition,
			imageVersion, nil)
		if inErr != nil {
			return fmt.Errorf("cannot get gallery image version: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", "", "", err
	}
	if givr.Properties == nil || givr.Properties.StorageProfile == nil || givr.Properties.StorageProfile.Source == nil ||
		givr.Properties.StorageProfile.Source.ID == nil {
		return "", "", "", errors.New("cannot get gallery image version: missing source ID")
	}
	parts = strings.Split(*givr.Properties.StorageProfile.Source.ID, "/")
	if len(parts) != 9 {
		return "", "", "", fmt.Errorf("cannot get gallery image version: invalid source %s", *givr.Properties.StorageProfile.Source.ID)
	}
	image := parts[8]

	return imageDefinition, image, imageVersion, nil
}

func (p *azure) deleteImageVersion(ctx context.Context, imageDefinition, imageVersion string, _, china bool) error {
	log.Info(ctx, "Deleting image version")
	var resumeToken string
	err := p.environment(china).retrier.Do(ctx, "delete image version", func(ctx context.Context) error {
		poller, inErr := p.environment(china).galleryImageVersionsClient.BeginDelete(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, imageVersion, nil)
		if inErr != nil {
			return fmt.Errorf("cannot delete gallery image version: %w", inErr)
		}

		if poller.Done() {
			_, inErr = poller.Result(ctx)
			if inErr != nil {
				return fmt.Errorf("cannot delete gallery image version: %w", inErr)
			}

			return nil
		}

		resumeToken, inErr = poller.ResumeToken()
		if inErr != nil {
			return fmt.Errorf("cannot delete gallery image version: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if resumeToken == "" {
		return nil
	}

	err = p.environment(china).retrier.Do(ctx, "await image version deletion", func(ctx context.Context) error {
		poller, inErr := p.environment(china).galleryImageVersionsClient.BeginDelete(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, imageVersion, &armcompute.GalleryImageVersionsClientBeginDeleteOptions{
				ResumeToken: resumeToken,
			})
		if inErr != nil {
			return fmt.Errorf("cannot delete gallery image version: %w", inErr)
		}

		_, inErr = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{
			Frequency: statusPollInterval,
		})
		if inErr != nil {
			return fmt.Errorf("cannot delete gallery image version: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

func (p *azure) deleteImage(ctx context.Context, image string, _, china bool) error {
	log.Info(ctx, "Deleting image")
	var resumeToken string
	err := p.environment(china).retrier.Do(ctx, "delete image", func(ctx context.Context) error {
		poller, inErr := p.environment(china).imagesClient.BeginDelete(ctx, p.pubCfg.ResourceGroup, image, nil)
		if inErr != nil {
			return fmt.Errorf("cannot delete image: %w", inErr)
		}

		if poller.Done() {
			_, inErr = poller.Result(ctx)
			if inErr != nil {
				return fmt.Errorf("cannot delete image: %w", inErr)
			}

			return nil
		}

		resumeToken, inErr = poller.ResumeToken()
		if inErr != nil {
			return fmt.Errorf("cannot delete image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if resumeToken == "" {
		return nil
	}

	err = p.environment(china).retrier.Do(ctx, "await image deletion", func(ctx context.Context) error {
		poller, inErr := p.environment(china).imagesClient.BeginDelete(ctx, p.pubCfg.ResourceGroup, image,
			&armcompute.ImagesClientBeginDeleteOptions{
				ResumeToken: resumeToken,
			})
		if inErr != nil {
			return fmt.Errorf("cannot delete image: %w", inErr)
		}

		_, inErr = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{
			Frequency: statusPollInterval,
		})
		if inErr != nil {
			return fmt.Errorf("cannot delete image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

func (p *azure) deleteEmptyImageDefinition(ctx context.Context, imageDefinition string, china bool) error {
	log.Debug(ctx, "Listing image versions")
	var page armcompute.GalleryImageVersionsClientListByGalleryImageResponse
	err := p.environment(china).retrier.Do(ctx, "list gallery image versions", func(ctx context.Context) error {
		pager := p.environment(china).galleryImageVersionsClient.NewListByGalleryImagePager(p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, nil)
		var inErr error
		page, inErr = pager.NextPage(ctx)
		if inErr != nil {
			return fmt.Errorf("cannot list gallery image versions: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if len(page.Value) != 0 {
		return nil
	}

	log.Info(ctx, "Deleting image definition")
	var resumeToken string
	err = p.environment(china).retrier.Do(ctx, "delete image definition", func(ctx context.Context) error {
		poller, inErr := p.environment(china).galleryImagesClient.BeginDelete(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, nil)
		if inErr != nil {
			return fmt.Errorf("cannot delete gallery image definition: %w", inErr)
		}

		if poller.Done() {
			_, inErr = poller.Result(ctx)
			if inErr != nil {
				return fmt.Errorf("cannot delete gallery image definition: %w", inErr)
			}

			return nil
		}

		resumeToken, inErr = poller.ResumeToken()
		if inErr != nil {
			return fmt.Errorf("cannot delete gallery image definition: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if resumeToken == "" {
		return nil
	}

	err = p.environment(china).retrier.Do(ctx, "await image definition deletion", func(ctx context.Context) error {
		poller, inErr := p.environment(china).galleryImagesClient.BeginDelete(ctx, p.pubCfg.ResourceGroup, p.pubCfg.Gallery,
			imageDefinition, &armcompute.GalleryImagesClientBeginDeleteOptions{
				ResumeToken: resumeToken,
			})
		if inErr != nil {
			return fmt.Errorf("cannot delete gallery image definition: %w", inErr)
		}

		_, inErr = poller.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{
			Frequency: statusPollInterval,
		})
		if inErr != nil {
			return fmt.Errorf("cannot delete gallery image definition: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

func (p *azure) RollbackDomain() string {
	if !p.isConfigured() {
		return ""
	}

	return "azure"
}

func (p *azure) Rollback(ctx context.Context, operations map[string]resilience.Operation) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	rollbackTasks := concurrency.NewActivity(ctx)
	for _, op := range operations {
		state, err := resilience.ParseOperationState[*azureOperationState](op.State)
		if err != nil {
			return err
		}

		if state.Blob != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "blob", state.Blob)

				inErr := p.deleteBlob(ctx, state.Blob, true, state.China)
				if inErr != nil {
					return fmt.Errorf("cannot delete blob %s: %w", state.Blob, inErr)
				}

				return nil
			})
		}

		if state.Image != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "image", state.Image)

				inErr := p.deleteImage(ctx, state.Image, true, state.China)
				if inErr != nil {
					return fmt.Errorf("cannot delete image %s: %w", state.Image, inErr)
				}

				return nil
			})
		}

		if state.Version.Version != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "imageDefinition", state.Version.Definition, "imageVersion", state.Version.Version)

				inErr := p.deleteImageVersion(ctx, state.Version.Definition, state.Version.Version, true, state.China)
				if inErr != nil {
					return fmt.Errorf("cannot delete image version %s for image definition %s: %w", state.Version, state.Version.Definition,
						inErr)
				}

				return nil
			})
		}
	}
	return rollbackTasks.Wait()
}

func (p *azure) Configure(rawCfg map[string]any) error {
	err := parseConfig(rawCfg, &p.pubCfg)
	if err != nil {
		return err
	}

	switch {
	case p.pubCfg.Source == "":
		return errors.New("missing source")
	case p.pubCfg.Config == "":
		return errors.New("missing config")
	case p.pubCfg.StorageContainer == "":
		return errors.New("missing storage container")
	case p.pubCfg.ResourceGroup == "":
		return errors.New("missing resource group")
	case p.pubCfg.Gallery == "":
		return errors.New("missing gallery")
	case p.pubCfg.Region == "":
		return errors.New("missing region")
	case p.pubCfg.ImagePrefix == "":
		return errors.New("missing image prefix")
	case p.pubCfg.ImageDescription == "":
		return errors.New("missing image description")
	case p.pubCfg.ImageEULA == "":
		return errors.New("missing image EULA")
	case p.pubCfg.ImageReleaseNote == "":
		return errors.New("missing image release note")
	case p.pubCfg.ImagePublisher == "":
		return errors.New("missing image publisher")
	case p.pubCfg.ImageOffer == "":
		return errors.New("missing image offer")
	case p.pubCfg.ImageSKUPrefix == "":
		return errors.New("missing image SKU prefix")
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
	worldEnv.storageRetrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
		return int(worldEnv.storageCredsGen.Load())
	}), guard.DelegatingTimeoutPolicy{})

	if p.enableChina {
		chinaEnv := p.environment(true)
		chinaEnv.retrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
			return int(chinaEnv.credsGen.Load())
		}), guard.DelegatingTimeoutPolicy{})
		chinaEnv.storageRetrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
			return int(chinaEnv.storageCredsGen.Load())
		}), guard.DelegatingTimeoutPolicy{})
	}

	err = p.base.RegisterTypeRef[credsprovider.CredsSource](p, &p.credsSource)
	if err != nil {
		return fmt.Errorf("cannot register credentials: %w", err)
	}

	err = p.base.RegisterRef[ArtifactSource](p, &p.source, p.pubCfg.Source)
	if err != nil {
		return fmt.Errorf("cannot register source: %w", err)
	}

	if p.pubCfg.SourceChina != "" {
		err = p.base.RegisterRef[ArtifactSource](p, &p.sourceChina, p.pubCfg.SourceChina)
		if err != nil {
			return fmt.Errorf("cannot register source: %w", err)
		}
	}

	return nil
}

func (*azure) Configurables() []module.Configurable {
	return nil
}

func (p *azure) Start(ctx context.Context) error {
	err := p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
		Type:   p.Type() + "_storage",
		Config: p.pubCfg.Config,
		Role:   "target",
	}, func(ctx context.Context, creds map[string]any) error {
		return p.applyStorageCredentials(ctx, creds, false)
	})
	if err != nil {
		return fmt.Errorf("cannot acquire credentials for config %s: %w", p.pubCfg.Config, err)
	}

	if p.enableChina {
		err = p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
			Type:   p.Type() + "_storage",
			Config: p.pubCfg.ConfigChina,
			Role:   "target",
		}, func(ctx context.Context, creds map[string]any) error {
			return p.applyStorageCredentials(ctx, creds, true)
		})
		if err != nil {
			return fmt.Errorf("cannot acquire credentials for config %s: %w", p.pubCfg.ConfigChina, err)
		}
	}

	err = p.credsSource.AcquireCreds(ctx, credsprovider.CredsID{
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

func (p *azure) Stop(ctx context.Context) error {
	if p.pubCfg.Config != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type() + "_storage",
			Config: p.pubCfg.Config,
			Role:   "target",
		})

		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.pubCfg.Config,
			Role:   "target",
		})
	}

	if p.pubCfg.ConfigChina != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type() + "_storage",
			Config: p.pubCfg.ConfigChina,
			Role:   "target",
		})

		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.pubCfg.ConfigChina,
			Role:   "target",
		})
	}

	return nil
}
