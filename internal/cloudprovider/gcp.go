package cloudprovider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"cloud.google.com/go/storage"
	"github.com/google/uuid"
	"github.com/googleapis/gax-go/v2"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	transporthttp "google.golang.org/api/transport/http"

	"github.com/gardenlinux/glci/internal/concurrency"
	"github.com/gardenlinux/glci/internal/credsprovider"
	"github.com/gardenlinux/glci/internal/env"
	"github.com/gardenlinux/glci/internal/gardenlinux"
	"github.com/gardenlinux/glci/internal/guard"
	"github.com/gardenlinux/glci/internal/hsh"
	"github.com/gardenlinux/glci/internal/log"
	"github.com/gardenlinux/glci/internal/module"
	"github.com/gardenlinux/glci/internal/ocm/access"
	"github.com/gardenlinux/glci/internal/resilience"
)

//nolint:gochecknoinits // Required for automatic registration.
func init() {
	env.Clean("BMS_")
	env.Clean("CLOUD_RUN_")
	env.Clean("CONTAINER_")
	env.Clean("CSM_")
	env.Clean("DYNAMIC_")
	env.Clean("ENABLE_ENTERPRISE_")
	env.Clean("EXPERIMENTAL_GOOGLE_")
	env.Clean("FUNCTION_")
	env.Clean("GAE_")
	env.Clean("GCE_")
	env.Clean("GCP_")
	env.Clean("GOOGLE_")
	env.Clean("GO_OTEL_")
	env.Clean("GO_STORAGE_")
	env.Clean("GRPC_")
	env.Clean("HOSTNAME")
	env.Clean("KUBERNETES_")
	env.Clean("K_")
	env.Clean("NAMESPACE")
	env.Clean("OTEL_")
	env.Clean("S2A_")
	env.Clean("STORAGE_")

	module.RegisterImpl(PublishingTargetCategory, "GCP", func(b *module.Base) PublishingTarget {
		return &gcp{
			Base: b,
		}
	})
}

func (*gcp) Type() string {
	return "GCP"
}

func (*gcp) Resources() []string {
	return []string{"gcp:world"}
}

func (*gcp) DestinationKeys() []string {
	return []string{"default"}
}

func (p *gcp) PrimarySource() ObjectSource {
	return p.source
}

type gcp struct {
	*module.Base
	nonFusableTarget
	noReplicationsTarget

	credsSource credsprovider.CredsSource
	source      ObjectSource

	pubCfg gcpPublishingConfig

	world gcpEnvironment
}

type gcpEnvironment struct {
	tokenSource gcpTokenSource
	credsGen    atomic.Int64

	retrier        guard.Retrier
	storageRetrier guard.Retrier
	uploadRetrier  guard.Retrier

	storageClient          *storage.Client
	imagesClient           *compute.ImagesClient
	globalOperationsClient *compute.GlobalOperationsClient
}

type gcpPublishingConfig struct {
	Source  string `mapstructure:"source"`
	Config  string `mapstructure:"config"`
	Project string `mapstructure:"project"`
	Bucket  string `mapstructure:"bucket"`
}

func (p *gcp) isConfigured() bool {
	environment := p.environment()

	return environment.storageClient != nil && environment.imagesClient != nil && environment.globalOperationsClient != nil
}

type gcpOperationState struct {
	Blob         string `json:"blob,omitzero"`
	PublishToken string `json:"publish_token,omitzero"`
	ID           string `json:"id,omitzero"`
}

type gcpPublishingOutput struct {
	Project string `yaml:"gcp_project_name,omitzero"`
	ID      string `yaml:"gcp_image_id,omitzero"`
	Image   string `yaml:"gcp_image_name,omitzero"`
}

type gcpCredentials struct {
	ServiceAccountEmail string `mapstructure:"service_account_email"`
	Token               string `mapstructure:"token"`
}

type gcpTokenSource struct {
	credentials atomic.Pointer[gcpCredentials]
}

func (p *gcpTokenSource) Token() (*oauth2.Token, error) {
	creds := p.credentials.Load()
	if creds == nil {
		return nil, errors.New("credentials not set")
	}

	return &oauth2.Token{
		AccessToken: creds.Token,
	}, nil
}

func (p *gcpTokenSource) serviceAccountEmail() (string, error) {
	creds := p.credentials.Load()
	if creds == nil {
		return "", errors.New("credentials not set")
	}

	return creds.ServiceAccountEmail, nil
}

func (p *gcp) applyCredentials(ctx context.Context, rawCreds map[string]any) error {
	var creds gcpCredentials
	err := parseCredentials(rawCreds, &creds)
	if err != nil {
		return err
	}
	switch {
	case creds.ServiceAccountEmail == "":
		return errors.New("invalid credentials: missing service account email")
	case creds.Token == "":
		return errors.New("invalid credentials: missing token")
	}

	environment := p.environment()
	environment.tokenSource.credentials.Store(&creds)
	environment.credsGen.Add(1)

	if environment.storageClient != nil && environment.imagesClient != nil && environment.globalOperationsClient != nil {
		return nil
	}

	var retryTransport http.RoundTripper
	retryTransport, err = guard.NewRetryTransport()
	if err != nil {
		return err
	}

	var transport http.RoundTripper
	transport, err = transporthttp.NewTransport(ctx, retryTransport, option.WithTokenSource(&environment.tokenSource))
	if err != nil {
		return fmt.Errorf("cannot create transport: %w", err)
	}
	c := &http.Client{
		Transport: transport,
	}

	var storageClient *storage.Client
	var imagesClient *compute.ImagesClient
	var globalOperationsClient *compute.GlobalOperationsClient
	var success bool
	defer func() {
		if success {
			return
		}

		if storageClient != nil {
			_ = storageClient.Close()
		}
		if imagesClient != nil {
			_ = imagesClient.Close()
		}
		if globalOperationsClient != nil {
			_ = globalOperationsClient.Close()
		}
	}()

	storageClient, err = storage.NewClient(ctx, option.WithHTTPClient(c), option.WithoutAuthentication())
	if err != nil {
		return fmt.Errorf("cannot create storage client: %w", err)
	}

	imagesClient, err = compute.NewImagesRESTClient(ctx, option.WithHTTPClient(c))
	if err != nil {
		return fmt.Errorf("cannot create images client: %w", err)
	}
	*imagesClient.CallOptions = compute.ImagesCallOptions{}

	globalOperationsClient, err = compute.NewGlobalOperationsRESTClient(ctx, option.WithHTTPClient(c))
	if err != nil {
		return fmt.Errorf("cannot create global operations client: %w", err)
	}
	*globalOperationsClient.CallOptions = compute.GlobalOperationsCallOptions{}

	environment.storageClient = storageClient
	environment.imagesClient = imagesClient
	environment.globalOperationsClient = globalOperationsClient

	success = true
	return nil
}

func (p *gcp) environment() *gcpEnvironment {
	return &p.world
}

func (*gcp) imageName(flavor, version, committish string) string {
	flavor = hsh.Hash(fnv.New64(), flavor)
	version = strings.ReplaceAll(version, ".", "-")
	return fmt.Sprintf("gardenlinux-%s-%s-%.8s", flavor, version, committish)
}

func (*gcp) architecture(arch gardenlinux.Architecture) (string, error) {
	switch arch {
	case gardenlinux.ArchitectureAMD64:
		return "X86_64", nil

	case gardenlinux.ArchitectureARM64:
		return "ARM64", nil

	default:
		return "", fmt.Errorf("unknown architecture %s", arch)
	}
}

func (p *gcp) Destinations(manifest *gardenlinux.Manifest) []Destination {
	if manifest.Platform != "gcp" {
		return nil
	}

	return []Destination{{
		Target: p.Type(),
		Key:    "default",
	}}
}

func (p *gcp) IsPublished(manifest *gardenlinux.Manifest, key string) (bool, error) {
	if !p.isConfigured() {
		return false, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	var gcpOutput gcpPublishingOutput
	gcpOutput, err = publishingOutputFromManifest[gcpPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return false, err
	}

	return gcpOutput.Project != "" && gcpOutput.ID != "", nil
}

func (p *gcp) Publish(ctx context.Context, flavor string, manifest *gardenlinux.Manifest, key string) (PublishingOutput, error) {
	if !p.isConfigured() {
		return nil, errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	pl := platform(flavor)
	if pl != "gcp" {
		return nil, fmt.Errorf("invalid flavor %s for target %s", flavor, p.Type())
	}
	if pl != manifest.Platform {
		return nil, fmt.Errorf("flavor %s does not match platform %s", flavor, manifest.Platform)
	}

	image := p.imageName(flavor, manifest.Version, manifest.BuildCommittish)
	var imagePath gardenlinux.ObjectRef
	imagePath, err = manifest.ObjectRefBySuffix(".gcpimage.tar.gz")
	if err != nil {
		return nil, fmt.Errorf("missing image: %w", err)
	}
	var arch string
	arch, err = p.architecture(manifest.Architecture)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest %s: %w", flavor, err)
	}
	ctx = log.WithValues(ctx, "image", image, "architecture", arch, "source", p.pubCfg.Source, "project", p.pubCfg.Project)

	var secureBoot bool
	var pk, kek, db string
	secureBoot, pk, kek, db, err = p.prepareSecureBoot(ctx, p.source, manifest)
	if err != nil {
		return nil, fmt.Errorf("cannot prepare secureboot: %w", err)
	}
	ctx = log.WithValues(ctx, "secureBoot", secureBoot)

	publishToken := uuid.NewString()
	ctx = resilience.BeginOperation(ctx, "publish/"+image, &gcpOperationState{
		PublishToken: publishToken,
	})
	var blob, blobURL string
	blob, blobURL, err = p.uploadBlob(ctx, p.source, imagePath.Key, image)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot upload blob for image %s: %w", image, err))
	}

	var imageID string
	imageID, err = p.insertImage(ctx, blobURL, publishToken, image, arch, secureBoot, pk, kek, db)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot insert image %s from blob %s: %w", image, blob, err))
	}
	ctx = log.WithValues(ctx, "imageID", imageID)

	err = p.deleteBlob(ctx, blob)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot delete blob %s: %w", blob, err))
	}

	err = p.makePublic(ctx, imageID)
	if err != nil {
		return nil, resilience.FailOperation(ctx, fmt.Errorf("cannot make image ID %s public: %w", imageID, err))
	}
	resilience.CompleteOperation(ctx)

	return &gcpPublishingOutput{
		Project: p.pubCfg.Project,
		ID:      imageID,
		Image:   image,
	}, nil
}

func (*gcp) prepareSecureBoot(ctx context.Context, source ObjectSource, manifest *gardenlinux.Manifest) (bool, string, string, string,
	error,
) {
	var pk, kek, db string

	if manifest.SecureBoot {
		fetchCertificates := concurrency.NewActivity(ctx)

		fetchCertificates.Go(func(ctx context.Context) error {
			pkFile, inErr := manifest.ObjectRefBySuffix(".secureboot.pk.der")
			if inErr != nil {
				return fmt.Errorf("missing secureboot PK: %w", inErr)
			}
			ctx = log.WithValues(ctx, "key", pkFile.Key)

			var rawPK []byte
			rawPK, inErr = getObjectBytes(ctx, source, pkFile.Key)
			if inErr != nil {
				return fmt.Errorf("cannot get PK: %w", inErr)
			}
			pk = base64.StdEncoding.EncodeToString(rawPK)

			return nil
		})

		fetchCertificates.Go(func(ctx context.Context) error {
			kekFile, inErr := manifest.ObjectRefBySuffix(".secureboot.kek.der")
			if inErr != nil {
				return fmt.Errorf("missing KEK: %w", inErr)
			}
			ctx = log.WithValues(ctx, "key", kekFile.Key)

			var rawKEK []byte
			rawKEK, inErr = getObjectBytes(ctx, source, kekFile.Key)
			if inErr != nil {
				return fmt.Errorf("cannot get KEK: %w", inErr)
			}
			kek = base64.StdEncoding.EncodeToString(rawKEK)

			return nil
		})

		fetchCertificates.Go(func(ctx context.Context) error {
			dbFile, inErr := manifest.ObjectRefBySuffix(".secureboot.db.der")
			if inErr != nil {
				return fmt.Errorf("missing DB: %w", inErr)
			}
			ctx = log.WithValues(ctx, "key", dbFile.Key)

			var rawDB []byte
			rawDB, inErr = getObjectBytes(ctx, source, dbFile.Key)
			if inErr != nil {
				return fmt.Errorf("cannot get DB: %w", inErr)
			}
			db = base64.StdEncoding.EncodeToString(rawDB)

			return nil
		})

		err := fetchCertificates.Wait()
		if err != nil {
			return false, "", "", "", err
		}
	}

	return manifest.SecureBoot, pk, kek, db, nil
}

func (p *gcp) uploadBlob(ctx context.Context, source ObjectSource, key, image string) (string, string, error) {
	blob := image + ".tar.gz"
	ctx = log.WithValues(ctx, "bucket", p.pubCfg.Bucket, "key", key, "blob", blob)

	obj, err := getSeekableObject(ctx, source, key)
	if err != nil {
		return "", "", fmt.Errorf("cannot get blob: %w", err)
	}
	defer func() {
		_ = obj.Close()
	}()

	resilience.UpdateOperation(ctx, func(s *gcpOperationState) *gcpOperationState {
		s.Blob = blob
		return s
	})
	log.Info(ctx, "Uploading blob")
	bucket := p.environment().storageClient.Bucket(p.pubCfg.Bucket)
	err = p.environment().uploadRetrier.Do(ctx, "put object", func(ctx context.Context) error {
		inErr := func() error {
			_, inInErr := obj.Seek(0, io.SeekStart)
			if inInErr != nil {
				return fmt.Errorf("cannot rewind object: %w", inInErr)
			}

			writeCtx, cancel := context.WithCancel(ctx)
			defer cancel()

			w := bucket.Object(blob).Retryer(storage.WithPolicy(storage.RetryAlways), storage.WithMaxAttempts(guard.Retries+1),
				storage.WithBackoff(gax.Backoff{
					Initial: guard.RetryBaseDelay,
					Max:     guard.RetryMaxDelay,
				})).NewWriter(writeCtx)
			w.ChunkRetryDeadline = time.Duration(math.MaxInt64)

			_, inInErr = io.Copy(w, obj)
			if inInErr != nil {
				return fmt.Errorf("cannot copy object: %w", inInErr)
			}

			inInErr = w.Close()
			if inInErr != nil {
				return fmt.Errorf("cannot close object writer: %w", inInErr)
			}

			return nil
		}()
		if inErr != nil {
			return fmt.Errorf("cannot put object %s in bucket %s: %w", blob, p.pubCfg.Bucket, inErr)
		}

		return nil
	})
	if err != nil {
		return "", "", err
	}
	log.Debug(ctx, "Blob uploaded")

	err = obj.Close()
	if err != nil {
		return "", "", fmt.Errorf("cannot close blob: %w", err)
	}

	var url string
	log.Debug(ctx, "Signing URL")
	err = p.environment().storageRetrier.Do(ctx, "sign url", func(context.Context) error {
		accessID, inErr := p.environment().tokenSource.serviceAccountEmail()
		if inErr != nil {
			return fmt.Errorf("cannot get service account email: %w", inErr)
		}

		url, inErr = bucket.SignedURL(blob, &storage.SignedURLOptions{
			GoogleAccessID: accessID,
			Method:         "GET",
			Expires:        time.Now().Add(time.Hour * 7),
			Scheme:         storage.SigningSchemeV4,
		})
		if inErr != nil {
			return fmt.Errorf("cannot generate signed URL for blob %s: %w", blob, inErr)
		}

		return nil
	})
	if err != nil {
		return "", "", err
	}

	return blob, url, nil
}

func (p *gcp) insertImage(ctx context.Context, disk, publishToken, image, arch string, secureBoot bool, pk, kek, db string) (string,
	error,
) {
	imageResource := &computepb.Image{
		Architecture: &arch,
		GuestOsFeatures: []*computepb.GuestOsFeature{
			{
				Type: new("VIRTIO_SCSI_MULTIQUEUE"),
			},
			{
				Type: new("UEFI_COMPATIBLE"),
			},
			{
				Type: new("GVNIC"),
			},
		},
		Labels: map[string]string{
			"publish_token": publishToken,
		},
		Name: &image,
		RawDisk: &computepb.RawDisk{
			Source: &disk,
		},
	}
	if secureBoot {
		imageResource.ShieldedInstanceInitialState = &computepb.InitialStateConfig{
			Dbs: []*computepb.FileContentBuffer{
				{
					Content:  &db,
					FileType: new("X509"),
				},
			},
			Keks: []*computepb.FileContentBuffer{
				{
					Content:  &kek,
					FileType: new("X509"),
				},
			},
			Pk: &computepb.FileContentBuffer{
				Content:  &pk,
				FileType: new("X509"),
			},
		}
	}

	requestID := uuid.NewString()

	log.Info(ctx, "Inserting image")
	var op *compute.Operation
	err := p.environment().retrier.Do(ctx, "insert image", func(ctx context.Context) error {
		var inErr error
		op, inErr = p.environment().imagesClient.Insert(ctx, &computepb.InsertImageRequest{
			ImageResource: imageResource,
			Project:       p.pubCfg.Project,
			RequestId:     &requestID,
		})
		if inErr != nil {
			return fmt.Errorf("cannot insert image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	targetID := op.Proto().GetTargetId()
	if targetID == 0 {
		return "", errors.New("missing target ID")
	}
	imageID := strconv.FormatUint(targetID, 10)
	ctx = log.WithValues(ctx, "imageID", imageID)
	resilience.UpdateOperation(ctx, func(s *gcpOperationState) *gcpOperationState {
		s.ID = imageID
		return s
	})

	err = p.removePublishToken(ctx, imageID)
	if err != nil {
		return "", fmt.Errorf("cannot remove publish token from image ID %s: %w", imageID, err)
	}
	resilience.UpdateOperation(ctx, func(s *gcpOperationState) *gcpOperationState {
		s.PublishToken = ""
		return s
	})

	err = p.awaitOperation(ctx, "await image insertion", op.Name())
	if err != nil {
		return "", fmt.Errorf("cannot await image insertion: %w", err)
	}
	log.Info(ctx, "Image ready")

	return imageID, nil
}

func (p *gcp) removePublishToken(ctx context.Context, imageID string) error {
	var op *compute.Operation
	err := p.environment().retrier.Do(ctx, "set labels", func(ctx context.Context) error {
		log.Debug(ctx, "Getting image")
		img, inErr := p.environment().imagesClient.Get(ctx, &computepb.GetImageRequest{
			Image:   imageID,
			Project: p.pubCfg.Project,
		})
		if inErr != nil {
			return fmt.Errorf("cannot get image: %w", inErr)
		}

		labels := img.GetLabels()
		_, ok := labels["publish_token"]
		if !ok {
			return nil
		}
		delete(labels, "publish_token")

		log.Debug(ctx, "Setting labels")
		op, inErr = p.environment().imagesClient.SetLabels(ctx, &computepb.SetLabelsImageRequest{
			GlobalSetLabelsRequestResource: &computepb.GlobalSetLabelsRequest{
				LabelFingerprint: img.LabelFingerprint,
				Labels:           labels,
			},
			Project:  p.pubCfg.Project,
			Resource: imageID,
		})
		if inErr != nil {
			return fmt.Errorf("cannot set labels: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if op == nil {
		return nil
	}

	err = p.awaitOperation(ctx, "await labels", op.Name())
	if err != nil {
		return fmt.Errorf("cannot await labels: %w", err)
	}

	return nil
}

func (p *gcp) deleteBlob(ctx context.Context, blob string) error {
	log.Info(ctx, "Deleting blob")
	object := p.environment().storageClient.Bucket(p.pubCfg.Bucket).Object(blob)
	err := p.environment().storageRetrier.Do(ctx, "delete blob", func(ctx context.Context) error {
		log.Debug(ctx, "Getting blob attributes")
		attrs, inErr := object.Attrs(ctx)
		if inErr != nil {
			if errors.Is(inErr, storage.ErrObjectNotExist) {
				return nil
			}

			return fmt.Errorf("cannot get attributes of blob %s: %w", blob, inErr)
		}

		inErr = object.If(storage.Conditions{
			GenerationMatch: attrs.Generation,
		}).Delete(ctx)
		if inErr != nil {
			if errors.Is(inErr, storage.ErrObjectNotExist) {
				return nil
			}

			return fmt.Errorf("cannot delete blob %s: %w", blob, inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}
	resilience.UpdateOperation(ctx, func(s *gcpOperationState) *gcpOperationState {
		s.Blob = ""
		return s
	})

	return nil
}

func (p *gcp) makePublic(ctx context.Context, imageID string) error {
	log.Debug(ctx, "Setting IAM policy")
	err := p.environment().retrier.Do(ctx, "set IAM policy", func(ctx context.Context) error {
		_, inErr := p.environment().imagesClient.SetIamPolicy(ctx, &computepb.SetIamPolicyImageRequest{
			GlobalSetPolicyRequestResource: &computepb.GlobalSetPolicyRequest{
				Policy: &computepb.Policy{
					AuditConfigs: nil,
					Bindings: []*computepb.Binding{
						{
							Members: []string{
								"allAuthenticatedUsers",
							},
							Role: new("roles/compute.imageUser"),
						},
					},
					Version: new(int32(3)),
				},
			},
			Project:  p.pubCfg.Project,
			Resource: imageID,
		})
		if inErr != nil {
			return fmt.Errorf("cannot set IAM policy: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	return nil
}

func (p *gcp) ImageAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".gcpimage.tar.gz")
}

func (p *gcp) RootfsAccess(ctx context.Context, manifest *gardenlinux.Manifest, key string) (access.Spec, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return nil, err
	}

	return objectAccess(ctx, p.source, manifest, ".tar")
}

func (*gcp) Reversible(_ *gardenlinux.Manifest, key string) (bool, error) {
	err := validateDefaultKey(key)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (p *gcp) Unpublish(ctx context.Context, manifest *gardenlinux.Manifest, key string, steamroll bool) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	err := validateDefaultKey(key)
	if err != nil {
		return err
	}

	if manifest.Platform != "gcp" {
		return fmt.Errorf("invalid manifest: invalid platform %s for target %s", manifest.Platform, p.Type())
	}

	var pubOut gcpPublishingOutput
	pubOut, err = publishingOutputFromManifest[gcpPublishingOutput](manifest, Destination{
		Target: p.Type(),
		Key:    key,
	})
	if err != nil {
		return fmt.Errorf("invalid manifest: %w", err)
	}
	if pubOut.Project == "" || pubOut.ID == "" {
		return errors.New("invalid manifest: missing published images")
	}
	ctx = log.WithValues(ctx, "imageID", pubOut.ID, "project", pubOut.Project)

	var exists bool
	exists, err = p.imageExists(ctx, pubOut.ID)
	if err != nil {
		return fmt.Errorf("cannot check existence of image ID %s: %w", pubOut.ID, err)
	}

	if !exists {
		if steamroll {
			log.Debug(ctx, "Image not found but the steamroller keeps going")
			return nil
		}

		return fmt.Errorf("missing image ID %s", pubOut.ID)
	}

	err = p.deleteImage(ctx, pubOut.ID)
	if err != nil {
		return fmt.Errorf("cannot delete image ID %s: %w", pubOut.ID, err)
	}

	return nil
}

func (p *gcp) imageExists(ctx context.Context, imageID string) (bool, error) {
	log.Debug(ctx, "Getting image")
	var exists bool
	err := p.environment().retrier.Do(ctx, "get image", func(ctx context.Context) error {
		_, inErr := p.environment().imagesClient.Get(ctx, &computepb.GetImageRequest{
			Image:   imageID,
			Project: p.pubCfg.Project,
		})
		if inErr != nil {
			apiErr, ok := errors.AsType[*googleapi.Error](inErr)
			if ok && apiErr.Code == http.StatusNotFound {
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

func (p *gcp) deleteImage(ctx context.Context, imageID string) error {
	requestID := uuid.NewString()

	log.Info(ctx, "Deleting image")
	var op *compute.Operation
	err := p.environment().retrier.Do(ctx, "delete image", func(ctx context.Context) error {
		var inErr error
		op, inErr = p.environment().imagesClient.Delete(ctx, &computepb.DeleteImageRequest{
			Image:     imageID,
			Project:   p.pubCfg.Project,
			RequestId: &requestID,
		})
		if inErr != nil {
			apiErr, ok := errors.AsType[*googleapi.Error](inErr)
			if ok && apiErr.Code == http.StatusNotFound {
				return nil
			}

			return fmt.Errorf("cannot delete image: %w", inErr)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if op == nil {
		return nil
	}

	err = p.awaitOperation(ctx, "await image deletion", op.Name())
	if err != nil {
		return fmt.Errorf("cannot await image deletion: %w", err)
	}

	return nil
}

func (p *gcp) awaitOperation(ctx context.Context, operation, op string) error {
	log.Debug(ctx, "Getting operation")
	for {
		var o *computepb.Operation
		err := p.environment().retrier.Do(ctx, operation, func(ctx context.Context) error {
			var inErr error
			o, inErr = p.environment().globalOperationsClient.Get(ctx, &computepb.GetGlobalOperationRequest{
				Operation: op,
				Project:   p.pubCfg.Project,
			})
			if inErr != nil {
				return fmt.Errorf("cannot get operation status: %w", inErr)
			}

			return nil
		})
		if err != nil {
			return err
		}

		if o.GetStatus() == computepb.Operation_DONE {
			code := o.GetHttpErrorStatusCode()
			if code != 0 && (code < 200 || code > 299) {
				return fmt.Errorf("invalid operation status: expected 2xx, got %d: %q", code, o.GetHttpErrorMessage())
			}

			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-time.After(statusPollInterval):
		}
	}
}

func (p *gcp) RollbackDomain() string {
	if !p.isConfigured() {
		return ""
	}

	return "gcp"
}

func (p *gcp) Rollback(ctx context.Context, operations map[string]resilience.Operation) error {
	if !p.isConfigured() {
		return errors.New("config not set")
	}

	rollbackTasks := concurrency.NewActivity(ctx)
	for _, op := range operations {
		state, err := resilience.ParseOperationState[*gcpOperationState](op.State)
		if err != nil {
			return err
		}

		if state.Blob != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				ctx = log.WithValues(ctx, "blob", state.Blob)

				inErr := p.deleteBlob(ctx, state.Blob)
				if inErr != nil {
					return fmt.Errorf("cannot delete blob %s: %w", state.Blob, inErr)
				}

				return nil
			})
		}

		if state.ID != "" || state.PublishToken != "" {
			rollbackTasks.Go(func(ctx context.Context) error {
				var inErr error
				if state.ID != "" {
					ctx = log.WithValues(ctx, "imageID", state.ID)

					inErr = p.deleteImage(ctx, state.ID)
					if inErr != nil {
						return fmt.Errorf("cannot delete image ID %s: %w", state.ID, inErr)
					}
				}

				if state.PublishToken != "" {
					ctx = log.WithValues(ctx, "publishToken", state.PublishToken)

					inErr = p.deleteImages(ctx, state.PublishToken)
					if inErr != nil {
						return fmt.Errorf("cannot delete images with publish token %s: %w", state.PublishToken, inErr)
					}
				}

				return nil
			})
		}
	}
	return rollbackTasks.Wait()
}

func (p *gcp) deleteImages(ctx context.Context, publishToken string) error {
	log.Debug(ctx, "Listing images")
	var imageIDs []string
	err := p.environment().retrier.Do(ctx, "list images", func(ctx context.Context) error {
		imageIDs = make([]string, 0, 1)
		images := p.environment().imagesClient.List(ctx, &computepb.ListImagesRequest{
			Filter:  new(fmt.Sprintf("labels.publish_token = %q", publishToken)),
			Project: p.pubCfg.Project,
		})
		for {
			img, inErr := images.Next()
			if errors.Is(inErr, iterator.Done) {
				return nil
			}
			if inErr != nil {
				return fmt.Errorf("cannot list images: %w", inErr)
			}

			imageIDs = append(imageIDs, strconv.FormatUint(img.GetId(), 10))
		}
	})
	if err != nil {
		return err
	}

	for _, imageID := range imageIDs {
		imageCtx := log.WithValues(ctx, "strayImageID", imageID)

		err = p.deleteImage(imageCtx, imageID)
		if err != nil {
			return fmt.Errorf("cannot delete image ID %s: %w", imageID, err)
		}
	}

	return nil
}

func (p *gcp) Configure(rawCfg map[string]any) error {
	err := parseConfig(rawCfg, &p.pubCfg)
	if err != nil {
		return err
	}

	switch {
	case p.pubCfg.Source == "":
		return errors.New("missing source")
	case p.pubCfg.Config == "":
		return errors.New("missing config")
	case p.pubCfg.Project == "":
		return errors.New("missing project")
	case p.pubCfg.Bucket == "":
		return errors.New("missing bucket")
	}

	environment := p.environment()
	environment.retrier = guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{})
	environment.storageRetrier = guard.NewRetrier(guard.NewGenerationalRetryPolicy(func() int {
		return int(environment.credsGen.Load())
	}), guard.DelegatingTimeoutPolicy{})
	environment.uploadRetrier = guard.NewRetrier(guard.CountingRetryPolicy{}, guard.DelegatingTimeoutPolicy{})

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

func (*gcp) Configurables() []module.Configurable {
	return nil
}

func (p *gcp) Start(ctx context.Context) error {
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

func (p *gcp) Stop(ctx context.Context) error {
	if p.pubCfg.Config != "" {
		p.credsSource.ReleaseCreds(ctx, credsprovider.CredsID{
			Type:   p.Type(),
			Config: p.pubCfg.Config,
			Role:   "target",
		})
	}

	return p.destroyClients()
}

func (p *gcp) destroyClients() error {
	environment := p.environment()

	var err error
	if environment.storageClient != nil {
		closeErr := environment.storageClient.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("cannot close storage client: %w", closeErr))
		}
	}

	if environment.imagesClient != nil {
		closeErr := environment.imagesClient.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("cannot close images client: %w", closeErr))
		}
	}

	if environment.globalOperationsClient != nil {
		closeErr := environment.globalOperationsClient.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("cannot close global operations client: %w", closeErr))
		}
	}

	return err
}
