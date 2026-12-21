// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package tcloudpublickms

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	wrapping "github.com/openbao/go-kms-wrapping/v2"
	golangsdk "github.com/opentelekomcloud/gophertelekomcloud"
	"github.com/opentelekomcloud/gophertelekomcloud/openstack"
	kms "github.com/opentelekomcloud/gophertelekomcloud/openstack/kms/v1/keys"
)

const Type wrapping.WrapperType = "tcloudpublickms"

const (
	EnvTCloudPublicKmsKeyId         = "TCLOUDPUBLIC_KMS_KEY_ID"
	EnvTCloudPublicRegion           = "TCLOUDPUBLIC_REGION"
	EnvTCloudPublicProject          = "TCLOUDPUBLIC_PROJECT"
	EnvTCloudPublicAccessKey        = "TCLOUDPUBLIC_ACCESS_KEY"
	EnvTCloudPublicSecretKey        = "TCLOUDPUBLIC_SECRET_KEY"
	EnvTCloudPublicIdentityEndpoint = "TCLOUDPUBLIC_IDENTITY_ENDPOINT"

	EnvTCloudPublicIdentityProvider   = "TCLOUDPUBLIC_IDENTITY_PROVIDER"
	EnvTCloudPublicIDTokenFile        = "TCLOUDPUBLIC_ID_TOKEN_FILE"
	EnvTCloudPublicCredentialDuration = "TCLOUDPUBLIC_CREDENTIAL_DURATION"
)

// Ensure that we are implementing Wrapper
var _ wrapping.Wrapper = (*Wrapper)(nil)

// Wrapper is a Wrapper that uses T Cloud Public's KMS
type Wrapper struct {
	client *golangsdk.ServiceClient

	// keyId is the configured key ID or alias. It is used to request
	// encryption. We keep this separate from currentKeyId to support key
	// aliases/rotation.
	keyId string

	// currentKeyId is the resolved key ID from the last successful operation.
	currentKeyId *atomic.Value

	// Metadata fields stored for reporting
	region string
	// project is the T Cloud Public project/tenant scope.
	// Optional; when empty, the global KMS endpoint is used.
	project string

	refresher *credentialRefresher
}

// NewWrapper creates a new TCloudPublic Wrapper
func NewWrapper() *Wrapper {
	k := &Wrapper{
		currentKeyId: new(atomic.Value),
	}
	k.currentKeyId.Store("")
	return k
}

// SetConfig sets the fields on the TCloudPublic Wrapper object based on
// values from the config parameter.
//
// Order of precedence for T Cloud Public values (highest to lowest):
// * Environment variable (if not disabled via WithDisallowEnvVars)
// * Value from Vault configuration file
// Required: key_id, region, access_key, secret_key
// Optional: project (defaults to global scope), identity_endpoint
func (k *Wrapper) SetConfig(
	ctx context.Context,
	opt ...wrapping.Option,
) (*wrapping.WrapperConfig, error) {
	opts, err := getOpts(opt...)
	if err != nil {
		return nil, err
	}

	// Check and set KeyId
	switch {
	case os.Getenv(EnvTCloudPublicKmsKeyId) != "" && !opts.Options.WithDisallowEnvVars:
		k.keyId = os.Getenv(EnvTCloudPublicKmsKeyId)
	case opts.WithKeyId != "":
		k.keyId = opts.WithKeyId
	default:
		return nil, fmt.Errorf("'key_id' not found for T Cloud Public KMS wrapper configuration")
	}

	if err := k.setupClient(ctx, opts); err != nil {
		return nil, err
	}

	// Store non-sensitive configuration info
	wrapConfig := new(wrapping.WrapperConfig)
	wrapConfig.Metadata = make(map[string]string)
	wrapConfig.Metadata["region"] = k.region
	wrapConfig.Metadata["project"] = k.project
	wrapConfig.Metadata["key_id"] = k.keyId

	return wrapConfig, nil
}

// Type returns the type for this particular wrapper implementation
func (k *Wrapper) Type(_ context.Context) (wrapping.WrapperType, error) {
	return Type, nil
}

// KeyId returns the last known key id
func (k *Wrapper) KeyId(_ context.Context) (string, error) {
	return k.currentKeyId.Load().(string), nil
}

// Encrypt is used to encrypt the master key using the the T Cloud Public
// CMK. This returns the ciphertext, and/or any errors from this call. This
// should be called after the KMS client has been instantiated.
func (k *Wrapper) Encrypt(
	ctx context.Context,
	plaintext []byte,
	opt ...wrapping.Option,
) (*wrapping.BlobInfo, error) {
	if plaintext == nil {
		return nil, fmt.Errorf("given plaintext for encryption is nil")
	}

	if err := k.refreshCredentials(ctx); err != nil {
		return nil, err
	}

	env, err := wrapping.EnvelopeEncrypt(plaintext, opt...)
	if err != nil {
		return nil, fmt.Errorf("error wrapping data: %w", err)
	}

	// We use k.keyId (the config) here so that if it is an alias, KMS resolves
	// it to the latest version.
	resp, err := kms.EncryptData(
		k.client,
		kms.EncryptDataOpts{
			KeyID:     k.keyId,
			PlainText: base64.StdEncoding.EncodeToString(env.Key),
		},
	)
	if err != nil {
		return nil, fmt.Errorf("error encrypting data: %w", err)
	}

	// Store the actual resolved key ID returned by KMS.
	k.currentKeyId.Store(resp.KeyID)

	return &wrapping.BlobInfo{
		Ciphertext: env.Ciphertext,
		Iv:         env.Iv,
		KeyInfo: &wrapping.KeyInfo{
			KeyId:      resp.KeyID,
			WrappedKey: []byte(resp.CipherText),
		},
	}, nil
}

// Decrypt is used to decrypt the ciphertext.
func (k *Wrapper) Decrypt(
	ctx context.Context,
	in *wrapping.BlobInfo,
	opt ...wrapping.Option,
) ([]byte, error) {
	if err := k.refreshCredentials(ctx); err != nil {
		return nil, err
	}

	// KeyId is not passed to this call because T Cloud Public handles this
	// internally based on the metadata stored with the encrypted data
	resp, err := kms.DecryptData(
		k.client,
		kms.DecryptDataOpts{CipherText: string(in.KeyInfo.WrappedKey)},
	)
	if err != nil {
		return nil, fmt.Errorf("error decrypting data encryption key: %w", err)
	}

	keyBytes, err := base64.StdEncoding.DecodeString(resp.PlainText)
	if err != nil {
		return nil, err
	}

	envInfo := &wrapping.EnvelopeInfo{
		Key:        keyBytes,
		Iv:         in.Iv,
		Ciphertext: in.Ciphertext,
	}
	pt, err := wrapping.EnvelopeDecrypt(envInfo, opt...)
	if err != nil {
		return nil, fmt.Errorf("error decrypting data: %w", err)
	}

	return pt, nil
}

func (k *Wrapper) refreshCredentials(ctx context.Context) error {
	if k.refresher == nil {
		return nil
	}
	if err := k.refresher.ensure(ctx, false); err != nil {
		return fmt.Errorf("error refreshing T Cloud Public temporary credentials: %w", err)
	}
	return nil
}

func configValue(opts *options, env, fromConfig string) string {
	if v := os.Getenv(env); v != "" && !opts.Options.WithDisallowEnvVars {
		return v
	}
	return fromConfig
}

func (k *Wrapper) setupClient(ctx context.Context, opts *options) error {
	k.region = configValue(opts, EnvTCloudPublicRegion, opts.withRegion)
	if k.region == "" {
		return fmt.Errorf("'region' not found for T Cloud Public KMS wrapper configuration")
	}

	// Project is optional: KMS can operate at the global or project scope.
	// When empty, the global KMS endpoint is used.
	k.project = configValue(opts, EnvTCloudPublicProject, opts.withProject)
	endpoint := configValue(opts, EnvTCloudPublicIdentityEndpoint, opts.withIdentityEndpoint)
	accessKey := configValue(opts, EnvTCloudPublicAccessKey, opts.withAccessKey)
	secretKey := configValue(opts, EnvTCloudPublicSecretKey, opts.withSecretKey)
	identityProvider := configValue(opts, EnvTCloudPublicIdentityProvider, opts.withIdentityProvider)

	authOpts := golangsdk.AKSKAuthOptions{
		Region:           k.region,
		ProjectId:        k.project,
		IdentityEndpoint: endpoint,
	}

	var refresher *credentialRefresher
	switch {
	case identityProvider != "":
		if accessKey != "" || secretKey != "" {
			return fmt.Errorf("set either 'access_key' and 'secret_key', or 'identity_provider', for T Cloud Public KMS wrapper configuration, not both")
		}

		duration := defaultCredentialDuration
		if raw := configValue(opts, EnvTCloudPublicCredentialDuration, opts.withCredentialDuration); raw != "" {
			parsed, err := time.ParseDuration(raw)
			if err != nil {
				return fmt.Errorf("invalid 'credential_duration': %w", err)
			}
			duration = parsed
		}

		source, err := newFederatedSource(
			endpoint,
			identityProvider,
			configValue(opts, EnvTCloudPublicIDTokenFile, opts.withIDTokenFile),
			k.project,
			duration,
		)
		if err != nil {
			return err
		}

		initial, err := source.fetch(ctx)
		if err != nil {
			return fmt.Errorf("failed to obtain T Cloud Public temporary credentials: %w", err)
		}

		authOpts.AccessKey = initial.accessKey
		authOpts.SecretKey = initial.secretKey
		authOpts.SecurityToken = initial.securityToken
		refresher = &credentialRefresher{source: source, current: initial}

	case accessKey == "":
		return fmt.Errorf("'access_key' not found for T Cloud Public KMS wrapper configuration")
	case secretKey == "":
		return fmt.Errorf("'secret_key' not found for T Cloud Public KMS wrapper configuration")
	default:
		authOpts.AccessKey = accessKey
		authOpts.SecretKey = secretKey
	}

	client, err := openstack.NewClient(authOpts.IdentityEndpoint)
	if err != nil {
		return fmt.Errorf("failed to create new client: %w", err)
	}

	// Configure the HTTP client to handle redirects with AK/SK resigning.
	client.HTTPClient = http.Client{
		Transport: client.HTTPClient.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			current := client.AKSKOptions()
			golangsdk.ReSign(req, golangsdk.SignOptions{
				AccessKey: current.AccessKey,
				SecretKey: current.SecretKey,
			})
			if current.SecurityToken != "" {
				req.Header.Set("X-Security-Token", current.SecurityToken)
			}
			return nil
		},
	}

	err = openstack.Authenticate(client, authOpts)
	if err != nil {
		return fmt.Errorf("failed to authenticate: %w", err)
	}

	if refresher != nil {
		refresher.publish = func(c *temporaryCredentials) {
			client.UpdateAKSKOptions(func(o *golangsdk.AKSKAuthOptions) {
				o.AccessKey = c.accessKey
				o.SecretKey = c.secretKey
				o.SecurityToken = c.securityToken
			})
		}
		client.ReauthFunc = func() error {
			reauthCtx, cancel := context.WithTimeout(context.Background(), 2*federationRequestTimeout)
			defer cancel()
			return refresher.ensure(reauthCtx, true)
		}
	}

	sc, err := openstack.NewKMSV1(
		client, golangsdk.EndpointOpts{
			Region:       authOpts.Region,
			Availability: golangsdk.AvailabilityPublic,
		},
	)
	if err != nil {
		return err
	}

	k.client = sc
	k.refresher = refresher
	return nil
}
