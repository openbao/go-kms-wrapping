// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package pkcs11

import (
	"context"
	"crypto"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/pkcs11"
	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2/internal/module"
	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2/internal/pkcs11v3"
	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2/internal/session"
	"github.com/openbao/go-kms-wrapping/v2/kms"
	"github.com/openbao/openbao/api/v2"
	"zgo.at/zcache/v2"
)

// SensitiveKMSFields are all fields accepted by Open() that should be censored
// when presenting a ConfigMap for display.
var SensitiveKMSFields = []string{"pin"}

// invalidatorFunc is called on errors when using keys to clean up references
// to the cache when the module indicates a stale key. This can also be called
// with a nil error to force a cache removal.
type invalidatorFunc func(error)

// Option is a system-level option passed to [New] or [NewWrapper].
type Option func(*options) error

type options struct {
	aliases map[string]string
}

func (o *options) mergeAliases(aliases map[string]string) {
	if o.aliases == nil {
		o.aliases = aliases
	} else {
		maps.Copy(o.aliases, aliases)
	}
}

// WithAliases provides a map of named library path aliases.
func WithAliases(aliases map[string]string) Option {
	return func(o *options) error {
		o.mergeAliases(aliases)
		return nil
	}
}

// WithAliasesFromEnv provides a map of named library path aliases via lookup
// into BAO_PKCS11_ALIASES.
func WithAliasesFromEnv() Option {
	return func(o *options) error {
		aliases, err := envAliases()
		o.mergeAliases(aliases)
		return err
	}
}

var envAliases = sync.OnceValues(func() (map[string]string, error) {
	env := api.ReadBaoVariable("BAO_PKCS11_ALIASES")
	if env == "" {
		return nil, nil
	}

	aliases := make(map[string]string)
	for s := range strings.SplitSeq(env, ",") {
		parts := strings.SplitN(s, "=", 2)
		if len(parts) != 2 {
			return nil, errors.New(`invalid BAO_PKCS11_ALIASES: expected a comma-separated list of "<name>=<path>"`)
		}
		aliases[parts[0]] = parts[1]
	}

	return aliases, nil
})

// New returns a new KMS that uses PKCS#11 libraries.
func New(opts ...Option) kms.KMS {
	return &pkcs11KMS{opts: opts}
}

// pkcs11KMS implements kms.KMS.
type pkcs11KMS struct {
	kms.UnimplementedKMS

	// System-level options passed to New(...), evaluated on Open(...).
	opts []Option

	mod   *module.Ref
	token *module.Token
	pool  *session.PoolRef

	// Disable preferring local public key encryption over performing public key
	// encryption via PKCS#11.
	disableSoftwareEncryption bool

	// Vendor-specific hacks that we do not condone.
	quirks string

	cache *zcache.Cache[cacheKey, func(context.Context) (kms.Key, error)]
}

func (p *pkcs11KMS) Open(ctx context.Context, opts *kms.OpenOptions) error {
	// Handle system-level options before parsing user-provided ones.
	var options options
	for _, o := range p.opts {
		if err := o(&options); err != nil {
			return err
		}
	}

	var cfg struct {
		// PKCS#11 library path.
		Lib string `mapstructure:"lib"`

		// Token slot selectors.
		Slot       *uint  `mapstructure:"slot"`
		Serial     string `mapstructure:"serial"`
		TokenLabel string `mapstructure:"token_label"`

		// PIN to authenticate against the chosen token.
		PIN string `mapstructure:"pin"`

		// Other tweaks.
		DisableSoftwareEncryption bool `mapstructure:"disable_software_encryption"`

		// Vendor-specific hacks that we do not condone.
		Quirks string `mapstructure:"quirks"`

		// User type override for login
		UserType string `mapstructure:"user_type"`
	}

	if err := kms.DecodeConfigMap(&cfg, opts.ConfigMap); err != nil {
		return err
	}

	if cfg.Lib == "" {
		return errors.New("missing required parameter 'lib'")
	}

	// Build a list of selectors to find the correct token to use:
	var selectors []module.TokenSelector
	if cfg.Slot != nil {
		selectors = append(selectors, module.SelectID(*cfg.Slot))
	}
	if cfg.Serial != "" {
		selectors = append(selectors, module.SelectSerial(cfg.Serial))
	}
	if cfg.TokenLabel != "" {
		selectors = append(selectors, module.SelectLabel(cfg.TokenLabel))
	}
	if len(selectors) == 0 {
		return errors.New("at least one of 'slot', 'serial', 'token_label' is required")
	}
	if err := validateQuirks(cfg.Quirks); err != nil {
		return err
	}

	userTypeID, err := parseUserType(cfg.UserType)
	if err != nil {
		return fmt.Errorf("parse 'user_type': %w", err)
	}

	// Resolve library aliases and fall back to plain path if allowed.
	lib, ok := options.aliases[cfg.Lib]
	if !ok {
		if opts.AllowEnvironment {
			lib = cfg.Lib
		} else {
			return fmt.Errorf("unknown library alias: %q", cfg.Lib)
		}
	}

	// Open the library:
	mod, err := module.Open(lib)
	if err != nil {
		return err
	}
	// Find the token:
	token, err := mod.GetToken(selectors...)
	if err != nil {
		return errors.Join(err, mod.Drop())
	}
	// Log into the token:
	pool, err := session.Login(ctx, mod, token, cfg.PIN, userTypeID)
	if err != nil {
		return errors.Join(err, mod.Drop())
	}

	// Good to go.
	p.mod, p.token, p.pool = mod, token, pool
	p.disableSoftwareEncryption = cfg.DisableSoftwareEncryption
	p.quirks = cfg.Quirks

	p.cache = zcache.New[cacheKey, func(context.Context) (kms.Key, error)](10*time.Minute, 1*time.Minute)

	return nil
}

func (p *pkcs11KMS) Close(ctx context.Context) error {
	if err := p.pool.Drop(ctx); err != nil {
		// Prefer leaking mod if the pool fails to close (via timeout) to avoid
		// any dangling references to library code from pool.
		return err
	}
	p.cache.Reset()
	return p.mod.Drop()
}

// Make sure to keep this comparable (i.e., do not introduce pointers).
type cacheKey struct {
	id          string
	label       string
	mechanism   string
	rsaOAEPHash string
}

func (p *pkcs11KMS) GetKey(ctx context.Context, opts *kms.KeyOptions) (kms.Key, error) {
	var cfg struct {
		ID          string `mapstructure:"id"`
		Label       string `mapstructure:"label"`
		Mechanism   string `mapstructure:"mechanism"`
		RSAOAEPHash string `mapstructure:"rsa_oaep_hash"`
	}

	if err := kms.DecodeConfigMap(&cfg, opts.ConfigMap); err != nil {
		return nil, err
	}

	if cfg.ID == "" && cfg.Label == "" {
		return nil, errors.New("must set one of 'id', 'label'")
	}

	keyID, err := hex.DecodeString(strings.TrimPrefix(cfg.ID, "0x"))
	if err != nil {
		return nil, fmt.Errorf("parse 'id': %w", err)
	}

	// Parse and optionally pin the mechanism:
	mech, err := parseMechanism(cfg.Mechanism)
	if err != nil {
		return nil, fmt.Errorf("parse 'mechanism': %w", err)
	}

	// Parse the OAEP hash:
	oaepHash, err := parseOAEPHash(cfg.RSAOAEPHash)
	if err != nil {
		return nil, fmt.Errorf("parse 'rsa_oaep_hash': %w", err)
	}

	cacheKey := cacheKey{
		id:          cfg.ID,
		label:       cfg.Label,
		mechanism:   cfg.Mechanism,
		rsaOAEPHash: cfg.RSAOAEPHash,
	}

	// Fast-path cache lookup. In most scenarios, the key will be cached, so we
	// can avoid allocating the onceOrError below.
	if f, ok := p.cache.Get(cacheKey); ok {
		return f(ctx)
	}

	// On cache misses, ensure only a single flight is executed to populate the
	// entry.
	return p.cache.GetOrAdd(cacheKey, onceOrError(func(ctx context.Context) (kms.Key, error) {
		invalidator := func(err error) {
			if err == nil {
				// If there's no error and called explicitly, invalidate this
				// entry.
				p.cache.Delete(cacheKey)
				return
			}

			if pErr, ok := errors.AsType[pkcs11.Error](err); ok {
				switch pErr {
				case pkcs11.Error(pkcs11.CKR_DEVICE_ERROR),
					pkcs11.Error(pkcs11.CKR_KEY_CHANGED),
					pkcs11.Error(pkcs11.CKR_KEY_HANDLE_INVALID),
					pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID),
					pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID),
					pkcs11.Error(pkcs11.CKR_MECHANISM_PARAM_INVALID):
					// Delete just the cached key; local errors.
					p.cache.Delete(cacheKey)
				case pkcs11.Error(pkcs11.CKR_SLOT_ID_INVALID),
					pkcs11.Error(pkcs11.CKR_TOKEN_NOT_PRESENT),
					pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN),
					pkcs11.Error(pkcs11.CKR_SESSION_HANDLE_INVALID):
					// Empty everything from the cache; module errors.
					p.cache.DeleteAll()
				}
			}

			// Non-PKCS#11 errors we can ignore.
		}

		return resolveKey(ctx, p.pool, keyID, cfg.Label, mech, oaepHash, p.disableSoftwareEncryption, p.quirks, invalidator)
	}))(ctx)
}

// resolveKey performs key resolution magic and maps objects to the correct key
// implementation. This is decoupled from [pkcs11KMS] so logic can be shared
// with [pkcs11Wrapper] without passing through the former.
func resolveKey(
	ctx context.Context,
	pool *session.PoolRef,
	id []byte,
	label string,
	mech *uint,
	oaepHash crypto.Hash,
	disableSoftwareEncryption bool,
	quirks string,
	invalidator invalidatorFunc,
) (kms.Key, error) {
	// Build a template to perform the initial key lookup:
	var temp []*pkcs11.Attribute
	if len(id) != 0 {
		temp = append(temp, pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	}
	if label != "" {
		temp = append(temp, pkcs11.NewAttribute(pkcs11.CKA_LABEL, label))
	}

	return session.Scope(ctx, pool, func(s *session.Handle) (kms.Key, error) {
		objs, err := find(s, temp, 2)
		if err != nil {
			return nil, err
		}

		if len(objs) == 1 {
			switch objs[0].class {
			// A single secret key:
			case pkcs11.CKO_SECRET_KEY:
				return newSymmetric(pool, objs[0], mech, quirks, invalidator)

			// A single private key: the matching public key may have a different
			// label so search for the public key.
			case pkcs11.CKO_PRIVATE_KEY:
				attr, err := s.GetAttributeValue(objs[0].handle, []*pkcs11.Attribute{
					pkcs11.NewAttribute(pkcs11.CKA_ID, 0),
				})
				switch {
				case err != nil:
					return nil, err
				case len(attr[0].Value) == 0:
					return nil, errors.New("private key has no CKA_ID, cannot find matching public key")
				}
				pubs, err := find(s, []*pkcs11.Attribute{
					pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
					pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, objs[0].keytype),
					pkcs11.NewAttribute(pkcs11.CKA_ID, attr[0].Value),
				}, 1)
				if err != nil {
					return nil, err
				}
				return newAsymmetric(pool, pubs[0], objs[0], mech, oaepHash, disableSoftwareEncryption, invalidator)

			default:
				return nil, fmt.Errorf("expected CKO_SECRET_KEY or CKO_PRIVATE_KEY but got %s", classToString(objs[0].class))
			}
		}

		var public, private object
		switch {
		case objs[0].class == pkcs11.CKO_PUBLIC_KEY && objs[1].class == pkcs11.CKO_PRIVATE_KEY:
			public, private = objs[0], objs[1]
		case objs[0].class == pkcs11.CKO_PRIVATE_KEY && objs[1].class == pkcs11.CKO_PUBLIC_KEY:
			public, private = objs[1], objs[0]
		default:
			return nil, fmt.Errorf("expected CKO_PRIVATE_KEY and CKO_PUBLIC_KEY pair but got %s and %s",
				classToString(objs[0].class), classToString(objs[1].class))
		}
		if public.keytype != private.keytype {
			return nil, fmt.Errorf("private key of type %s does not match public key of type %s",
				keyTypeToString(private.keytype), keyTypeToString(public.keytype))
		}
		return newAsymmetric(pool, public, private, mech, oaepHash, disableSoftwareEncryption, invalidator)
	})
}

// object is a pkcs11.ObjectHandle with CKA_CLASS and CKA_KEY_TYPE resolved.
type object struct {
	handle  pkcs11.ObjectHandle
	class   uint // CKA_CLASS
	keytype uint // CKA_KEY_TYPE
}

// find resolves up to limit objects for a given object search template.
func find(s *session.Handle, temp []*pkcs11.Attribute, limit int) ([]object, error) {
	init := s.FindObjectsInit(temp)
	handles, err := s.FindObjects(limit)
	errs := errors.Join(init, err, s.FindObjectsFinal())
	switch {
	case errs != nil:
		return nil, errs
	case len(handles) == 0:
		return nil, errors.New("no objects found")
	}

	objs := make([]object, 0, len(handles))
	for _, handle := range handles {
		attrs, err := s.GetAttributeValue(handle, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, 0),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, 0),
		})
		if err != nil {
			return nil, err
		}
		class, err := bytesToUint(attrs[0].Value)
		if err != nil {
			return nil, fmt.Errorf("parse CKA_CLASS: %w", err)
		}
		keytype, err := bytesToUint(attrs[1].Value)
		if err != nil {
			return nil, fmt.Errorf("parse CKA_KEY_TYPE: %w", err)
		}
		objs = append(objs, object{
			handle:  handle,
			class:   class,
			keytype: keytype,
		})
	}
	return objs, nil
}

// newSymmetric constructs a symmetric key implementation from an object.
func newSymmetric(
	pool *session.PoolRef,
	o object,
	mech *uint,
	quirks string,
	invalidator invalidatorFunc,
) (kms.Key, error) {
	switch o.keytype {
	case pkcs11.CKK_AES:
		return newAES(pool, o, mech, quirks, invalidator)
	}
	return nil, fmt.Errorf("unsupported symmetric key type: %s", keyTypeToString(o.keytype))
}

// newAsymmetric constructs an asymmetric key implementation from two objects.
func newAsymmetric(
	pool *session.PoolRef,
	public, private object,
	mech *uint,
	oaepHash crypto.Hash,
	disableSoftwareEncryption bool,
	invalidator invalidatorFunc,
) (kms.Key, error) {
	switch public.keytype {
	case pkcs11.CKK_EC:
		return newEC(pool, public, private, mech, invalidator)
	case pkcs11v3.CKK_EC_EDWARDS:
		return newEdwards(pool, public, private, mech, invalidator)
	case pkcs11v3.CKK_ML_DSA:
		return newMLDSA(pool, public, private, mech, invalidator)
	case pkcs11.CKK_RSA:
		return newRSA(pool, public, private, mech, oaepHash, disableSoftwareEncryption, invalidator)
	}
	return nil, fmt.Errorf("unsupported asymmetric key type: %s", keyTypeToString(public.keytype))
}

// bytesToUint converts a byte slice to uint.
func bytesToUint(value []byte) (uint, error) {
	switch len(value) {
	case 1:
		return uint(value[0]), nil
	case 2:
		return uint(binary.NativeEndian.Uint16(value)), nil
	case 4:
		return uint(binary.NativeEndian.Uint32(value)), nil
	case 8:
		u64 := binary.NativeEndian.Uint64(value)
		if u64 > math.MaxUint {
			return 0, errors.New("value exceeds max uint")
		}
		return uint(u64), nil
	default:
		return 0, fmt.Errorf("cannot convert byte slice of length %d to uint", len(value))
	}
}

// parseMechanism parses a mechanism either from a literal or falls back to
// interpreting it as a number mapping to a PKCS#11 constant definition.
func parseMechanism(s string) (*uint, error) {
	if s == "" {
		return nil, nil
	}
	var ret uint
	// Normalize casing, normalize '-' and '_', normalize 'CKM_' prefix.
	switch strings.TrimPrefix(strings.ReplaceAll(strings.ToLower(s), "_", "-"), "ckm-") {
	case "aes-gcm":
		ret = pkcs11.CKM_AES_GCM
	case "ecdsa":
		ret = pkcs11.CKM_ECDSA
	case "rsa-pkcs-pss":
		ret = pkcs11.CKM_RSA_PKCS_PSS
	case "rsa-pkcs-oaep":
		ret = pkcs11.CKM_RSA_PKCS_OAEP
	case "ml-dsa":
		ret = pkcs11v3.CKM_ML_DSA
	case "eddsa":
		ret = pkcs11v3.CKM_EDDSA
	default:
		mech, err := strconv.ParseUint(s, 0, 32)
		if err != nil {
			return nil, err
		}
		ret = uint(mech)
	}
	return &ret, nil
}

// Thales Luna CKU_CRYPTO_USER
const (
	CKU_CRYPTO_USER      uint = 0x80000001
	thalesLunaCryptoUser      = "thales-luna-crypto-user"
)

// parseUserType maps user types from string to vendor specific values
func parseUserType(s string) (uint, error) {
	switch s {
	case "":
		return pkcs11.CKU_USER, nil
	case thalesLunaCryptoUser:
		return CKU_CRYPTO_USER, nil
	default:
		return 0, fmt.Errorf("unknown userType: %q", s)
	}
}

// mechToString stringifies known mechanisms into PKCS#11's canonical constant
// name.
func mechToString(mech uint) string {
	switch mech {
	case pkcs11.CKM_AES_GCM:
		return "CKM_AES_GCM"
	case pkcs11.CKM_ECDSA:
		return "CKM_ECDSA"
	case pkcs11.CKM_RSA_PKCS_PSS:
		return "CKM_RSA_PKCS_PSS"
	case pkcs11.CKM_RSA_PKCS_OAEP:
		return "CKM_RSA_PKCS_OAEP"
	default:
		return fmt.Sprintf("Unknown (%x)", mech)
	}
}

// parseOAEPHash parses the hash to use with RSA-OAEP from a literal.
// An empty input is defaulted to SHA-256.
func parseOAEPHash(s string) (crypto.Hash, error) {
	switch strings.ToLower(s) {
	case "":
		return crypto.SHA256, nil
	case "sha1":
		return crypto.SHA1, nil
	case "sha224":
		return crypto.SHA224, nil
	case "sha256":
		return crypto.SHA256, nil
	case "sha384":
		return crypto.SHA384, nil
	case "sha512":
		return crypto.SHA512, nil
	}
	return crypto.Hash(0), fmt.Errorf("unsupported mechanism: %q", s)
}

// classToString stringifies known CKA_CLASS values for better error messages.
func classToString(class uint) string {
	switch class {
	case pkcs11.CKO_PRIVATE_KEY:
		return "CKO_PRIVATE_KEY"
	case pkcs11.CKO_PUBLIC_KEY:
		return "CKO_PUBLIC_KEY"
	case pkcs11.CKO_SECRET_KEY:
		return "CKO_SECRET_KEY"
	default:
		return fmt.Sprintf("unknown (%x)", class)
	}
}

// keyTypeToString stringifies known CKA_KEY_TYPE values for better error
// messages.
func keyTypeToString(keytype uint) string {
	switch keytype {
	case pkcs11.CKK_RSA:
		return "CKK_RSA"
	case pkcs11.CKK_AES:
		return "CKK_AES"
	case pkcs11.CKK_EC:
		return "CKK_EC"
	case pkcs11v3.CKK_ML_DSA:
		return "CKK_ML_DSA"
	case pkcs11v3.CKK_EC_EDWARDS:
		return "CKK_EC_EDWARDS"
	default:
		return fmt.Sprintf("unknown (%x)", keytype)
	}
}

// onceOrError is similar to sync.Once or sync.OnceValue, but the callback takes
// a context and caches only successful results. If the callback returns an
// error, a later call will retry it.
//
// This doesn't handle panics like the standard library versions do, which is
// likely fine given the local use case.
func onceOrError[T any](f func(context.Context) (T, error)) func(context.Context) (T, error) {
	o := struct {
		done atomic.Bool
		mu   chan struct{}
		ret  T
		err  error
	}{mu: make(chan struct{}, 1)}
	return func(ctx context.Context) (T, error) {
		// Fast path:
		if o.done.Load() {
			return o.ret, o.err
		}
		select {
		case o.mu <- struct{}{}:
			defer func() { <-o.mu }()
		case <-ctx.Done():
			var zero T
			return zero, ctx.Err()
		}
		// Check again:
		if o.done.Load() {
			return o.ret, o.err
		}
		o.ret, o.err = f(ctx)
		// Only cache successful results.
		o.done.Store(o.err == nil)
		return o.ret, o.err
	}
}

// See documentation for Thales FIPS-mode quirks:
//
// - https://thalesdocs.com/gphsm/luna/7/docs/network/Content/sdk/mechanisms/CKM_AES_GCM.htm
const thalesLunaFips = "thales-luna-fips"

// Quirks will ultimately be detected based both on the presence of the flag
// (to opt-in) and later by CK_TOKEN_INFO to differentiate behavior within
// modules. For today, we have one quirky behavior that users can turn on/off.
func validateQuirks(quirks string) error {
	switch quirks {
	case "":
	case thalesLunaFips:
	default:
		return fmt.Errorf("unknown quirks mode: %q", quirks)
	}

	return nil
}
