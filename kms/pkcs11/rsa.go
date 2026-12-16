// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package pkcs11

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"

	"github.com/miekg/pkcs11"
	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2/internal/session"
	"github.com/openbao/go-kms-wrapping/v2/kms"
)

// newRSA constructs a new rsaKey.
func newRSA(
	pool *session.PoolRef,
	public, private object,
	mech *uint,
	oaepHash crypto.Hash,
	disableSoftwareEncryption bool,
	invalidator invalidatorFunc,
) (kms.Key, error) {
	if mech != nil {
		switch *mech {
		// pkcs11.CKM_SHA{X}_RSA_PKCS_PSS variants can be added in the future if
		// there is desire for remote message hashing.
		case pkcs11.CKM_RSA_PKCS_PSS, pkcs11.CKM_RSA_PKCS_OAEP, pkcs11.CKM_RSA_PKCS:
		default:
			return nil, fmt.Errorf("unsupported RSA key mechanism: %x", *mech)
		}
	}

	exportPublic := onceOrError(func(ctx context.Context) (*rsa.PublicKey, error) {
		temp := []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_MODULUS, nil),
			pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, nil),
		}
		attr, err := session.Scope(ctx, pool, func(s *session.Handle) ([]*pkcs11.Attribute, error) {
			// RSA keys have all params available on the public key, too. This
			// seems like the less invasive object to query.
			return s.GetAttributeValue(public.handle, temp)
		})
		if err != nil {
			invalidator(err)
			return nil, fmt.Errorf("export public key: %w", err)
		}
		n := new(big.Int).SetBytes(attr[0].Value)
		e := new(big.Int).SetBytes(attr[1].Value)
		// Sanity checks
		switch {
		case n.Cmp(big.NewInt(1)) != 1:
			err = errors.New("modulus is less than one")
		case e.Cmp(big.NewInt(1)) != 1:
			err = errors.New("exponent is less than one")
		case n.Cmp(e) != 1:
			err = errors.New("modulus is not greater than exponent")
		case e.BitLen() > 32:
			err = errors.New("exponent is longer than 32 bits")
		case n.BitLen() < 2048:
			err = errors.New("modulus is shorter than 2048 bits")
		}
		if err != nil {
			return nil, fmt.Errorf("export public key: %w", err)
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	})

	return &rsaKey{
		pool:                      pool,
		pubHandle:                 public.handle,
		prvHandle:                 private.handle,
		public:                    exportPublic,
		mech:                      mech,
		oaepHash:                  oaepHash,
		disableSoftwareEncryption: disableSoftwareEncryption,
		invalidator:               invalidator,
	}, nil
}

// rsaKey wraps keys of type CKK_RSA.
type rsaKey struct {
	kms.UnimplementedKey

	pool      *session.PoolRef
	pubHandle pkcs11.ObjectHandle
	prvHandle pkcs11.ObjectHandle

	// Exported public key.
	public func(context.Context) (*rsa.PublicKey, error)

	// Optionally pinned mechanism to use for all operations.
	mech *uint

	// The hash to use in RSA-OAEP mode.
	oaepHash crypto.Hash

	// Whether to disable performing RSA-OAEP encryption in software.
	disableSoftwareEncryption bool

	invalidator invalidatorFunc
}

var rsaLookup = map[crypto.Hash]struct{ hash, mgf uint }{
	crypto.SHA1:   {pkcs11.CKM_SHA_1, pkcs11.CKG_MGF1_SHA1},
	crypto.SHA224: {pkcs11.CKM_SHA224, pkcs11.CKG_MGF1_SHA224},
	crypto.SHA256: {pkcs11.CKM_SHA256, pkcs11.CKG_MGF1_SHA256},
	crypto.SHA384: {pkcs11.CKM_SHA384, pkcs11.CKG_MGF1_SHA384},
	crypto.SHA512: {pkcs11.CKM_SHA512, pkcs11.CKG_MGF1_SHA512},
}

// DER-encoded DigestInfo prefixes, prepended to the digest before raw
// CKM_RSA_PKCS signing. CKM_RSA_PKCS only applies the v1.5 padding and does
// not construct the DigestInfo itself. Mirrors crypto/rsa's hashPrefixes.
var rsaPKCS1Prefixes = map[crypto.Hash][]byte{
	crypto.SHA1:   {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14},
	crypto.SHA224: {0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c},
	crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
	crypto.SHA384: {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30},
	crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
}

func (r *rsaKey) Encrypt(ctx context.Context, opts *kms.CipherOptions) ([]byte, error) {
	// Check for pinned mechanism:
	if r.mech != nil && *r.mech != pkcs11.CKM_RSA_PKCS_OAEP {
		return nil, fmt.Errorf("unsupported mode: %x", *r.mech)
	}

	if !r.disableSoftwareEncryption {
		pub, err := r.public(ctx)
		if err != nil {
			return nil, err
		}
		return rsa.EncryptOAEP(r.oaepHash.New(), rand.Reader, pub, opts.Data, nil)
	}

	hashMechs := rsaLookup[r.oaepHash]
	mech := pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_OAEP,
		pkcs11.NewOAEPParams(hashMechs.hash, hashMechs.mgf, pkcs11.CKZ_DATA_SPECIFIED, nil))

	result, err := session.Scope(ctx, r.pool, func(s *session.Handle) ([]byte, error) {
		if err := s.EncryptInit(mech, r.pubHandle); err != nil {
			return nil, err
		}
		return s.Encrypt(opts.Data)
	})
	if err != nil {
		r.invalidator(err)
		return nil, err
	}

	return result, nil
}

func (r *rsaKey) Decrypt(ctx context.Context, opts *kms.CipherOptions) ([]byte, error) {
	// Check for pinned mechanism:
	if r.mech != nil && *r.mech != pkcs11.CKM_RSA_PKCS_OAEP {
		return nil, fmt.Errorf("unsupported mode: %x", *r.mech)
	}

	hashMechs := rsaLookup[r.oaepHash]
	mech := pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_OAEP,
		pkcs11.NewOAEPParams(hashMechs.hash, hashMechs.mgf, pkcs11.CKZ_DATA_SPECIFIED, nil))

	result, err := session.Scope(ctx, r.pool, func(s *session.Handle) ([]byte, error) {
		if err := s.DecryptInit(mech, r.prvHandle); err != nil {
			return nil, err
		}
		return s.Decrypt(opts.Data)
	})
	if err != nil {
		r.invalidator(err)
		return nil, err
	}

	return result, nil
}

func (r *rsaKey) Sign(ctx context.Context, opts *kms.SignOptions) ([]byte, error) {
	// Check for pinned mechanism:
	if r.mech != nil && *r.mech != pkcs11.CKM_RSA_PKCS_PSS && *r.mech != pkcs11.CKM_RSA_PKCS {
		return nil, fmt.Errorf("unsupported scheme: %x", *r.mech)
	}

	hash := opts.HashFunc()
	hashMechs, ok := rsaLookup[hash]
	if !ok {
		return nil, fmt.Errorf("unsupported hash function: %s", hash)
	}

	_, pss := opts.SignerOpts.(*rsa.PSSOptions)
	switch {
	case pss && hashMechs.hash == pkcs11.CKM_SHA_1:
		// SHA-1 is supported via OAEP for compatibility with the PKCS#11 seal
		// wrapper, but there's no reason to allow its usage via PSS.
		return nil, errors.New("SHA-1 PSS signing is unsupported")
	case r.mech != nil && pss != (*r.mech == pkcs11.CKM_RSA_PKCS_PSS):
		return nil, fmt.Errorf("requested signature scheme does not match pinned mechanism: %s", mechToString(*r.mech))
	}

	if o, ok := opts.SignerOpts.(*rsa.PSSOptions); ok {
		switch o.SaltLength {
		case rsa.PSSSaltLengthAuto, rsa.PSSSaltLengthEqualsHash:
		default:
			return nil, errors.New("custom PSS salt lengths are not supported")
		}
	}

	data := opts.Data
	if !opts.Prehashed {
		h := opts.HashFunc().New()
		_, _ = h.Write(data)
		data = h.Sum(nil)
	}

	var mech *pkcs11.Mechanism
	if pss {
		mech = pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_PSS,
			pkcs11.NewPSSParams(hashMechs.hash, hashMechs.mgf, uint(hash.Size())))
	} else {
		prefix, ok := rsaPKCS1Prefixes[hash]
		if !ok {
			return nil, fmt.Errorf("unsupported hash function for PKCS#1 v1.5 signing: %s", hash)
		}
		data = append(append(make([]byte, 0, len(prefix)+len(data)), prefix...), data...)
		mech = pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)
	}

	result, err := session.Scope(ctx, r.pool, func(s *session.Handle) ([]byte, error) {
		if err := s.SignInit(mech, r.prvHandle); err != nil {
			return nil, err
		}
		return s.Sign(data)
	})
	if err != nil {
		r.invalidator(err)
		return nil, err
	}

	return result, nil
}

func (r *rsaKey) Verify(ctx context.Context, opts *kms.VerifyOptions) error {
	// Check for pinned mechanism:
	if r.mech != nil && *r.mech != pkcs11.CKM_RSA_PKCS_PSS {
		return fmt.Errorf("unsupported scheme: %x", *r.mech)
	}

	hash := opts.HashFunc()
	// We don't actually need this lookup to use software verification below,
	// but it guards us from using bad hash functions that can't be constructed.
	if _, ok := rsaLookup[hash]; !ok {
		return fmt.Errorf("unsupported hash function: %s", hash)
	}

	data := opts.Data
	if !opts.Prehashed {
		h := opts.HashFunc().New()
		_, _ = h.Write(data)
		data = h.Sum(nil)
	}

	pub, err := r.public(ctx)
	if err != nil {
		return err
	}

	switch o := opts.SignerOpts.(type) {
	case *rsa.PSSOptions:
		if err := rsa.VerifyPSS(pub, opts.HashFunc(), data, opts.Signature, o); err != nil {
			return fmt.Errorf("%w: %w", kms.ErrInvalidSignature, err)
		}
	default:
		if err := rsa.VerifyPKCS1v15(pub, opts.HashFunc(), data, opts.Signature); err != nil {
			return fmt.Errorf("%w: %w", kms.ErrInvalidSignature, err)
		}
	}

	return nil
}

func (r *rsaKey) ExportPublic(ctx context.Context) (crypto.PublicKey, error) {
	return r.public(ctx)
}
