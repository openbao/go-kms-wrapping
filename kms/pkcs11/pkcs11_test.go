// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package pkcs11

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2/internal/keybuilder"
	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2/internal/session"
	"github.com/openbao/go-kms-wrapping/kms/pkcs11/v2/internal/testvars"
	wrapping "github.com/openbao/go-kms-wrapping/v2"
	"github.com/openbao/go-kms-wrapping/v2/kms"
	"github.com/stretchr/testify/require"
)

// NewTestKMS returns a KMS for testing.
func NewTestKMS(t *testing.T, configs ...kms.ConfigMap) *pkcs11KMS {
	svc := &pkcs11KMS{}
	lib, token, pin := testvars.Vars(t)

	config := kms.ConfigMap{
		"lib":         lib,
		"pin":         pin,
		"token_label": token,
	}
	for _, c := range configs {
		maps.Copy(config, c)
	}

	require.NoError(t, svc.Open(t.Context(), &kms.OpenOptions{
		ConfigMap:        config,
		AllowEnvironment: true,
	}))
	t.Cleanup(func() {
		require.NoError(t, svc.Close(context.Background()))
	})

	return svc
}

func TestOpen(t *testing.T) {
	ctx := t.Context()

	// Instantiate this just to grab token info.
	svc := NewTestKMS(t)

	slot := svc.token.ID
	serial := svc.token.Info.SerialNumber
	lib, token, pin := testvars.Vars(t)

	good := []kms.ConfigMap{
		{"lib": lib, "slot": slot, "pin": pin},
		{"lib": lib, "slot": strconv.FormatUint(uint64(slot), 10), "pin": pin},
		{"lib": lib, "slot": "0x" + strconv.FormatUint(uint64(slot), 16), "pin": pin},
		{"lib": lib, "token_label": token, "pin": pin},
		{"lib": lib, "serial": serial, "pin": pin},
		{"lib": lib, "slot": slot, "token_label": token, "serial": serial, "pin": pin},
		{"lib": lib, "slot": slot, "pin": pin, "disable_software_encryption": true},
		{"lib": lib, "slot": slot, "pin": pin, "disable_software_encryption": false},
		{"lib": lib, "slot": slot, "pin": pin, "disable_software_encryption": "1"},
	}

	bad := []kms.ConfigMap{
		{"lib": lib, "pin": pin},
		{"lib": "", "token_label": token, "pin": pin},
		{"lib": "/dev/null", "token_label": token, "pin": pin},
		{"lib": lib, "token_label": token, "pin": "bogus"},
		{"lib": lib, "serial": "bogus", "pin": pin},
		{"lib": lib, "slot": slot, "pin": pin, "disable_software_encryption": "foo"},
	}

	for i, config := range good {
		t.Run(fmt.Sprintf("good[%d]", i), func(t *testing.T) {
			svc := New()
			require.NoError(t, svc.Open(ctx, &kms.OpenOptions{
				ConfigMap:        config,
				AllowEnvironment: true,
			}))
			require.NoError(t, svc.Close(ctx))
		})
	}

	for i, config := range bad {
		t.Run(fmt.Sprintf("bad[%d]", i), func(t *testing.T) {
			require.Error(t, New().Open(ctx, &kms.OpenOptions{
				ConfigMap:        config,
				AllowEnvironment: true,
			}))
		})
	}
}

func TestAliases(t *testing.T) {
	ctx := t.Context()

	lib, token, pin := testvars.Vars(t)
	aliases := map[string]string{"foo": lib}

	tests := []struct {
		lib string
		env bool
		err bool
	}{
		{
			lib: "foo",
		},
		{
			lib: "foo",
			env: true,
		},
		{
			lib: lib,
			env: true,
		},
		{
			lib: lib,
			err: true,
		},
	}

	for i, tt := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			svc := New(WithAliases(aliases))
			err := svc.Open(ctx, &kms.OpenOptions{
				AllowEnvironment: tt.env,
				ConfigMap: kms.ConfigMap{
					"lib":         tt.lib,
					"pin":         pin,
					"token_label": token,
				},
			})
			if tt.err {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.NoError(t, svc.Close(ctx))
			}
		})
	}
}

func TestGetKey(t *testing.T) {
	ctx := t.Context()
	svc := NewTestKMS(t)

	t.Run("SecretKey", func(t *testing.T) {
		label := rand.Text()
		require.NoError(t, svc.pool.Scope(ctx, func(s *session.Handle) error {
			_, err := s.GenerateKey(keybuilder.AES(32).Label(label).Build())
			return err
		}))

		// By label:
		key, err := svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{"label": label}})
		require.NoError(t, err)
		require.IsType(t, &aesKey{}, key)
	})

	t.Run("KeyPair", func(t *testing.T) {
		// A key pair with equal IDs.
		id, label := rand.Text(), rand.Text()
		require.NoError(t, svc.pool.Scope(ctx, func(s *session.Handle) error {
			_, _, err := s.GenerateKeyPair(keybuilder.EC(keybuilder.OIDCurveP256).ID(id).Label(label).Build())
			return err
		}))

		id = hex.EncodeToString([]byte(id))

		// By ID only:
		key, err := svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{"id": id}})
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key)

		// By label only:
		key, err = svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{"label": label}})
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key)

		// By ID and label:
		key, err = svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{
			"id": id, "label": label,
		}})
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key)
	})

	t.Run("Cache", func(t *testing.T) {
		label := rand.Text()

		opts := &kms.KeyOptions{ConfigMap: kms.ConfigMap{"label": label}}

		_, err := svc.GetKey(ctx, opts)
		require.Error(t, err)

		var public pkcs11.ObjectHandle
		var private pkcs11.ObjectHandle
		require.NoError(t, svc.pool.Scope(ctx, func(s *session.Handle) error {
			public, private, err = s.GenerateKeyPair(keybuilder.EC(keybuilder.OIDCurveP256).Label(label).Build())
			return err
		}))

		key1, err := svc.GetKey(ctx, opts)
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key1)

		key2, err := svc.GetKey(ctx, opts)
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key2)

		// These should reference the same address.
		require.True(t, key1.(*ecKey) == key2.(*ecKey))

		// Using the key should work fine.
		result, err := key1.Sign(t.Context(), &kms.SignOptions{
			Data:       []byte("test"),
			SignerOpts: crypto.SHA256,
		})
		require.NoError(t, err)
		require.NotEmpty(t, result)

		// Now delete the key.
		require.NoError(t, svc.pool.Scope(ctx, func(s *session.Handle) error {
			if err := s.DestroyObject(public); err != nil {
				return err
			}

			if err := s.DestroyObject(private); err != nil {
				return err
			}

			return nil
		}))

		// Getting the key should yield another copy from cache still.
		key3, err := svc.GetKey(ctx, opts)
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key3)
		require.True(t, key1.(*ecKey) == key3.(*ecKey))

		// But using it should error.
		result, err = key3.Sign(t.Context(), &kms.SignOptions{
			Data:       []byte("test"),
			SignerOpts: crypto.SHA256,
		})
		require.Error(t, err)
		require.Empty(t, result)

		// Fetching the key again should now fail due to invalidation.
		key4, err := svc.GetKey(ctx, opts)
		require.Error(t, err, "key4: %v / key1: %v", key4, key1)
		require.Nil(t, key4)

		// Creating new keys should work.
		require.NoError(t, svc.pool.Scope(ctx, func(s *session.Handle) error {
			_, _, err := s.GenerateKeyPair(keybuilder.EC(keybuilder.OIDCurveP256).Label(label).Build())
			return err
		}))

		// And we should now have a new key.
		key5, err := svc.GetKey(ctx, opts)
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key5)
		require.True(t, key1.(*ecKey) != key5.(*ecKey))

		// ...which should work.
		result, err = key5.Sign(t.Context(), &kms.SignOptions{
			Data:       []byte("test"),
			SignerOpts: crypto.SHA256,
		})
		require.NoError(t, err)
		require.NotEmpty(t, result)
	})

	t.Run("KeyPairMismatchedLabels", func(t *testing.T) {
		// A key pair with equal IDs, but mismatched labels.
		id, label1, label2 := rand.Text(), rand.Text(), rand.Text()
		require.NoError(t, svc.pool.Scope(ctx, func(s *session.Handle) error {
			_, _, err := s.GenerateKeyPair(
				keybuilder.EC(keybuilder.OIDCurveP256).
					ID(id).
					PublicAttribute(pkcs11.CKA_LABEL, label1).
					PrivateAttribute(pkcs11.CKA_LABEL, label2).
					Build(),
			)
			return err
		}))

		id = hex.EncodeToString([]byte(id))

		// Find by ID:
		key, err := svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{"id": id}})
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key)

		// Find by private key label:
		key, err = svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{"label": label2}})
		require.NoError(t, err)
		require.IsType(t, &ecKey{}, key)

		// Find by public key label, shouldn't work:
		key, err = svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{"label": label1}})
		require.Error(t, err)
		require.Nil(t, key)
	})

	t.Run("Weird", func(t *testing.T) {
		// A secret key and a key pair where the secret key and private key
		// match labels, but the public key doesn't.
		label1, label2 := rand.Text(), rand.Text()
		require.NoError(t, svc.pool.Scope(ctx, func(s *session.Handle) error {
			_, err1 := s.GenerateKey(keybuilder.AES(32).Label(label2).Build())
			_, _, err2 := s.GenerateKeyPair(
				keybuilder.EC(keybuilder.OIDCurveP256).
					PublicAttribute(pkcs11.CKA_LABEL, label1).
					PrivateAttribute(pkcs11.CKA_LABEL, label2).
					Build(),
			)
			return errors.Join(err1, err2)
		}))

		// This finds the public key only, which is invalid:
		key, err := svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{"label": label1}})
		require.Error(t, err)
		require.Nil(t, key)

		// This finds the secret key + private key, which is invalid:
		key, err = svc.GetKey(ctx, &kms.KeyOptions{ConfigMap: kms.ConfigMap{"label": label2}})
		require.Error(t, err)
		require.Nil(t, key)
	})
}

func TestUserTypeConfig(t *testing.T) {
	lib, token, pin := testvars.Vars(t)

	tests := []struct {
		userType   string
		resultType uint
		error      bool
	}{
		{
			userType:   "",
			resultType: pkcs11.CKU_USER,
		},
		{
			userType:   strconv.FormatInt(pkcs11.CKU_USER, 10),
			resultType: pkcs11.CKU_USER,
		},
		{
			userType:   "1",
			resultType: 1,
		},
		{
			userType:   "0",
			resultType: 0,
		},
		{
			userType:   "0x123",
			resultType: 291,
		},
		{
			userType:   "0b1010",
			resultType: 10,
		},
		{
			userType:   "0o23",
			resultType: 19,
		},
		{
			userType:   "0x80000001",
			resultType: 2147483649,
		},
		{
			userType: "not a number",
			error:    true,
		},
		{
			userType: "-1",
			error:    true,
		},
	}

	for i, tt := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			w := NewWrapper().(*pkcs11Wrapper)
			_, err := w.SetConfig(t.Context(), wrapping.WithConfigMap(map[string]string{
				"lib":         lib,
				"pin":         pin,
				"token_label": token,
				"key_label":   "unused",
				"user_type":   tt.userType,
			}))
			if tt.error {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.resultType, w.userType)
			require.NoError(t, w.Finalize(t.Context()))
		})
	}

	// test without specifing user type in the config
	w := NewWrapper().(*pkcs11Wrapper)
	_, err := w.SetConfig(t.Context(), wrapping.WithConfigMap(map[string]string{
		"lib":         lib,
		"pin":         pin,
		"token_label": token,
		"key_label":   "unused",
	}))
	require.NoError(t, err)
	require.Equal(t, uint(pkcs11.CKU_USER), w.userType)
	require.NoError(t, w.Finalize(t.Context()))
}
