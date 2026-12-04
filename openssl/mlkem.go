// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

package openssl

import (
	"errors"
	"sync"
	"unsafe"

	"github.com/microsoft/go-crypto-openssl/internal/ossl"
)

const (
	// sharedKeySizeMLKEM is the size of a shared key produced by ML-KEM.
	sharedKeySizeMLKEM = 32

	// seedSizeMLKEM is the size of a seed used to generate a decapsulation key.
	seedSizeMLKEM = 64

	// ciphertextSizeMLKEM768 is the size of a ciphertext produced by ML-KEM-768.
	ciphertextSizeMLKEM768 = 1088

	// encapsulationKeySizeMLKEM768 is the size of an ML-KEM-768 encapsulation key.
	encapsulationKeySizeMLKEM768 = 1184

	// ciphertextSizeMLKEM1024 is the size of a ciphertext produced by ML-KEM-1024.
	ciphertextSizeMLKEM1024 = 1568

	// encapsulationKeySizeMLKEM1024 is the size of an ML-KEM-1024 encapsulation key.
	encapsulationKeySizeMLKEM1024 = 1568
)

// SupportsMLKEM768 returns true if ML-KEM-768 is supported on this platform.
func SupportsMLKEM768() bool {
	return supportsMLKEM768()
}

// SupportsMLKEM1024 returns true if ML-KEM-1024 is supported on this platform.
func SupportsMLKEM1024() bool {
	return supportsMLKEM1024()
}

var supportsMLKEM768 = sync.OnceValue(func() bool {
	// EVP_KEYMGMT_fetch was added in OpenSSL 3.0; if it is not available we
	// are on 1.x and ML-KEM is not supported. Providers without ML-KEM return
	// nil for the algorithm name, which the probe reports as false.
	if !ossl.EVP_KEYMGMT_fetch_Available() {
		return false
	}
	sig, _ := ossl.EVP_KEYMGMT_fetch(nil, _KeyTypeMLKEM768.ptr(), nil)
	if sig == nil {
		return false
	}
	ossl.EVP_KEYMGMT_free(sig)
	return true
})

var supportsMLKEM1024 = sync.OnceValue(func() bool {
	if !ossl.EVP_KEYMGMT_fetch_Available() {
		return false
	}
	sig, _ := ossl.EVP_KEYMGMT_fetch(nil, _KeyTypeMLKEM1024.ptr(), nil)
	if sig == nil {
		return false
	}
	ossl.EVP_KEYMGMT_free(sig)
	return true
})

// DecapsulationKeyMLKEM768 is the secret key used to decapsulate a shared key
// from a ciphertext. It includes various precomputed values.
type DecapsulationKeyMLKEM768 [seedSizeMLKEM]byte

// GenerateKeyMLKEM768 generates a new decapsulation key, drawing random bytes from
// the default crypto/rand source. The decapsulation key must be kept secret.
func GenerateKeyMLKEM768() (DecapsulationKeyMLKEM768, error) {
	var dk DecapsulationKeyMLKEM768
	if err := generateMLKEMSeed(_KeyTypeMLKEM768, dk[:]); err != nil {
		return DecapsulationKeyMLKEM768{}, err
	}
	return dk, nil
}

// NewDecapsulationKeyMLKEM768 expands a decapsulation key from a 64-byte seed in the
// "d || z" form. The seed must be uniformly random.
func NewDecapsulationKeyMLKEM768(seed []byte) (DecapsulationKeyMLKEM768, error) {
	if len(seed) != seedSizeMLKEM {
		return DecapsulationKeyMLKEM768{}, errors.New("mlkem: invalid seed size")
	}

	var dk DecapsulationKeyMLKEM768
	copy(dk[:], seed)
	return dk, nil
}

// Bytes returns the decapsulation key as a 64-byte seed in the "d || z" form.
//
// The decapsulation key must be kept secret.
func (dk DecapsulationKeyMLKEM768) Bytes() []byte {
	return dk[:]
}

// Decapsulate generates a shared key from a ciphertext and a decapsulation
// key. If the ciphertext is not valid, Decapsulate returns an error.
//
// The shared key must be kept secret.
func (dk DecapsulationKeyMLKEM768) Decapsulate(ciphertext []byte) (sharedKey []byte, err error) {
	return performDecapsulation(_KeyTypeMLKEM768, dk[:], ciphertext)
}

// EncapsulationKey returns the public encapsulation key necessary to produce
// ciphertexts.
func (dk DecapsulationKeyMLKEM768) EncapsulationKey() EncapsulationKeyMLKEM768 {
	var ek EncapsulationKeyMLKEM768
	extractEncapsulationKeyBytes(_KeyTypeMLKEM768, dk[:], ek[:])
	return ek
}

// An EncapsulationKeyMLKEM768 is the public key used to produce ciphertexts to be
// decapsulated by the corresponding DecapsulationKeyMLKEM768.
type EncapsulationKeyMLKEM768 [encapsulationKeySizeMLKEM768]byte

// NewEncapsulationKeyMLKEM768 parses an encapsulation key from its encoded form. If
// the encapsulation key is not valid, NewEncapsulationKeyMLKEM768 returns an error.
func NewEncapsulationKeyMLKEM768(encapsulationKey []byte) (EncapsulationKeyMLKEM768, error) {
	if len(encapsulationKey) != encapsulationKeySizeMLKEM768 {
		return EncapsulationKeyMLKEM768{}, errors.New("mlkem: invalid encapsulation key size")
	}

	var ek EncapsulationKeyMLKEM768
	copy(ek[:], encapsulationKey)
	return ek, nil
}

// Bytes returns the encapsulation key as a byte slice.
func (ek EncapsulationKeyMLKEM768) Bytes() []byte {
	return ek[:]
}

// Encapsulate generates a shared key and an associated ciphertext from an
// encapsulation key, drawing random bytes from the default crypto/rand source.
//
// The shared key must be kept secret.
func (ek EncapsulationKeyMLKEM768) Encapsulate() (sharedKey, ciphertext []byte) {
	return performEncapsulation(_KeyTypeMLKEM768, ciphertextSizeMLKEM768, ek[:])
}

func performEncapsulation(name cString, ciphertextSize int, ek []byte) (sharedKey, ciphertext []byte) {
	pkey, err := ossl.EVP_PKEY_new_raw_public_key_ex(nil, name.ptr(), nil, ek)
	if err != nil {
		panic(err)
	}
	defer ossl.EVP_PKEY_free(pkey)

	// Create encapsulation context
	ctx, err := ossl.EVP_PKEY_CTX_new_from_pkey(nil, pkey, nil)
	if err != nil {
		panic(err)
	}
	defer ossl.EVP_PKEY_CTX_free(ctx)

	// Initialize encapsulation
	if _, err := ossl.EVP_PKEY_encapsulate_init(ctx, nil); err != nil {
		panic(err)
	}

	// Perform encapsulation - allocate buffers based on the key size
	sharedKey = make([]byte, sharedKeySizeMLKEM)
	ciphertext = make([]byte, ciphertextSize)

	sharedKeyLen := len(sharedKey)
	ciphertextLen := len(ciphertext)

	if _, err := ossl.EVP_PKEY_encapsulate(ctx, base(ciphertext), &ciphertextLen, base(sharedKey), &sharedKeyLen); err != nil {
		panic(err)
	}

	return sharedKey[:sharedKeyLen], ciphertext[:ciphertextLen]
}

func performDecapsulation(name cString, seed, ciphertext []byte) (sharedKey []byte, err error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("mlkem: invalid ciphertext size")
	}

	pkey, err := createMLKEMPrivateKey(name, seed)
	if err != nil {
		return nil, err
	}
	defer ossl.EVP_PKEY_free(pkey)

	// Create decapsulation context
	ctx, err := ossl.EVP_PKEY_CTX_new_from_pkey(nil, pkey, nil)
	if err != nil {
		return nil, err
	}
	defer ossl.EVP_PKEY_CTX_free(ctx)

	// Initialize decapsulation
	if _, err := ossl.EVP_PKEY_decapsulate_init(ctx, nil); err != nil {
		return nil, err
	}

	// Perform decapsulation
	sharedKey = make([]byte, sharedKeySizeMLKEM)
	sharedKeyLen := len(sharedKey)
	if _, err := ossl.EVP_PKEY_decapsulate(ctx, base(sharedKey), &sharedKeyLen, base(ciphertext), len(ciphertext)); err != nil {
		return nil, err
	}

	return sharedKey[:sharedKeyLen], nil
}

// DecapsulationKeyMLKEM1024 is the secret key used to decapsulate a shared key
// from a ciphertext. It includes various precomputed values.
type DecapsulationKeyMLKEM1024 [seedSizeMLKEM]byte

// GenerateKeyMLKEM1024 generates a new decapsulation key, drawing random bytes from
// the default crypto/rand source. The decapsulation key must be kept secret.
func GenerateKeyMLKEM1024() (DecapsulationKeyMLKEM1024, error) {
	var dk DecapsulationKeyMLKEM1024
	if err := generateMLKEMSeed(_KeyTypeMLKEM1024, dk[:]); err != nil {
		return DecapsulationKeyMLKEM1024{}, err
	}
	return dk, nil
}

// NewDecapsulationKeyMLKEM1024 expands a decapsulation key from a 64-byte seed in the
// "d || z" form. The seed must be uniformly random.
func NewDecapsulationKeyMLKEM1024(seed []byte) (DecapsulationKeyMLKEM1024, error) {
	if len(seed) != seedSizeMLKEM {
		return DecapsulationKeyMLKEM1024{}, errors.New("mlkem: invalid seed size")
	}

	var dk DecapsulationKeyMLKEM1024
	copy(dk[:], seed)
	return dk, nil
}

// Bytes returns the decapsulation key as a 64-byte seed in the "d || z" form.
//
// The decapsulation key must be kept secret.
func (dk DecapsulationKeyMLKEM1024) Bytes() []byte {
	return dk[:]
}

// Decapsulate generates a shared key from a ciphertext and a decapsulation
// key. If the ciphertext is not valid, Decapsulate returns an error.
//
// The shared key must be kept secret.
func (dk DecapsulationKeyMLKEM1024) Decapsulate(ciphertext []byte) (sharedKey []byte, err error) {
	return performDecapsulation(_KeyTypeMLKEM1024, dk[:], ciphertext)
}

// EncapsulationKey returns the public encapsulation key necessary to produce
// ciphertexts.
func (dk DecapsulationKeyMLKEM1024) EncapsulationKey() EncapsulationKeyMLKEM1024 {
	var ek EncapsulationKeyMLKEM1024
	extractEncapsulationKeyBytes(_KeyTypeMLKEM1024, dk[:], ek[:])
	return ek
}

// An EncapsulationKeyMLKEM1024 is the public key used to produce ciphertexts to be
// decapsulated by the corresponding DecapsulationKeyMLKEM1024.
type EncapsulationKeyMLKEM1024 [encapsulationKeySizeMLKEM1024]byte

// NewEncapsulationKeyMLKEM1024 parses an encapsulation key from its encoded form. If
// the encapsulation key is not valid, NewEncapsulationKeyMLKEM1024 returns an error.
func NewEncapsulationKeyMLKEM1024(encapsulationKey []byte) (EncapsulationKeyMLKEM1024, error) {
	if len(encapsulationKey) != encapsulationKeySizeMLKEM1024 {
		return EncapsulationKeyMLKEM1024{}, errors.New("mlkem: invalid encapsulation key size")
	}

	var ek EncapsulationKeyMLKEM1024
	copy(ek[:], encapsulationKey)
	return ek, nil
}

// Bytes returns the encapsulation key as a byte slice.
func (ek EncapsulationKeyMLKEM1024) Bytes() []byte {
	return ek[:]
}

// Encapsulate generates a shared key and an associated ciphertext from an
// encapsulation key, drawing random bytes from the default crypto/rand source.
//
// The shared key must be kept secret.
func (ek EncapsulationKeyMLKEM1024) Encapsulate() (sharedKey, ciphertext []byte) {
	return performEncapsulation(_KeyTypeMLKEM1024, ciphertextSizeMLKEM1024, ek[:])
}

// Helper functions

// generateMLKEMSeed generates a new ML-KEM seed by creating a key and extracting its seed parameter.
func generateMLKEMSeed(name cString, seed []byte) error {
	pkey, err := ossl.EVP_PKEY_Q_keygen_MLKEM(nil, nil, name.ptr())
	if err != nil {
		return err
	}
	defer ossl.EVP_PKEY_free(pkey)

	_, err = ossl.EVP_PKEY_get_octet_string_param(pkey, _OSSL_PKEY_PARAM_ML_KEM_SEED.ptr(), seed, nil)
	return err
}

// createMLKEMPrivateKey creates an ML-KEM private key from a seed
func createMLKEMPrivateKey(name cString, seed []byte) (ossl.EVP_PKEY_PTR, error) {
	if len(seed) != seedSizeMLKEM {
		return nil, errors.New("mlkem: invalid seed size")
	}

	// Use a native copy so the seed in the parameter array doesn't need pinning.
	cseed, err := ossl.CRYPTO_malloc(len(seed), nil, 0)
	if err != nil {
		return nil, err
	}
	defer ossl.CRYPTO_clear_free(cseed, len(seed), nil, 0)
	copy(unsafe.Slice((*byte)(cseed), len(seed)), seed)

	params := [2]ossl.OSSL_PARAM{
		ossl.OSSL_PARAM_construct_octet_string(_OSSL_PKEY_PARAM_ML_KEM_SEED.ptr(), cseed, len(seed)),
		ossl.OSSL_PARAM_construct_end(),
	}
	return newEvpFromParams(name, ossl.EVP_PKEY_KEYPAIR, (ossl.OSSL_PARAM_PTR)(unsafe.Pointer(&params[0])))
}

// extractEncapsulationKeyBytes writes the public key for seed into dst.
func extractEncapsulationKeyBytes(name cString, seed, dst []byte) {
	pkey, err := createMLKEMPrivateKey(name, seed)
	if err != nil {
		panic(err)
	}
	defer ossl.EVP_PKEY_free(pkey)

	var pubLen int
	if _, err := ossl.EVP_PKEY_get_octet_string_param(pkey, _OSSL_PKEY_PARAM_PUB_KEY.ptr(), dst, &pubLen); err != nil {
		panic(err)
	}
	if pubLen != len(dst) {
		panic(errors.New("mlkem: invalid encapsulation key size"))
	}
}
