package main

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"fmt"
	"log"

	"github.com/miekg/pkcs11"

	"github.com/letsencrypt/boulder/pkcs11helpers"
)

var stringToMLDSAParams = map[string]mldsa.Parameters{
	mldsa.MLDSA44().String(): mldsa.MLDSA44(),
	mldsa.MLDSA65().String(): mldsa.MLDSA65(),
	mldsa.MLDSA87().String(): mldsa.MLDSA87(),
}

// mldsaParamsToCKP maps the ML-DSA parameter sets to their CKA_PARAMETER_SET
// values.
var mldsaParamsToCKP = map[mldsa.Parameters]uint{
	mldsa.MLDSA44(): pkcs11.CKP_ML_DSA_44,
	mldsa.MLDSA65(): pkcs11.CKP_ML_DSA_65,
	mldsa.MLDSA87(): pkcs11.CKP_ML_DSA_87,
}

// mldsaKeyGen is a keyGenerator for ML-DSA key pairs of the given parameter
// set.
type mldsaKeyGen struct {
	params mldsa.Parameters
}

// newMLDSAKeyGen returns an mldsaKeyGen for ML-DSA key pairs of the parameter
// set specified by paramsStr.
func newMLDSAKeyGen(paramsStr string) (mldsaKeyGen, error) {
	params, present := stringToMLDSAParams[paramsStr]
	if !present {
		return mldsaKeyGen{}, fmt.Errorf("parameter set %q not supported", paramsStr)
	}
	log.Printf("Generating ML-DSA key with parameter set %s\n", paramsStr)
	return mldsaKeyGen{params: params}, nil
}

func (g mldsaKeyGen) mechanism() uint {
	return pkcs11.CKM_ML_DSA_KEY_PAIR_GEN
}

// publicAttrs specifies the parameter set of the key.
func (g mldsaKeyGen) publicAttrs() []*pkcs11.Attribute {
	parameterSet := mldsaParamsToCKP[g.params]
	log.Printf("\tPKCS#11 parameter set for %s: %d\n", g.params, parameterSet)
	return []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, parameterSet),
	}
}

// publicKey extracts the generated public key, specified by the provided object
// handle, and constructs an mldsa.PublicKey. It also checks that the key is of
// the correct parameter set.
func (g mldsaKeyGen) publicKey(session *pkcs11helpers.Session, object pkcs11.ObjectHandle) (crypto.PublicKey, error) {
	pubKey, err := session.GetMLDSAPublicKey(object)
	if err != nil {
		return nil, err
	}
	if pubKey.Parameters() != g.params {
		return nil, errors.New("returned ML-DSA parameter set doesn't match expected parameter set")
	}
	log.Printf("\tPublic key: (%d bytes) %X\n", len(pubKey.Bytes()), pubKey.Bytes())
	return pubKey, nil
}
