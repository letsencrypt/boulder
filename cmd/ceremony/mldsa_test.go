package main

import (
	"crypto/mldsa"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/miekg/pkcs11"

	"github.com/letsencrypt/boulder/pkcs11helpers"
)

// mldsaPubAttrs returns a mock GetAttributeValue function which describes the
// given public key as being of the given PKCS#11 parameter set.
func mldsaPubAttrs(parameterSet uint, pub *mldsa.PublicKey) func(pkcs11.SessionHandle, pkcs11.ObjectHandle, []*pkcs11.Attribute) ([]*pkcs11.Attribute, error) {
	return func(pkcs11.SessionHandle, pkcs11.ObjectHandle, []*pkcs11.Attribute) ([]*pkcs11.Attribute, error) {
		return []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, parameterSet),
			pkcs11.NewAttribute(pkcs11.CKA_VALUE, pub.Bytes()),
		}, nil
	}
}

func TestNewMLDSAKeyGen(t *testing.T) {
	_, err := newMLDSAKeyGen("ML-DSA-1337")
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("newMLDSAKeyGen() with an unknown parameter set = %v, want an error", err)
	}

	parameterSets := map[uint]bool{}
	for paramsStr, params := range stringToMLDSAParams {
		gen, err := newMLDSAKeyGen(paramsStr)
		if err != nil {
			t.Fatalf("newMLDSAKeyGen(%s) = %v, want success", paramsStr, err)
		}
		if gen.params != params {
			t.Errorf("newMLDSAKeyGen(%s) is for %s", paramsStr, gen.params)
		}
		if gen.mechanism() != pkcs11.CKM_ML_DSA_KEY_PAIR_GEN {
			t.Errorf("newMLDSAKeyGen(%s).mechanism() = %#x, want CKM_ML_DSA_KEY_PAIR_GEN", paramsStr, gen.mechanism())
		}
		parameterSet, ok := mldsaParamsToCKP[params]
		if !ok {
			t.Fatalf("no PKCS#11 parameter set for %s", paramsStr)
		}
		parameterSets[parameterSet] = true
		gotAttrs := gen.publicAttrs()
		wantAttrs := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, parameterSet)}
		if !reflect.DeepEqual(gotAttrs, wantAttrs) {
			t.Errorf("newMLDSAKeyGen(%s).publicAttrs() = %s, want %s", paramsStr, fmtAttrs(gotAttrs), fmtAttrs(wantAttrs))
		}
	}
	if len(parameterSets) != len(stringToMLDSAParams) {
		t.Errorf("got %d distinct PKCS#11 parameter sets, want %d", len(parameterSets), len(stringToMLDSAParams))
	}
}

func TestMLDSAPublicKey(t *testing.T) {
	s, ctx := pkcs11helpers.NewSessionWithMock()

	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating test key: %s", err)
	}

	ctx.GetAttributeValueFunc = func(pkcs11.SessionHandle, pkcs11.ObjectHandle, []*pkcs11.Attribute) ([]*pkcs11.Attribute, error) {
		return nil, errors.New("bad!")
	}
	_, err = mldsaKeyGen{params: mldsa.MLDSA44()}.publicKey(s, 0)
	if err == nil || err.Error() != "Failed to retrieve key attributes: bad!" {
		t.Errorf("publicKey() with a GetAttributeValue failure = %v, want that failure", err)
	}

	ctx.GetAttributeValueFunc = mldsaPubAttrs(pkcs11.CKP_ML_DSA_44, priv.PublicKey())
	_, err = mldsaKeyGen{params: mldsa.MLDSA87()}.publicKey(s, 0)
	if err == nil || !strings.Contains(err.Error(), "doesn't match expected parameter set") {
		t.Errorf("publicKey() with the wrong parameter set = %v, want a mismatch error", err)
	}

	pub, err := mldsaKeyGen{params: mldsa.MLDSA44()}.publicKey(s, 0)
	if err != nil {
		t.Fatalf("publicKey() = %v, want success", err)
	}
	if !priv.PublicKey().Equal(pub) {
		t.Errorf("publicKey() returned a different key than the token holds")
	}
}
