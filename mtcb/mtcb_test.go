package mtcb

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jmhodges/clock"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/letsencrypt/boulder/blog"
	"github.com/letsencrypt/boulder/bs3/bs3test"
	"github.com/letsencrypt/boulder/core"
	"github.com/letsencrypt/boulder/core/reloid"
	berrors "github.com/letsencrypt/boulder/errors"
	"github.com/letsencrypt/boulder/issuance"
	mtcbpb "github.com/letsencrypt/boulder/mtcb/proto"
	"github.com/letsencrypt/boulder/must"
	"github.com/letsencrypt/boulder/test"
	"github.com/letsencrypt/boulder/trees/checkpoint"
	"github.com/letsencrypt/boulder/trees/cosignature"
	"github.com/letsencrypt/boulder/trees/cosigned"
	"github.com/letsencrypt/boulder/trees/entry"
	"github.com/letsencrypt/boulder/trees/issuancelog"
	"github.com/letsencrypt/boulder/trees/mtx509"
	"github.com/letsencrypt/boulder/trees/proof"
	"github.com/letsencrypt/boulder/trees/pubkey"
	"github.com/letsencrypt/boulder/trees/subtree"
	"github.com/letsencrypt/boulder/trees/tiles"
	"github.com/letsencrypt/boulder/trees/treedb"
)

var (
	mirrorID  = "32473.9"
	mirrorOID = must.Do(reloid.FromString(mirrorID))
	testLogID = must.Do(issuancelog.Config{CAID: "44947.4.1", LogNumber: 5}.Load())
	// testCA is the CA which runs testLogID.
	testCA = must.Do(test.ThrowAwayMTCA("44947.4.1"))
)

// TestBuildCertificate checks that buildCertificate's output parses as a
// Certificate.
func TestBuildCertificate(t *testing.T) {
	t.Parallel()
	orig, err := core.LoadCert("../test/hierarchy/ee-e1.cert.pem")
	if err != nil {
		t.Fatalf("LoadCert: %s", err)
	}
	mtcle, err := entry.FromX509(orig.Raw, crypto.SHA256)
	if err != nil {
		t.Fatalf("FromX509: %s", err)
	}
	tbs, err := mtcle.ToTBSCertificate(testSerial(t, 7), orig.RawSubjectPublicKeyInfo, crypto.SHA256)
	if err != nil {
		t.Fatalf("ToTBSCertificate: %s", err)
	}

	sig := proof.MTCProof{
		Start:          0,
		End:            8,
		InclusionProof: []tlog.Hash{{1}, {2}, {3}},
		Signatures: []*proof.Cosignature{
			{CosignerID: testLogID.CAID().Bytes(), Signature: []byte("mtca sig")},
			{CosignerID: mirrorOID.Bytes(), Signature: []byte("mirror sig")},
		},
	}
	expectSig, err := sig.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %s", err)
	}

	certBytes, err := buildCertificate(tbs, &sig)
	if err != nil {
		t.Fatalf("buildCertificate: %s", err)
	}
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %s", err)
	}

	if !bytes.Equal(cert.RawTBSCertificate, tbs) {
		t.Errorf("tbsCertificate = %x, want %x", cert.RawTBSCertificate, tbs)
	}
	if !bytes.Equal(cert.Signature, expectSig) {
		t.Errorf("signature = %x, want %x", cert.Signature, expectSig)
	}
}

// fakeCheckpointDB serves checkpoint subtrees by log ID and subtree ID.
type fakeCheckpointDB struct {
	subtrees []*treedb.SubtreeModel
}

func (f *fakeCheckpointDB) GetSubtree(_ context.Context, mtcLogID string, id int64) (*treedb.SubtreeModel, error) {
	for _, subtree := range f.subtrees {
		if subtree.MTCLogID == mtcLogID && subtree.ID == id {
			return subtree, nil
		}
	}
	return nil, errors.New("not found")
}

func (f *fakeCheckpointDB) GetSerialMetadata(ctx context.Context, mtcLogID string, mtcSerialNumber uint64) (*treedb.SerialMetadataModel, error) {
	return &treedb.SerialMetadataModel{
		RegistrationID: 98231,
	}, nil
}

// issued is one entry in the test log, along with the values we expect to find
// in the standalone certificate the mtcb builds for it.
type issued struct {
	index    int64
	serial   uint64
	spki     []byte
	dnsName  string
	leafHash tlog.Hash
}

// testLog is an issuance log and the checkpoints that cover it.
type testLog struct {
	fs3     *bs3test.FakeS3
	entries []issued
	issuer  *x509.Certificate
	signer  *signer
	// signedNotes are the CA-signed checkpoints at each published tree size, in
	// order. The last one is also stored at the checkpoint path in fs3.
	signedNotes [][]byte
	subtrees    []*treedb.SubtreeModel
}

// newTestLog returns a log containing 257 certificates, published with mirrored
// checkpoints at tree sizes 4, 6, and 258.
func newTestLog(t *testing.T) *testLog {
	t.Helper()
	s := newSigner(t)
	log := &testLog{fs3: bs3test.New(), issuer: testCA.Cert, signer: s}
	frontier := &tiles.Frontier{}
	_, err := frontier.AppendEntry(&entry.MTCLogEntry{}, &pubkey.MTCPublicKey{})
	if err != nil {
		t.Fatalf("AppendEntry: %s", err)
	}
	log.entries = append(log.entries, issued{})

	for _, batch := range []int{3, 2, 252} {
		for range batch {
			index := int64(len(log.entries))
			log.entries = append(log.entries, log.appendCertificate(t, frontier, index))
		}
		err := frontier.Publish(t.Context(), log.fs3, testLogID.TilePrefix())
		if err != nil {
			t.Fatalf("Publish: %s", err)
		}
		root := frontier.RootHash()
		signedNote := s.checkpointSignedNote(t, &treedb.CheckpointModel{
			TreeSize: frontier.TreeSize(),
			RootHash: root[:],
		})
		log.fs3.Objects[testLogID.CheckpointPath()] = bs3test.StoredObject{
			Data: signedNote,
		}
		log.signedNotes = append(log.signedNotes, signedNote)

		log.subtrees = append(log.subtrees, &treedb.SubtreeModel{
			ID:              int64(len(log.subtrees) + 1),
			MTCLogID:        testLogID.String(),
			MTCASignature:   s.signSubtree(t, 0, frontier.TreeSize(), root),
			MirrorID:        &mirrorID,
			MirrorSignature: fmt.Appendf(nil, "placeholder mirror signature over size %d", frontier.TreeSize()),
			SubtreeStart:    0,
			SubtreeEnd:      frontier.TreeSize(),
			SubtreeHash:     root[:],
		})
	}
	return log
}

// testSerial returns the serial of the entry at index in testLogID.
func testSerial(t *testing.T, index int64) uint64 {
	t.Helper()
	serial, err := core.EncodeMTCSerial(testLogID.LogNumber(), index)
	if err != nil {
		t.Fatalf("EncodeMTCSerial: %s", err)
	}
	return serial
}

// appendCertificate appends the log entry and public key of a new certificate
// for a random DNS name under example.com, issued by the MTCA.
func (l *testLog) appendCertificate(t *testing.T, f *tiles.Frontier, index int64) issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %s", err)
	}
	var buf [4]byte
	_, err = rand.Read(buf[:])
	if err != nil {
		t.Fatalf("rand.Read: %s", err)
	}
	dnsName := fmt.Sprintf("%x.example.com", buf)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(index),
		DNSNames:     []string{dnsName},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	parent := &x509.Certificate{RawSubject: l.issuer.RawSubject}
	certDER, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), key)
	if err != nil {
		t.Fatalf("CreateCertificate: %s", err)
	}
	mtcle, err := entry.FromX509(certDER, crypto.SHA256)
	if err != nil {
		t.Fatalf("FromX509: %s", err)
	}
	mtcleBytes, err := mtcle.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %s", err)
	}
	mtcpk, err := pubkey.FromCryptoPubkey(key.Public())
	if err != nil {
		t.Fatalf("FromCryptoPubkey: %s", err)
	}
	_, err = f.AppendEntry(mtcle, mtcpk)
	if err != nil {
		t.Fatalf("AppendEntry: %s", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %s", err)
	}
	return issued{
		index:    index,
		serial:   testSerial(t, index),
		spki:     spki,
		dnsName:  dnsName,
		leafHash: tlog.RecordHash(mtcleBytes),
	}
}

// addSubtree adds a mirrored checkpoint subtree over [start, end) to the log,
// with its hash computed from the entries' leaf hashes, and returns it.
func (l *testLog) addSubtree(t *testing.T, start, end int64) *treedb.SubtreeModel {
	t.Helper()
	var leaves []tlog.Hash
	for _, e := range l.entries[start:end] {
		leaves = append(leaves, e.leafHash)
	}
	hash := subtree.MTH(leaves)
	st := &treedb.SubtreeModel{
		ID:              int64(len(l.subtrees) + 1),
		MTCLogID:        testLogID.String(),
		MTCASignature:   l.signer.signSubtree(t, start, end, hash),
		MirrorID:        &mirrorID,
		MirrorSignature: fmt.Appendf(nil, "placeholder mirror signature over [%d, %d)", start, end),
		SubtreeStart:    start,
		SubtreeEnd:      end,
		SubtreeHash:     hash[:],
	}
	l.subtrees = append(l.subtrees, st)
	return st
}

// testMTCB returns an mtcb over subtrees and the checkpoint and tiles in fs3,
// whose issuer has short-lived certificates and so a landmark every hour.
func testMTCB(t *testing.T, fs3 *bs3test.FakeS3, subtrees []*treedb.SubtreeModel) *mtcb {
	t.Helper()
	return testMTCBWithMaxValidity(t, fs3, subtrees, 7*24*time.Hour)
}

// testMTCBWithMaxValidity is like testMTCB, for an issuer whose longest
// certificate validity is maxValidity.
func testMTCBWithMaxValidity(t *testing.T, fs3 simpleS3, subtrees []*treedb.SubtreeModel, maxValidity time.Duration) *mtcb {
	t.Helper()
	issuer, err := issuance.NewCertificate(testCA.Cert)
	if err != nil {
		t.Fatalf("NewCertificate: %s", err)
	}
	fakeDB := &fakeCheckpointDB{
		subtrees: subtrees,
	}
	// A time at which the test log's certificates are valid.
	fc := clock.NewFake()
	fc.Set(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
	m, err := New([]IssuerData{{
		Cert:        issuer,
		DBConn:      fakeDB,
		TileStorage: fs3,
		MaxValidity: maxValidity,
	}}, blog.NewMock(), fc)
	if err != nil {
		t.Fatalf("New: %s", err)
	}
	return m
}

type signer struct {
	logID     *issuancelog.ID
	cosigner  *cosignature.Cosigner
	caPrivKey crypto.Signer
}

// newCosigner returns a *cosignature.Cosigner that signs with the given privKey over the log
// with the given origin, and uses `cosignerID` as its name.
func newCosigner(t *testing.T, privKey crypto.Signer, cosignerID *reloid.RelativeOID, origin string) *cosignature.Cosigner {
	co, err := cosignature.NewCosigner(cosignerID, origin, privKey)
	if err != nil {
		t.Fatal(err)
	}

	return co
}

// newSigner returns a *signer that signs checkpoints of testLogID as the CA.
func newSigner(t *testing.T) *signer {
	return newSignerForLog(t, testLogID)
}

// newSignerForLog returns a *signer that signs checkpoints of the given logID with the CA's key.
func newSignerForLog(t *testing.T, logID *issuancelog.ID) *signer {
	return &signer{
		logID:     logID,
		cosigner:  newCosigner(t, testCA.Key, logID.CAID(), logID.Origin()),
		caPrivKey: testCA.Key,
	}
}

// checkpointSignedNote signs the checkpoint with the CA key and returns a signed note.
//
// It disregards the MTCASignature and MirrorSignature fields of the dbCheckpoint.
func (s *signer) checkpointSignedNote(t *testing.T, dbCheckpoint *treedb.CheckpointModel) []byte {
	tree := tlog.Tree{
		N:    dbCheckpoint.TreeSize,
		Hash: tlog.Hash(dbCheckpoint.RootHash),
	}

	timestamp := time.Unix(123456789, 0)
	caCosignatureLine, err := s.cosigner.CosignCheckpoint(tree, timestamp)
	if err != nil {
		t.Fatalf("cosigning checkpoint: %s", err)
	}

	noteText, err := (&checkpoint.Checkpoint{Origin: s.logID.Origin(), Tree: tree}).Marshal()
	if err != nil {
		t.Fatal(err)
	}

	signedNote := append(noteText, '\n')
	signedNote = append(signedNote, caCosignatureLine...)

	verifier, err := cosignature.NewVerifier(s.logID.CAID(), s.caPrivKey.Public().(*mldsa.PublicKey))
	if err != nil {
		t.Fatalf("creating CA verifier: %s", err)
	}

	_, _, err = checkpoint.Open(signedNote, verifier)
	if err != nil {
		t.Fatalf("self-verifying checkpoint: %s", err)
	}

	return signedNote
}

// signSubtree returns the CA's cosignature over the subtree [start, end) with
// the given hash.
func (s *signer) signSubtree(t *testing.T, start, end int64, hash tlog.Hash) []byte {
	t.Helper()
	msg, err := (&cosigned.Subtree{
		CosignerName: s.logID.CACosignerName(),
		Timestamp:    0,
		LogOrigin:    s.logID.Origin(),
		Start:        start,
		End:          end,
		SubtreeHash:  hash,
	}).Marshal()
	if err != nil {
		t.Fatalf("marshaling cosigned subtree: %s", err)
	}

	sig, err := s.caPrivKey.Sign(nil, msg, nil)
	if err != nil {
		t.Fatalf("signing subtree: %s", err)
	}
	return sig
}

// verifyStandalone checks that certDER is a valid standalone certificate from
// issuer, for expected, and that it carries dbSubtree's cosignatures.
func verifyStandalone(t *testing.T, certDER []byte, issuer *x509.Certificate, expected issued, dbSubtree *treedb.SubtreeModel) {
	t.Helper()
	err := mtx509.VerifyStandalone(certDER, issuer)
	if err != nil {
		t.Fatalf("verifymtc.Standalone: %s", err)
	}

	mtcProof := checkIssued(t, certDER, expected)
	if len(mtcProof.Signatures) != 2 {
		t.Fatalf("got %d cosignatures, want 2", len(mtcProof.Signatures))
	}
	sigsByID := map[string][]byte{}
	for _, sig := range mtcProof.Signatures {
		// sig.CosignerID is a DER-encoded relative OID, so stringifying it doesn't
		// result in anything recognizable, but it still works for use as a map key.
		sigsByID[string(sig.CosignerID)] = sig.Signature
	}
	testLogSig := sigsByID[string(testLogID.CAID().Bytes())]
	if !bytes.Equal(testLogSig, dbSubtree.MTCASignature) {
		t.Errorf("MTCA cosignature = %x, want %x", testLogSig, dbSubtree.MTCASignature)
	}
	mirrorSig := sigsByID[string(mirrorOID.Bytes())]
	if !bytes.Equal(mirrorSig, dbSubtree.MirrorSignature) {
		t.Errorf("mirror cosignature = %x, want %x", mirrorSig, dbSubtree.MirrorSignature)
	}
}

// checkIssued checks that certDER is a certificate for expected, and returns
// its MTCProof.
func checkIssued(t *testing.T, certDER []byte, expected issued) *proof.MTCProof {
	t.Helper()
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %s", err)
	}
	if !cert.SerialNumber.IsUint64() {
		t.Fatalf("serial number %x is not representable as a uint64", cert.SerialNumber)
	}
	if cert.SerialNumber.Uint64() != expected.serial {
		t.Errorf("serial = %d, want %d", cert.SerialNumber.Uint64(), expected.serial)
	}
	if !slices.Equal(cert.DNSNames, []string{expected.dnsName}) {
		t.Errorf("DNSNames = %q, want %q", cert.DNSNames, []string{expected.dnsName})
	}
	if !bytes.Equal(cert.RawSubjectPublicKeyInfo, expected.spki) {
		t.Errorf("subjectPublicKeyInfo = %x, want %x", cert.RawSubjectPublicKeyInfo, expected.spki)
	}

	mtcProof, err := proof.UnmarshalMTCProof(cert.Signature)
	if err != nil {
		t.Fatalf("UnmarshalMTCProof: %s", err)
	}
	return mtcProof
}

// TestGetStandalone checks that every certificate in the log is built from its
// own entry and proves inclusion to the checkpoint served for it.
func TestGetStandalone(t *testing.T) {
	t.Parallel()
	l := newTestLog(t)

	// Subtrees that don't start at the beginning of the log. Each start is a
	// multiple of BIT_CEIL(end - start), as the MTC draft requires.
	subtree4to6 := l.addSubtree(t, 4, 6)
	subtree8to14 := l.addSubtree(t, 8, 14)
	subtree128to256 := l.addSubtree(t, 128, 256)
	subtree256to258 := l.addSubtree(t, 256, 258)

	// Call GetStandalone for a variety of subtrees. For each one, use a `latest` checkpoint that
	// has a TreeSize equal to SubtreeEnd, to exercise the partial-tile fetch path, and where the
	// log has grown past it, a later one.
	for _, tc := range []struct {
		name    string
		entries []issued
		// latest is the signed note served at the checkpoint path for this case.
		latest  []byte
		subtree *treedb.SubtreeModel
	}{
		{name: "Partial first bundle at size 4", entries: l.entries[1:4], latest: l.signedNotes[0], subtree: l.subtrees[0]},
		{name: "Partial first bundle at size 6", entries: l.entries[4:6], latest: l.signedNotes[1], subtree: l.subtrees[1]},
		{name: "Full first bundle", entries: l.entries[6:8], latest: l.signedNotes[2], subtree: l.subtrees[2]},
		{name: "Across the bundle boundary", entries: l.entries[254:], latest: l.signedNotes[2], subtree: l.subtrees[2]},
		{name: "Size 4 subtree under the size 258 checkpoint", entries: l.entries[1:4], latest: l.signedNotes[2], subtree: l.subtrees[0]},
		{name: "Size 6 subtree under the size 258 checkpoint", entries: l.entries[4:6], latest: l.signedNotes[2], subtree: l.subtrees[1]},
		{name: "Subtree [4, 6) at size 6", entries: l.entries[4:6], latest: l.signedNotes[1], subtree: subtree4to6},
		{name: "Subtree [4, 6) under the size 258 checkpoint", entries: l.entries[4:6], latest: l.signedNotes[2], subtree: subtree4to6},
		{name: "Incomplete subtree [8, 14)", entries: l.entries[8:14], latest: l.signedNotes[2], subtree: subtree8to14},
		{name: "Subtree [128, 256)", entries: l.entries[128:256], latest: l.signedNotes[2], subtree: subtree128to256},
		{name: "Subtree [256, 258) in a partial bundle", entries: l.entries[256:], latest: l.signedNotes[2], subtree: subtree256to258},
	} {
		// Serve this case's checkpoint. The cases share one fs3, so the subtests
		// below must not run in parallel.
		l.fs3.Objects[testLogID.CheckpointPath()] = bs3test.StoredObject{Data: tc.latest}
		for _, expected := range tc.entries {
			m := testMTCB(t, l.fs3, l.subtrees)
			t.Run(fmt.Sprintf("%s/%016x", tc.name, expected.serial), func(t *testing.T) {
				resp, err := m.GetStandalone(t.Context(), &mtcbpb.StandaloneRequest{
					MtcLogID:        testLogID.String(),
					MtcSerialNumber: expected.serial,
					MtcSubtreeID:    tc.subtree.ID,
				})
				if err != nil {
					t.Fatalf("GetStandalone for serial %016x: %s", expected.serial, err)
				}
				verifyStandalone(t, resp.CertDER, l.issuer, expected, tc.subtree)

				expectProps, err := StandaloneCertProps(testLogID.CAID())
				if err != nil {
					t.Fatalf("StandaloneCertProps: %s", err)
				}
				if !bytes.Equal(resp.CertPropList, expectProps) {
					t.Errorf("CertPropList = %x, want %x", resp.CertPropList, expectProps)
				}
			})
		}
	}
}

func TestGetStandaloneInvalidSubtree(t *testing.T) {
	t.Parallel()
	s := newSigner(t)
	for _, tc := range []struct {
		name              string
		mutateSubtree     func(*treedb.SubtreeModel)
		expectErrContains string
		expectNotReady    bool
	}{
		{
			name:              "Subtree with a short hash",
			mutateSubtree:     func(st *treedb.SubtreeModel) { st.SubtreeHash = make([]byte, 5) },
			expectErrContains: "validating subtree",
		},
		{
			name:              "Subtree with no mirror ID",
			mutateSubtree:     func(st *treedb.SubtreeModel) { st.MirrorID = nil },
			expectErrContains: "not yet available",
			expectNotReady:    true,
		},
		{
			name:              "Subtree past the latest checkpoint",
			mutateSubtree:     func(st *treedb.SubtreeModel) { st.SubtreeEnd = 6 },
			expectErrContains: "subtreeEnd is greater than treeSize",
		},
		{
			name:              "Subtree that does not include the entry",
			mutateSubtree:     func(st *treedb.SubtreeModel) { st.SubtreeEnd = 1 },
			expectErrContains: "not in subtree",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			latest := &treedb.CheckpointModel{
				ID:       1,
				MTCLogID: testLogID.String(),
				TreeSize: 4,
				RootHash: make([]byte, 32),
			}

			signedNote := s.checkpointSignedNote(t, latest)
			fs3 := bs3test.New()
			fs3.Objects[testLogID.CheckpointPath()] = bs3test.StoredObject{
				Data: signedNote,
			}

			subtree := &treedb.SubtreeModel{
				ID:              1,
				MTCLogID:        testLogID.String(),
				MTCASignature:   []byte("mtca"),
				MirrorID:        &mirrorID,
				MirrorSignature: []byte("mirror"),
				SubtreeStart:    0,
				SubtreeEnd:      4,
				SubtreeHash:     make([]byte, 32),
			}
			if tc.mutateSubtree != nil {
				tc.mutateSubtree(subtree)
			}
			m := testMTCB(t, fs3, []*treedb.SubtreeModel{subtree})
			_, err := m.GetStandalone(t.Context(), &mtcbpb.StandaloneRequest{
				MtcLogID:        testLogID.String(),
				MtcSerialNumber: testSerial(t, 1),
				MtcSubtreeID:    subtree.ID,
			})
			if err == nil {
				t.Fatal("GetStandalone: got nil error, want error")
			}
			if !strings.Contains(err.Error(), tc.expectErrContains) {
				t.Errorf("GetStandalone: got %q, want it to contain %q", err, tc.expectErrContains)
			}
			if errors.Is(err, berrors.OrderNotReady) != tc.expectNotReady {
				t.Errorf("GetStandalone: got %q, want errors.Is(err, berrors.OrderNotReady) = %t", err, tc.expectNotReady)
			}
		})
	}
}

// TestGetStandaloneInvalidCheckpoint tests that a missing or corrupted checkpoint
// file leads to an error.
func TestGetStandaloneInvalidCheckpoint(t *testing.T) {
	t.Parallel()
	validNote := newSigner(t).checkpointSignedNote(t, &treedb.CheckpointModel{
		TreeSize: 4,
		RootHash: make([]byte, 32),
	})

	// The same checkpoint, validly signed by the same CA, but for a different log.
	otherLog := must.Do(issuancelog.Config{CAID: testLogID.CAID().String(), LogNumber: testLogID.LogNumber() + 1}.Load())
	otherLogNote := newSignerForLog(t, otherLog).checkpointSignedNote(t, &treedb.CheckpointModel{
		TreeSize: 4,
		RootHash: make([]byte, 32),
	})

	for _, tc := range []struct {
		name string
		// signedNote is the object stored at the checkpoint path. If nil, no
		// object is stored.
		signedNote        []byte
		expectErrContains string
	}{
		{
			name:              "No checkpoint in tile storage",
			signedNote:        nil,
			expectErrContains: "getting latest checkpoint: reading s3://fakebucket/" + testLogID.CheckpointPath(),
		},
		{
			name:              "Checkpoint altered after signing",
			signedNote:        bytes.Replace(validNote, []byte("\n4\n"), []byte("\n5\n"), 1),
			expectErrContains: "invalid signature",
		},
		{
			name:              "Checkpoint for a different log",
			signedNote:        otherLogNote,
			expectErrContains: fmt.Sprintf("origin %q doesn't match expected %q", otherLog.Origin(), testLogID.Origin()),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs3 := bs3test.New()
			if tc.signedNote != nil {
				fs3.Objects[testLogID.CheckpointPath()] = bs3test.StoredObject{
					Data: tc.signedNote,
				}
			}

			subtree := &treedb.SubtreeModel{
				ID:              1,
				MTCLogID:        testLogID.String(),
				MTCASignature:   []byte("mtca"),
				MirrorID:        &mirrorID,
				MirrorSignature: []byte("mirror"),
				SubtreeStart:    0,
				SubtreeEnd:      4,
				SubtreeHash:     make([]byte, 32),
			}
			m := testMTCB(t, fs3, []*treedb.SubtreeModel{subtree})
			_, err := m.GetStandalone(t.Context(), &mtcbpb.StandaloneRequest{
				MtcLogID:        testLogID.String(),
				MtcSerialNumber: testSerial(t, 1),
				MtcSubtreeID:    subtree.ID,
			})
			if err == nil {
				t.Fatal("GetStandalone: got nil error, want error")
			}
			if !strings.Contains(err.Error(), tc.expectErrContains) {
				t.Errorf("GetStandalone: got %q, want it to contain %q", err, tc.expectErrContains)
			}
		})
	}
}

func TestGetStandaloneRejectsBadRequests(t *testing.T) {
	t.Parallel()
	serial := testSerial(t, 1)
	otherLog := must.Do(issuancelog.Config{CAID: testLogID.CAID().String(), LogNumber: testLogID.LogNumber() + 1}.Load())

	for _, tc := range []struct {
		name              string
		req               *mtcbpb.StandaloneRequest
		expectErrContains string
	}{
		{"Empty log ID", &mtcbpb.StandaloneRequest{MtcSerialNumber: serial, MtcSubtreeID: 123}, "incomplete"},
		{"Zero serial", &mtcbpb.StandaloneRequest{MtcLogID: testLogID.String(), MtcSubtreeID: 123}, "incomplete"},
		{"Zero subtreeID", &mtcbpb.StandaloneRequest{MtcLogID: testLogID.String(), MtcSerialNumber: serial}, "incomplete"},
		{"Malformed log ID", &mtcbpb.StandaloneRequest{MtcLogID: testLogID.CAID().String(), MtcSerialNumber: serial, MtcSubtreeID: 123}, "before its log number"},
		{"Unknown CA", &mtcbpb.StandaloneRequest{MtcLogID: "32473.9.0.5", MtcSerialNumber: serial, MtcSubtreeID: 123}, "no issuer configured"},
		{"Log number mismatch", &mtcbpb.StandaloneRequest{MtcLogID: otherLog.String(), MtcSerialNumber: serial, MtcSubtreeID: 123}, "encodes log number"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := testMTCB(t, bs3test.New(), nil)
			_, err := m.GetStandalone(t.Context(), tc.req)
			if err == nil {
				t.Fatal("GetStandalone: got nil error, want error")
			}
			if !strings.Contains(err.Error(), tc.expectErrContains) {
				t.Errorf("GetStandalone: got %q, want it to contain %q", err, tc.expectErrContains)
			}
		})
	}
}

func TestStandaloneReady(t *testing.T) {
	t.Parallel()
	mirrored := &treedb.SubtreeModel{
		ID:              456,
		MTCLogID:        testLogID.String(),
		MTCASignature:   []byte("mtca"),
		MirrorID:        &mirrorID,
		MirrorSignature: []byte("mirror"),
		SubtreeStart:    0,
		SubtreeEnd:      3,
		SubtreeHash:     make([]byte, 32),
	}
	unmirrored := &treedb.SubtreeModel{
		ID:            457,
		MTCLogID:      testLogID.String(),
		MTCASignature: []byte("mtca"),
		SubtreeStart:  0,
		SubtreeEnd:    3,
		SubtreeHash:   make([]byte, 32),
	}
	m := testMTCB(t, bs3test.New(), []*treedb.SubtreeModel{mirrored, unmirrored})
	otherLog := must.Do(issuancelog.Config{CAID: testLogID.CAID().String(), LogNumber: testLogID.LogNumber() + 1}.Load())

	for _, tc := range []struct {
		name              string
		req               *mtcbpb.StandaloneReadyRequest
		expectReady       bool
		expectErrContains string
	}{
		{
			name: "Mirrored subtree",
			req: &mtcbpb.StandaloneReadyRequest{
				MtcLogID:        testLogID.String(),
				MtcSerialNumber: testSerial(t, 2),
				MtcSubtreeID:    mirrored.ID,
			},
			expectReady: true,
		},
		{
			name: "Unmirrored subtree",
			req: &mtcbpb.StandaloneReadyRequest{
				MtcLogID:        testLogID.String(),
				MtcSerialNumber: testSerial(t, 2),
				MtcSubtreeID:    unmirrored.ID,
			},
			expectReady: false,
		},
		{
			name: "Nonexistent subtree ID",
			req: &mtcbpb.StandaloneReadyRequest{
				MtcLogID:        testLogID.String(),
				MtcSerialNumber: testSerial(t, 2),
				MtcSubtreeID:    999999,
			},
			expectErrContains: "not found",
		},
		{
			name: "Serial outside the subtree",
			req: &mtcbpb.StandaloneReadyRequest{
				MtcLogID:        testLogID.String(),
				MtcSerialNumber: testSerial(t, 3),
				MtcSubtreeID:    mirrored.ID,
			},
			expectErrContains: "not in subtree",
		},
		{
			name: "Log number mismatch",
			req: &mtcbpb.StandaloneReadyRequest{
				MtcLogID:        otherLog.String(),
				MtcSerialNumber: testSerial(t, 2),
				MtcSubtreeID:    mirrored.ID,
			},
			expectErrContains: "encodes log number",
		},
		{
			name: "Unknown CA",
			req: &mtcbpb.StandaloneReadyRequest{
				MtcLogID:        "32473.9.0.5",
				MtcSerialNumber: testSerial(t, 2),
				MtcSubtreeID:    mirrored.ID,
			},
			expectErrContains: "no issuer configured",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp, err := m.StandaloneReady(t.Context(), tc.req)
			if tc.expectErrContains != "" {
				if err == nil {
					t.Fatal("StandaloneReady: got nil error, want error")
				}
				if !strings.Contains(err.Error(), tc.expectErrContains) {
					t.Errorf("StandaloneReady: got %q, want it to contain %q", err, tc.expectErrContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("StandaloneReady: %s", err)
			}
			if resp.Ready != tc.expectReady {
				t.Errorf("StandaloneReady: ready = %t, want %t", resp.Ready, tc.expectReady)
			}
		})
	}
}
