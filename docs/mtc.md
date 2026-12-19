# MTCs

Components:

 - mtca: issues TBSCertificateLogEntries by sequencing them to tile storage and
   signing checkpoints and subtrees.
 - mtcb: builds X.509 certificates from TBSCertificateLogEntries and serves
   certificate metadata.
 - mtpublisher: pushes checkpoints and subtrees to mirrors and stores mirror
   signatures to a database shared with MTCA.
 - RA: routes issuance requests to MTCA and certificate download requests to
   MTCB.

## Issuance overview

The ACME client selects MTC issuance by choosing an appropriate ACME profile. We
will have two MTC ACME profiles: one long-lived and one short-lived. The profile
name is stored in the order object.

The process, from `POST /acme/finalize/...`:

 - RA determines that the order is for an MTC profile.
 - RA directs it to the single MTCA for that profile in its same datacenter.
 - MTCA writes an entry to its log and returns the serial number and subtree id
   to RA.
 - RA returns "processing" to the ACME client.
 - MTPublisher pushes the latest checkpoint and subtrees to mirrors, obtaining
   mirror signatures.
 - In parallel, ACME client polls the order URL until it has status "valid".
 - ACME client requests the certificate URL.
   - RA gets the standalone certificate from MTCB and returns it.
 - (much later) MTCA allocates a landmark and updates the landmarks file.
 - ACME client requests the landmark-relative certificate URL.
   - RA gets the landmark-relative certificate from MTCB and returns it.

## MTCA behavior

Each MTCA process is a singleton and represents one private key, one MTCA ID,
and one issuance log. Running as a singleton is critical in order to avoid
forking the log.

MTCA requires write access to a database for checkpoint state, subtree data, and
serial metadata.

The MTCA receives Issue() RPCs and puts the corresponding issuance request into
a pool. Periodically, its main loop sequences all waiting issuance requests and
notifies the waiters.

At the beginning of sequencing, the MTCA takes all issuance requests out of the
pool, and does not attempt to put them back after an error. If sequencing fails,
waiting RPCs receive an error.

If the pool is full, MTCA returns errors on new Issue() RPCs.

The RA marks orders as failed after any error from MTCA's Issue() and they are
not retryable.

The MTCA refuses to get more than one checkpoint ahead of its mirrors. At the
beginning of a sequencing tick, it wants any nonempty mirror signature in the
checkpoints DB. If there is none, no entries are removed from the pool and no
sequencing happens.

Subtree creation happens after the main sequencing process, when a checkpoint is
already signed and published. If it fails, waiters receive an error, but future
sequencing ticks are not blocked from progress. Subtree creation is not retried
on subsequent ticks, meaning the corresponding TBSCertificateLogEntries can't
become standalone certificates.

The order of operations once sequencing begins is:

 - Write tiles to a pending area.
 - In a DB transaction (this is the commit point for a new tree head):
   - Lock the single `latestCheckpoint` row corresponding to this MTCLogID and
     check that it points to the expected checkpoint ID.
   - Insert a row in the `checkpoints` table with the updated root hash.
   - Insert metadata for each serial number to be issued.
   - Update the `latestCheckpoint` row to point at the new checkpoint ID.
 - Promote the committed tree state:
   - Verify the checkpoint signed note from tile storage.
   - Read the precommitted checkpoint from the DB.
   - Read the staged tiles.
   - Verify that the tree from the checkpoint signed note, plus the staged
     tiles, produce the root hash from the precommitted checkpoint.
   - Write tiles from memory to the live area.
   - Sign and update the DB checkpoint (if needed).
   - Write the checkpoint signed note to tile storage.
 - Sign the covering subtrees implied by the new and old tree sizes.
 - Write those subtrees to the DB.
 - Notify waiting Issue() RPCs of their issued serial number and subtree ID.

If anything during the "Promote" section fails, the whole promotion process will
be retried on each sequencing tick and on process startup until it succeeds.
Sequencing will not proceed while the latest checkpoint still needs promotion.

Tile and checkpoint writing will overwrite previous data. The checkpoint will
only be re-signed if there is not already a signature in the DB.

These conditions could cause "Promote" to fail indefinitely: an invalid
checkpoint signed note (or one that is ahead of the DB); an invalid DB
checkpoint (including invalid signature); staged tiles that don't add up to the
precommitted root hash; an in-memory frontier that differs from the checkpoint
signed note.

If Issue() succeeds, the corresponding TBSCertificateLogEntry is definitely in
the log. If it errors, the corresponding TBSCertificateLogEntry _may_ be in the
log. If a caller times out or cancels its request, the MTCA does not remove it
from the pool.

In addition to running as a singleton, the MTCA has a last-ditch protection
against forking: the lock-and-check on the `latestCheckpoint` row. This happens
before anything is committed to the database or signed. We also will error if
the checkpoint signed note fails a compare-and-swap, but at that point the fork
has been signed already.

## MTCB behavior

The MTCB builds X.509 certificates from TBSCertificateLogEntries, for any of our
issuance logs.

MTCB is a single service with many processes, and any process can build
certificates from a variety of MTCAs, including those that were issued in other
datacenters (assuming their tile data and database are accessible, ideally via
replication).

For the creation of Standalone certificates, the MTCB reads checkpoint signed
notes from tile storage to figure out what the latest tree size is for any given
tree. It reads from the shared database to figure out whether a given subtree is
ready to use: that is, whether it has an MTCA signature and a mirror signature.

For the creation of Landmark-Relative certificates, it reads the landmarks file
from tile storage to figure out which landmark, if any, includes a given entry.
It caches each landmarks file for one minute at a time, to prevent bursty
traffic from driving our read load. It uses each issuer's configured
`maxValidityPeriod` to compute the landmark allocation cadence, which it uses to
provide Retry-After durations for landmark-relative certs that are not yet
ready.

It serves these RPCs:

 - StandaloneReady(): used by the RA to decide if an ACME order should have
   "valid" status, meaning a certificate can be downloaded.
 - GetStandalone(): builds a TBSCertificateLogEntry into an X.509 certificate
   by reading its data from tile storage, calculating a subtree inclusion proof
   (also based on tile storage) and attaching the previously-generated
   signatures from the subtrees table to make an MTCProof structure for the
   standalone certificate's Signature field.
 - LandmarkReady(): used by the RA to decide if a landmark-relative certificate
   can be downloaded, which is once the landmarks file has a landmark whose
   tree size is greater than the entry's index. If the cert is not ready, it instead returns a duration that the client should wait until retrying. This duration is jittered to spread out requests from waiting clients.
 - GetLandmarkRelative(): builds a TBSCertificateLogEntry into an X.509
   certificate by calculating a subtree inclusion proof to a landmark subtree to
   make an MTCProof. Does not use any signatures. Before returning the
   certificate, MTCB checks that its inclusion proof gives the same subtree hash
   as the log's tiles do.
 - GetMetadata(): returns the metadata for a given certificate.

GetStandalone() and GetLandmarkRelative() also return the certificate's
[CertificatePropertyList], which tells a TLS server which clients to send the
certificate to.

[CertificatePropertyList]: https://www.ietf.org/archive/id/draft-ietf-tls-trust-anchor-ids-07.html#name-certificate-properties

## MTPublisher behavior

MTPublisher pushes checkpoints and subtrees to mirrors. It periodically reads
the latest checkpoint from the DB, and will skip pushing a checkpoint that isn't
yet signed by the MTCA. Each MTPublisher process reads one MTCA's data and
pushes it to many mirrors.

Pushing a checkpoint takes these steps:

 - Calculate a Merkle Tree consistency proof from the mirror's current tree size
   to the checkpoint tree size, based on tile storage.
 - POST to the mirror's [add-checkpoint] path with the consistency proof and
   MTCA-signed checkpoint.
 - POST bundles of TBSCertificateLogEntry to the mirror until the mirror has all
   of them ([add-entries]).
 - Verify and store the mirror's signature over the new tree.

Pushing a subtree takes these steps:

 - Check if the mirror's checkpoint is ahead of the subtree; if not, skip.
 - Calculate a Subtree Consistency Proof based on tile storage.
 - POST to the mirror's [sign-subtree] path.
 - Verify and store the mirror's signature over the subtree.

MTPublisher will always keep trying to push the latest state to a mirror, even
one that has gotten far behind.

For both checkpoints and subtrees, the first mirror signature to arrive gets
stored in the database. Other signatures are dropped.

MTPublisher knows which mirrors to push to, and how to verify their signatures,
because it is configured with a copy of [cosigners.json] and [cosigners.pem].

[add-checkpoint]: https://c2sp.org/tlog-mirror@v0.1.0#add-checkpoint
[sign-subtree]: https://c2sp.org/tlog-mirror@v0.1.0#sign-subtree
[add-entries]: https://c2sp.org/tlog-mirror@v0.1.0#add-entries
[cosigners.json]: https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json
[cosigners.pem]: https://www.gstatic.com/mtcs/cosigners/v1/cosigners.pem

## RA behavior

The RA maintains a list of profiles, with a boolean "mtc" property for each one.
Non-MTC issuance requests get sent to any `boulder-ca` instance.

MTC issuance requests get routed to a singleton MTCA service based on the RA's
"profileToMTCA" config map. These requests are meant to be same-DC. In each
datacenter, we intend for RA to have one MTCA backend for each of two
certificate lifetimes: one for short-lived certificates and one for long-lived
certificates. Certificates are split this way so the log for short-lived
certificates can have more frequent landmarks and can be pruned faster.

Because the MTCA backends are singletons, the RA should be configured with
`"noWaitForReady": false` on these backends. That means during MTCA restarts,
`RA.FinalizeOrder()` will wait for a connection to become available, up to the
WFE-\>RA timeout (or the RA->MTCA timeout). This allows a very small amount
of buffering requests rather than returning errors to the user. Past that
timeout, `FinalizeOrder()` will return error and fail the order.

For MTC certificates, the RA always does finalization partially asynchronously,
regardless of the AsyncFinalize feature flag. At the time `FinalizeOrder()`
returns, the TBSCertificateLogEntry is definitely in the log, and there is a
corresponding subtree entry in the DB. But there is no mirror signature on the
subtree, so the order is still in "processing" status, not "valid". That is, no
certificate can be downloaded yet.  The RA achieves this by making an
`MTCB.StandaloneReady()` call in its `GetOrder()` path. In general, the SA is
responsible for calculating the status of an order. But for finalized MTC
orders, the SA returns "processing". The RA will upgrade that to "valid" if MTCB
says there's a mirror (and MTCA) signature available for the certificate.

The RA is also responsible for allowing certain key types, and is configured
with separate policies for the direct-signing CA (classical / BR-allowed
end-entity keys only) and for the MTCA (ML-DSA end-entity keys only).

## WFE behavior

Once an order is "valid", the ACME client fetches the certificate as usual. The
WFE is responsible for rendering the order object, and orders that represent
an MTC get an MTC-specific "certificate" URL. The WFE handles that path by
calling RA.GetStandaloneForOrder(), which calls MTCB.GetStandalone().

The standalone certificate response has an "acme-optional-alternate" link to the
landmark-relative certificate URL. The WFE handles that path by calling
RA.GetLandmarkRelativeForOrder(), which calls MTCB.LandmarkReady(). If no
landmark includes the certificate yet, the WFE responds with 202 Accepted and a
Retry-After header carrying MTCB's estimate. Otherwise the RA calls
MTCB.GetLandmarkRelative(), and the WFE serves the certificate.

For both certificates, if the client's Accept header includes
`application/pem-certificate-chain-with-properties`, the WFE puts the
CertificatePropertyList from MTCB ahead of the certificate.

## Known issues

Rate limit exemption for renewals is not implemented for MTCs (no write to the
fqdnSets table).

If the feature flag CAARechecksFailOrder is enabled, CAA rechecks are skipped for
MTCs.

The RA doesn't emit a "Certificate request - successful" audit log line for MTCs.
