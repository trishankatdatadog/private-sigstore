#!/usr/bin/env python3

import argparse
import binascii
from datetime import datetime, timedelta, timezone
import hashlib
import os
import shutil
from typing import TypeAlias
from urllib.parse import urljoin


from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes

import requests

from securesystemslib.signer import VaultSigner  # type: ignore

from sigstore_protobuf_specs.dev.sigstore.common.v1 import (
    HashAlgorithm,
    LogId,
    PublicKey,
    PublicKeyDetails,
    TimeRange,
    X509Certificate,
    X509CertificateChain,
)
from sigstore_protobuf_specs.dev.sigstore.trustroot.v1 import (
    CertificateAuthority,
    TransparencyLogInstance,
    TrustedRoot,
)

from tuf.api.metadata import (
    Metadata,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer


# Global functions.
def _in(days: float) -> datetime:
    """Adds 'days' to now and returns datetime object w/o microseconds."""
    return datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=days)


# Global constants.
A_WEEK: int = 7  # days
A_YEAR: int = 365  # days
BUILD_HORIZON: int = 28  # days
PRETTY = JSONSerializer(compact=False)

# Where metadata and targets live.
METADATA_DIR: str = "metadata"
TARGETS_DIR: str = "targets"
TRUSTED_ROOT_JSON = "trusted_root.json"

# Role names.
ROOT = "root"
TIMESTAMP = "timestamp"
SNAPSHOT = "snapshot"
TARGETS = "targets"

# Types.
MetadataDict: TypeAlias = dict[str, Metadata]
SignersDict: TypeAlias = dict[str, tuple[VaultSigner, ...]]


def init() -> tuple[MetadataDict, SignersDict]:
    metadata: MetadataDict = {
        ROOT: Metadata(Root(expires=_in(A_YEAR))),
        TIMESTAMP: Metadata(Timestamp(expires=_in(A_WEEK))),
        SNAPSHOT: Metadata(Snapshot(expires=_in(A_WEEK))),
        TARGETS: Metadata(Targets(expires=_in(BUILD_HORIZON))),
    }

    online_key_uri, online_key_pub = VaultSigner.import_("online-key")
    online_key_pub.unrecognized_fields = {
        "x-uri": online_key_uri,  # Associate the key with its Vault Transit URI.
    }
    online_signers: tuple[VaultSigner, ...] = (
        VaultSigner.from_priv_key_uri(online_key_uri, online_key_pub),
    )

    # FIXME: Replace Vault with simpler KMS, and use n>=2 keys.
    offline_key_uri, offline_key_pub = VaultSigner.import_("offline-key")
    offline_key_pub.unrecognized_fields = {
        "x-uri": online_key_uri,  # Associate the key with its Vault Transit URI.
    }
    offline_signers: tuple[VaultSigner, ...] = (
        VaultSigner.from_priv_key_uri(offline_key_uri, offline_key_pub),
    )

    signers: SignersDict = {
        ROOT: offline_signers,
        TIMESTAMP: online_signers,
        SNAPSHOT: online_signers,
        TARGETS: offline_signers,
    }

    return metadata, signers


# Written by Copilot.
def fetch_and_parse_pem_bundle(url: str) -> list[x509.Certificate]:
    response = requests.get(url)
    response.raise_for_status()  # Ensure we notice bad responses
    return x509.load_pem_x509_certificates(response.content)


def get_fulcio_root(fulcio_url: str) -> CertificateAuthority:
    path = urljoin(fulcio_url, "/api/v1/rootCert")
    pem_certificates = fetch_and_parse_pem_bundle(path)

    cert_chain = X509CertificateChain(
        certificates=[
            X509Certificate(raw_bytes=pem_cert.public_bytes(Encoding.DER))
            for pem_cert in pem_certificates
        ]
    )
    # TODO: Add subject and valid_for.
    return CertificateAuthority(uri=fulcio_url, cert_chain=cert_chain)


# Written by Copilot.
def read_pem_public_key(file_path: str) -> PublicKeyTypes:
    file_path = os.path.expanduser(file_path)
    with open(file_path, "rb") as pem_file:
        pem_data = pem_file.read()
        public_key = load_pem_public_key(pem_data, backend=default_backend())
    return public_key


def get_pkix(pubkey: PublicKeyTypes) -> bytes:
    return pubkey.public_bytes(
        encoding=Encoding.DER,
        format=PublicFormat.SubjectPublicKeyInfo,
    )


def get_ct_log(fulcio_ctlog_pubkey: str) -> TransparencyLogInstance:
    pubkey_pem = read_pem_public_key(fulcio_ctlog_pubkey)
    pubkey_bytes = get_pkix(pubkey_pem)
    log_id = LogId(hashlib.sha256(pubkey_bytes).digest())
    print(f"Log ID: {binascii.hexlify(log_id.key_id).decode('utf-8')}")

    # FIXME: Get the public key details from the public key itself.
    public_key = PublicKey(
        raw_bytes=pubkey_bytes,
        key_details=PublicKeyDetails.PKIX_ECDSA_P256_SHA_256,
        valid_for=TimeRange(start=_in(-1), end=_in(A_YEAR)),
    )
    return TransparencyLogInstance(
        hash_algorithm=HashAlgorithm.SHA2_256, public_key=public_key, log_id=log_id
    )


def get_tsa(tsa_url: str) -> CertificateAuthority:
    path = urljoin(tsa_url, "/api/v1/timestamp/certchain")
    pem_certificates = fetch_and_parse_pem_bundle(path)
    assert len(pem_certificates) == 3, (
        f"Expected 3 certificates, got {len(pem_certificates)}"
    )

    cert_chain = X509CertificateChain(
        certificates=[
            X509Certificate(raw_bytes=pem_cert.public_bytes(Encoding.DER))
            for pem_cert in pem_certificates
        ]
    )
    return CertificateAuthority(uri=tsa_url, cert_chain=cert_chain)


# Written by Copilot.
def parse_args():
    parser = argparse.ArgumentParser(description="Initialize TUF metadata and targets.")
    parser.add_argument(
        "--fulcio-ctlog-pubkey",
        type=str,
        help="Path to the Fulcio CT log public key PEM file.",
    )
    parser.add_argument(
        "--fulcio-url",
        type=str,
        default="http://localhost:5555",
        help="Base URL of the Fulcio instance.",
    )
    parser.add_argument(
        "--tsa-url",
        type=str,
        default="https://timestamp.githubapp.com",
        help="Base URL of the TSA instance.",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    metadata, signers = init()

    # The top-level roles' keys in the root role.
    for role in (ROOT, TIMESTAMP, SNAPSHOT, TARGETS):
        for signer in signers[role]:
            metadata[ROOT].signed.add_key(signer.public_key, role)

    # Set each of the root and targets roles' threshold to 2.
    for role in (ROOT, TARGETS):
        metadata[ROOT].signed.roles[role].threshold = 2

    fulcio = get_fulcio_root(args.fulcio_url)
    ctlog = get_ct_log(args.fulcio_ctlog_pubkey)
    tsa = get_tsa(args.tsa_url)
    trusted_root = TrustedRoot(
        media_type="application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        certificate_authorities=[fulcio],
        ctlogs=[ctlog],
        timestamp_authorities=[tsa],
    )
    with open(os.path.join(METADATA_DIR, TARGETS_DIR, TRUSTED_ROOT_JSON), "w") as f:
        f.write(trusted_root.to_json(indent=2))
        print(f"Wrote {f.name}")

    # Add trusted root to targets.
    for filename in (TRUSTED_ROOT_JSON,):
        unhashed_path = os.path.join(METADATA_DIR, TARGETS_DIR, filename)
        target_file_info = TargetFile.from_file(filename, unhashed_path)

        for hash in target_file_info.hashes.values():
            hashed_path = os.path.join(METADATA_DIR, TARGETS_DIR, f"{hash}.{filename}")
            shutil.copyfile(unhashed_path, hashed_path)
            print(f"Copied {unhashed_path} to {hashed_path}")

        metadata[TARGETS].signed.targets[filename] = target_file_info
        print(f"Added {filename} to {TARGETS}")

    # Sign and write the top-level metadata.
    for role in (ROOT, TARGETS, SNAPSHOT, TIMESTAMP):
        for signer in signers[role]:
            metadata[role].sign(signer, append=True)
            # Annotate each signature with the URI of the Vault Transit key used to produce it.
            metadata[role].signatures[
                signer.public_key.keyid
            ].unrecognized_fields = signer.public_key.unrecognized_fields

            # Write a consistent snapshot of metadata to disk.
            unversioned_filename = f"{metadata[role].signed.type}.json"
            versioned_filename = (
                f"{metadata[role].signed.version}.{unversioned_filename}"
            )
            for filename in (unversioned_filename, versioned_filename):
                path = os.path.join(METADATA_DIR, filename)
                metadata[role].to_file(path, serializer=PRETTY)
                print(f"Wrote {path}")


if __name__ == "__main__":
    main()
