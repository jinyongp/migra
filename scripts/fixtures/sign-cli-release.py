# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==51.0.0"]
# ///

"""Synthetic signing authority for an isolated CLI integration fixture."""

import argparse
from pathlib import Path
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
import platform as system_platform
import re
import tarfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def b64(data):
    return b64encode(data).decode()


def digest(data):
    return 'sha256:' + sha256(data).hexdigest()


def blob(data):
    return {'digest': digest(data), 'byte_length': str(len(data))}


def ref(kind, letter):
    return {'kind': 'migra.' + kind, 'format_revision': 1, 'digest': 'sha256:' + letter * 64, 'byte_length': '13'}


def signer():
    return ec.generate_private_key(ec.SECP256R1())


def sign(key, data):
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def spki(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def der(tag, data):
    n = len(data)
    size = bytes([n]) if n < 128 else bytes([0x81, n])
    return bytes([tag]) + size + data


def key_usage(ca):
    return x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False)


def date(year, month=1, day=1):
    return datetime(year, month, day, tzinfo=timezone.utc)


def cert_base(issuer, subject, key, serial):
    return x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key()).serial_number(serial).not_valid_before(date(2025)).not_valid_after(date(2035))


arguments = argparse.ArgumentParser(description="Issue disposable release evidence for a built CLI")
arguments.add_argument("executable", type=Path)
arguments.add_argument("profiles", type=Path)
arguments.add_argument("--version", default="1.2.3")
arguments.add_argument("--repository", default="https://repo.example.invalid/migra")
arguments.add_argument("--source", default="a" * 40)
arguments.add_argument("--installer", type=Path)
arguments.add_argument("--bundle-dir", type=Path)
arguments.add_argument("--state-dir", type=Path)
args = arguments.parse_args()
if not re.fullmatch(r"[0-9a-f]{40}", args.source):
    arguments.error("--source must be a full Git commit")
if any((args.installer, args.bundle_dir, args.state_dir)) and not all((args.installer, args.bundle_dir, args.state_dir)):
    arguments.error("--installer, --bundle-dir and --state-dir must be provided together")

version = args.version
ca, leaf, ct, log = (signer() for _ in range(4))
root_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Migra test'), x509.NameAttribute(NameOID.COMMON_NAME, 'Offline release fixture')])
root = cert_base(root_name, root_name, ca, 1).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).add_extension(key_usage(True), critical=True).sign(ca, hashes.SHA256())
repository = args.repository
workflow = '.github/workflows/release.toml-fixture.yml'
git_ref = f'refs/tags/v{version}'
workflow_uri = f'{repository}/{workflow}@{git_ref}'
issuer = 'https://issuer.example.invalid'
commit = args.source
workflow_commit = 'b' * 40
when = int(date(2025, 6, 2).timestamp())
source = dict(repository=repository, commit=commit, tag=f'v{version}', workflow_repository=repository, workflow_path=workflow, workflow_commit=workflow_commit)
leaf_builder = cert_base(root_name, x509.Name([]), leaf, 2).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).add_extension(key_usage(False), critical=True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=True).add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(workflow_uri)]), critical=True)
for suffix, claim in {8: issuer, 9: workflow_uri, 10: workflow_commit, 12: repository, 13: commit, 14: git_ref}.items():
    leaf_builder = leaf_builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(f'1.3.6.1.4.1.57264.1.{suffix}'), der(12, claim.encode())), critical=False)
precert = leaf_builder.sign(ca, hashes.SHA256()).tbs_certificate_bytes
stamp = (when * 1000).to_bytes(8, 'big')
sct_digest = b'\0\0' + stamp + b'\0\1' + sha256(spki(ca)).digest() + len(precert).to_bytes(3, 'big') + precert + b'\0\0'
sct_signature = sign(ct, sct_digest)
sct = b'\0' + sha256(spki(ct)).digest() + stamp + b'\0\0\4\3' + len(sct_signature).to_bytes(2, 'big') + sct_signature
sct_entry = len(sct).to_bytes(2, 'big') + sct
leaf_cert = leaf_builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier('1.3.6.1.4.1.11129.2.4.2'), der(4, len(sct_entry).to_bytes(2, 'big') + sct_entry)), critical=False).sign(ca, hashes.SHA256())
cert_der = b64(leaf_cert.public_bytes(serialization.Encoding.DER))
cert_pem = b64(leaf_cert.public_bytes(serialization.Encoding.PEM))


def log_trust(key, host):
    pk = spki(key)
    return dict(baseUrl='https://' + host, hashAlgorithm='SHA2_256', publicKey=dict(rawBytes=b64(pk), keyDetails='PKIX_ECDSA_P256_SHA_256', validFor={'start': '2025-01-01T00:00:00Z'}), logId={'keyId': b64(sha256(pk).digest())})


trusted_root = dict(mediaType='application/vnd.dev.sigstore.trustedroot.v0.1+json', tlogs=[log_trust(log, 'log.example.invalid')], ctlogs=[log_trust(ct, 'ct.example.invalid')], timestampAuthorities=[], certificateAuthorities=[dict(subject={'organization': 'Migra test', 'commonName': 'Offline release fixture'}, uri='https://ca.example.invalid', certChain={'certificates': [{'rawBytes': b64(root.public_bytes(serialization.Encoding.DER))}]}, validFor={'start': '2025-01-01T00:00:00Z'})])
platform = {'x86_64': 'x86_64-unknown-linux-gnu', 'aarch64': 'aarch64-unknown-linux-gnu'}[system_platform.machine()]
archive, installer, sbom = b'fixture archive', b'fixture installer', b'{"sbom":"migra fixture"}'


def asset(role, data):
    return dict(id='fixture-' + role, role=role, filename=role + '.fixture', blob=blob(data), locations=['https://release.example.invalid/' + role])


member_paths = [
    ("migra", "executable"),
    ("schema.json", "schema"),
    ("completion.sh", "completion"),
    ("LICENSE", "license"),
]
member_bytes = {path: args.executable.read_bytes() if role == "executable" else path.encode() for path, role in member_paths}
if args.installer:
    installer = args.installer.read_bytes()
    stream = BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as package:
        for path, role in member_paths:
            member = tarfile.TarInfo(path)
            member.size = len(member_bytes[path])
            member.mode = 0o700 if role == "executable" else 0o600
            package.addfile(member, BytesIO(member_bytes[path]))
    archive = stream.getvalue()

members = [
    dict(
        path=path,
        role=role,
        blob=blob(member_bytes[path]),
        executable=role == "executable",
    )
    for path, role in member_paths
]
manifest = dict(
    kind="migra.release",
    format_revision=1,
    id=f"fixture-{version}",
    product="migra",
    version=version,
    source=source,
    published_at="2025-06-01T00:00:00Z",
    profiles=json.loads(args.profiles.read_text(encoding="utf-8")),
    platforms=[
        dict(
            target=platform,
            archive=asset("archive", archive),
            members=members,
            executable_member="migra",
            installer=asset("installer", installer),
            sbom=asset("sbom", sbom),
            provenance=ref("provenance", "3"),
            native_conformance=ref("native_result", "4"),
            prerequisites=[],
        )
    ],
    shared_assets=[],
    bootstrap=[],
    support_policy=ref("support", "5"),
    build_evidence=[ref("build", "6")],
)
manifest_bytes = encode(manifest)
payload_type = 'application/vnd.in-toto+json'
parameters = {'workflow': workflow, 'ref': git_ref}
build = dict(builder='https://builder.example.invalid', build_type='https://builder.example.invalid/fixture/v1', external_parameters=parameters)
statement = encode(dict(_type='https://in-toto.io/Statement/v1', subject=[dict(name='release.json', digest={'sha256': sha256(manifest_bytes).hexdigest()})], predicateType='https://slsa.dev/provenance/v1', predicate=dict(buildDefinition=dict(buildType=build['build_type'], externalParameters=parameters, resolvedDependencies=[dict(uri='git+' + repository + '@' + git_ref, digest={'gitCommit': commit})]), runDetails={'builder': {'id': build['builder']}})))
pae = b'DSSEv1 %d %s %d ' % (len(payload_type), payload_type.encode(), len(statement)) + statement
msg_signature, dsse_signature = (b64(sign(leaf, data)) for data in (manifest_bytes, pae))
envelope = dict(payload=b64(statement), payloadType=payload_type, signatures=[dict(sig=dsse_signature, keyid='')])
record = dict(data={'hash': {'algorithm': 'sha256', 'value': sha256(manifest_bytes).hexdigest()}}, signature=dict(content=msg_signature, publicKey={'content': cert_pem}))
dsse_record = dict(envelopeHash={'algorithm': 'sha256', 'value': sha256(encode(envelope)).hexdigest()}, payloadHash={'algorithm': 'sha256', 'value': sha256(statement).hexdigest()}, signatures=[dict(signature=dsse_signature, verifier=cert_pem)])
kinds = ['hashedrekord', 'dsse']
bodies = [encode(dict(apiVersion='0.0.1', kind=kind, spec=spec)) for kind, spec in zip(kinds, [record, dsse_record])]
leaves = [sha256(b'\0' + body).digest() for body in bodies]
tree_root = b64(sha256(b'\1' + b''.join(leaves)).digest())
checkpoint_body = f'log.example.invalid - 1\n2\n{tree_root}\n'
log_id = sha256(spki(log)).digest()
checkpoint = checkpoint_body + '\n— fixture-log ' + b64(log_id[:4] + sign(log, checkpoint_body.encode())) + '\n'


def bundle(index, content):
    payload = dict(body=b64(bodies[index]), integratedTime=when, logID=log_id.hex(), logIndex=index)
    entry = dict(logIndex=str(index), logId={'keyId': b64(log_id)}, kindVersion={'kind': kinds[index], 'version': '0.0.1'}, integratedTime=str(when), inclusionPromise={'signedEntryTimestamp': b64(sign(log, encode(payload)))}, inclusionProof=dict(logIndex=str(index), rootHash=tree_root, treeSize='2', hashes=[b64(leaves[1-index])], checkpoint={'envelope': checkpoint}), canonicalizedBody=payload['body'])
    return dict(mediaType='application/vnd.dev.sigstore.bundle.v0.3+json', verificationMaterial=dict(certificate={'rawBytes': cert_der}, tlogEntries=[entry]), **content)


signature = bundle(0, {'messageSignature': {'messageDigest': {'algorithm': 'SHA2_256', 'digest': b64(sha256(manifest_bytes).digest())}, 'signature': msg_signature}})
provenance_bundle = bundle(1, {'dsseEnvelope': envelope})

if not args.installer:
    print(json.dumps(dict(manifest=manifest, trusted_root=trusted_root, signature=signature, provenance_bundle=provenance_bundle, statement=statement.decode(), assets=[archive.decode(), installer.decode(), sbom.decode()], issuer=issuer, signer=workflow_uri, build=build), indent=2, ensure_ascii=False))
else:
    def private_file(path, data):
        path.write_bytes(data)
        path.chmod(0o600)

    def canonical_reference(kind, domain, content):
        return dict(kind=kind, format_revision=1, digest=digest(domain.encode() + b'\0' + content), byte_length=str(len(content)))

    profile = dict(id="migra.sigstore.offline", revision=1, digest=digest(b"migra.sigstore.offline/1: sigstore-verify 0.18.0, Fulcio CI claims, SCT, Rekor, SLSA build provenance, offline revocation"))
    manifest_ref = canonical_reference("migra.release", "migra/release/1/jcs-rfc8785-v1", manifest_bytes)
    root = encode(trusted_root)
    clock = "2025-06-03T00:00:00Z"
    revocation = encode(dict(kind="migra.revocation", format_revision=1, as_of=clock, revoked=[]))
    trust = args.state_dir / "release-trust"
    trust_version = trust / version
    for path in (args.state_dir, trust, trust_version, args.bundle_dir):
        path.mkdir(mode=0o700, exist_ok=True)
    private_file(trust / f"{sha256(root).hexdigest()}.json", root)
    private_file(trust_version / "revocation.json", revocation)
    policy = dict(
        trust=dict(policy_id="test-policy", revision="trusted-fixture", digest=digest(b"fixture policy"),
                   allowed_signers=[dict(subject=workflow_uri, issuer=issuer)],
                   allowed_sources=[dict(repository=repository, workflow_path=workflow, workflow_ref=dict(type="exact", ref=git_ref, commit=workflow_commit))],
                   roots=[blob(root)], accepted_verifier=profile,
                   revocation=dict(type="offline_snapshot", as_of=clock, evidence=canonical_reference("migra.revocation", "migra/revocation/1/jcs-rfc8785-v1", revocation))),
        target=platform, support_policy=manifest["support_policy"], native_results=[manifest["platforms"][0]["native_conformance"]],
        installer_digest=digest(installer), **build,
    )
    private_file(trust_version / "policy.json", encode(policy))
    assets = []
    for index, data in enumerate((archive, installer, sbom, encode(signature), statement, encode(provenance_bundle))):
        name = f"asset-{index}"
        private_file(args.bundle_dir / name, data)
        assets.append(dict(path=name, role="other_evidence", blob=blob(data)))
    descriptor = dict(kind="migra.install_bundle", format_revision=1, targets=[platform], assets=assets,
                      verifier_profile=profile, minimum_installer=version, release_manifest=manifest,
                      release_evidence=dict(manifest_ref=manifest_ref,
                                            signatures=[dict(subject=manifest_ref["digest"], sigstore_bundle=assets[3]["blob"])],
                                            provenance=[dict(subject=manifest_ref["digest"], statement=assets[4]["blob"], signature_bundle=assets[5]["blob"])],
                                            native_results=[dict(target=platform, evidence=manifest["platforms"][0]["native_conformance"])]))
    private_file(args.bundle_dir / "bundle.json", encode(descriptor))
