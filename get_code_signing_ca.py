#!/usr/bin/python3
# © 2024-2026 Michal Trojnara
"""Update code_signing_ca.pem in the current directory from CCADB reports."""

import argparse
import base64
import binascii
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import io
from pathlib import Path
import re
import ssl
from subprocess import PIPE, Popen, TimeoutExpired
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from typing import NamedTuple
from unicodedata import category


CCADB = 'https://ccadb.my.salesforce-sites.com'
MICROSOFT_URL = CCADB + '/microsoft/IncludedCACertificateReportForMSFTCSV'
PEM_URL = CCADB + '/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade={}'
MICROSOFT_REPORT = 'Microsoft CCADB report'
OUTPUT = Path('code_signing_ca.pem')
SHA256_COLUMN = 'SHA-256 Fingerprint'
STATUS_COLUMN = 'Microsoft Status'
DATE_COLUMN = 'Valid From [GMT]'
SUBJECT_COLUMN = 'Subject'
PEM_COLUMN = 'X.509 Certificate (PEM)'
HTTP_TIMEOUT = 60  # Total seconds per download.
MAX_PEM_REPORT = 32 * 1024 * 1024
MAX_CTL = 2 * 1024 * 1024
MAX_DIAGNOSTICS = 64 * 1024
PEM_PATTERN = re.compile(
    r'-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE-----'
)

AUTHROOT_URL = ('http://ctldl.windowsupdate.com/msdownload/update/v3/static/'
                'trustedr/en/authrootstl.cab')
SIGNING_ROOT_URL = 'https://www.microsoft.com/pki/certs/MicRooCerAut_2010-06-23.crt'
# Microsoft Root Certificate Authority 2010 (Microsoft PKI repository).
SIGNING_ROOT_SHA256 = 'df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e'
CTL_SIGNING_EKU = b'1.3.6.1.4.1.311.10.3.9'
AUTHROOT_USAGE = bytes.fromhex('060a2b0601040182370a0309')
SHA1_ALGORITHM = bytes.fromhex('06052b0e03021a0500')
SHA256_PROPERTY = bytes.fromhex('2b0601040182370a0b62')  # CERT_SHA256_HASH_PROP_ID
# First AuthRoot version verified to contain the October/November 2026 removals.
MIN_SEQUENCE = 0x1401DD6E6C9F12DA4A
MAX_AGE = timedelta(days=60)
AUTHROOT_MARKER = b'# AuthRoot CTL:'


class BundleError(Exception):
    """The bundle could not be built from the given reports."""


def download(url):
    limit = {AUTHROOT_URL: 1024 * 1024, SIGNING_ROOT_URL: 64 * 1024,
             MICROSOFT_URL: 2 * 1024 * 1024}.get(url, MAX_PEM_REPORT)
    try:
        # Ignore curlrc and don't follow redirects from configured endpoints.
        response = command('curl', '--disable', '--silent', '--show-error', '--fail',
                           '--max-time', str(HTTP_TIMEOUT), '--max-filesize', str(limit),
                           '--write-out', '%{http_code}', '--url', url,
                           limit=limit + 3, timeout=HTTP_TIMEOUT)
    except CTLError as exc:
        raise BundleError(f'{url}: {exc}') from exc
    if response[-3:] != b'200':
        status = response[-3:].decode('ascii', 'replace')
        raise BundleError(f'{url}: unexpected HTTP status {status}')
    return response[:-3]


# Microsoft AuthRoot CTL verification and parsing.

class CTLError(Exception):
    """The AuthRoot update could not be authenticated or parsed."""


class AuthRoot(NamedTuple):
    sequence: int
    digest: str
    fingerprints: set

    def header(self):
        return AUTHROOT_MARKER + f' {self.sequence:X} {self.digest}\n'.encode('ascii')


def command(*args, limit=MAX_CTL, timeout=30):
    deadline = monotonic() + timeout
    try:
        with Popen(args, stdout=PIPE, stderr=PIPE) as process, ThreadPoolExecutor(2) as readers:
            try:
                streams = {
                    readers.submit(process.stdout.read, limit + 1): ('stdout', limit),
                    readers.submit(process.stderr.read, MAX_DIAGNOSTICS + 1): ('stderr', MAX_DIAGNOSTICS),
                }
                output = {}
                for future in as_completed(streams, timeout=max(0, deadline - monotonic())):
                    name, maximum = streams[future]
                    output[name] = future.result()
                    if len(output[name]) > maximum:
                        raise CTLError(f'{args[0]}: {name} exceeds {maximum} bytes')
                status = process.wait(timeout=max(0, deadline - monotonic()))
            finally:
                # Stop the child before waiting for the pipe readers on failure.
                if process.poll() is None:
                    process.kill()
        if status:
            detail = output['stderr'].decode('utf-8', 'replace').strip()
            raise CTLError(f'{args[0]}: {detail or f"exited with status {status}"}')
        return output['stdout']
    except (TimeoutError, TimeoutExpired) as exc:
        raise CTLError(f'{args[0]}: timed out after {timeout} seconds') from exc
    except OSError as exc:
        raise CTLError(f'{args[0]}: {exc}') from exc


def der_value(data, tag):
    if len(data) < 2 or data[0] != tag:
        raise CTLError('unexpected AuthRoot CTL ASN.1 field')
    length, start = data[1], 2
    if length >= 128:
        size = length & 127
        if not 1 <= size <= 4 or len(data) < 2 + size or data[2] == 0:
            raise CTLError('invalid AuthRoot CTL ASN.1 length')
        start += size
        length = int.from_bytes(data[2:start], 'big')
        if length < 128:
            raise CTLError('invalid AuthRoot CTL ASN.1 length')
    end = start + length
    if end > len(data):
        raise CTLError('truncated AuthRoot CTL ASN.1 field')
    return data[start:end], data[end:]


def parse_authroot(content, now):
    # OpenSSL returns the signed contents of the outer CTL SEQUENCE.
    usage, rest = der_value(content, 0x30)
    if usage != AUTHROOT_USAGE:
        raise CTLError('expected the Microsoft AuthRoot CTL usage')
    sequence, rest = der_value(rest, 0x02)
    if not sequence or sequence[0] & 128 or len(sequence) > 16:
        raise CTLError('invalid AuthRoot CTL sequence number')
    version = int.from_bytes(sequence, 'big')
    if version < MIN_SEQUENCE:
        raise CTLError('AuthRoot CTL predates the minimum accepted sequence')
    updated, rest = der_value(rest, 0x17)
    try:
        if len(updated) != 13 or not updated[:12].isdigit() or updated[-1:] != b'Z':
            raise ValueError
        prefix = b'19' if updated[:2] >= b'50' else b'20'
        published = datetime.strptime((prefix + updated).decode('ascii'), '%Y%m%d%H%M%SZ')
        published = published.replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise CTLError('invalid AuthRoot CTL publication time') from exc
    if now - published > MAX_AGE or published - now > timedelta(hours=24):
        raise CTLError(f'stale or future-dated AuthRoot CTL ({published.date()})')
    algorithm, rest = der_value(rest, 0x30)
    if algorithm != SHA1_ALGORITHM:
        raise CTLError('unexpected AuthRoot CTL identifier algorithm')
    entries, rest = der_value(rest, 0x30)
    if rest:
        _, rest = der_value(rest, 0xA0)  # CTL extensions
        if rest:
            raise CTLError('unexpected AuthRoot CTL trailing data')
    fingerprints = set()
    while entries:
        entry, entries = der_value(entries, 0x30)
        identifier, entry = der_value(entry, 0x04)
        attributes, tail = der_value(entry, 0x31)
        if len(identifier) != 20 or tail:
            raise CTLError('invalid AuthRoot CTL entry')
        fingerprint = None
        while attributes:
            attribute, attributes = der_value(attributes, 0x30)
            oid, values = der_value(attribute, 0x06)
            if oid != SHA256_PROPERTY:
                continue
            values, tail = der_value(values, 0x31)
            value, extra = der_value(values, 0x04)
            if tail or extra or len(value) != 32 or fingerprint is not None:
                raise CTLError('invalid AuthRoot CTL SHA-256 property')
            fingerprint = value.hex().upper()
        if fingerprint is None:
            raise CTLError('AuthRoot CTL entry missing its SHA-256 fingerprint')
        fingerprints.add(fingerprint)
    if not fingerprints:
        raise CTLError('empty AuthRoot CTL')
    return AuthRoot(version, sha256(content).hexdigest(), fingerprints)


def load_authroot():
    root = download(SIGNING_ROOT_URL)
    if sha256(root).hexdigest() != SIGNING_ROOT_SHA256:
        raise CTLError('unexpected Microsoft CTL signing root fingerprint')
    with TemporaryDirectory() as workdir:
        directory = Path(workdir)
        cab = directory / 'authrootstl.cab'
        cab.write_bytes(download(AUTHROOT_URL))
        ctl = directory / 'authroot.stl'
        ctl.write_bytes(command('cabextract', '--single', '-p', '-F', ctl.name, str(cab)))
        cafile = directory / 'microsoft.pem'
        cafile.write_text(ssl.DER_cert_to_PEM_cert(root), encoding='ascii')
        signer = directory / 'signer.pem'
        # AuthRoot uses legacy PKCS#7 SEQUENCE content, not CMS OCTET STRING content.
        content = command('openssl', 'smime', '-verify', '-binary', '-inform', 'DER',
                          '-in', str(ctl), '-no-CAfile', '-no-CApath', '-no-CAstore',
                          '-CAfile', str(cafile), '-purpose', 'any', '-signer', str(signer))
        if signer.read_bytes().count(b'-----BEGIN CERTIFICATE-----') != 1:
            raise CTLError('expected one Microsoft CTL signer')
        eku = command('openssl', 'x509', '-in', str(signer), '-noout', '-ext', 'extendedKeyUsage')
        if eku.strip().split(b'\n')[-1].strip() != CTL_SIGNING_EKU:
            raise CTLError('Microsoft signer is not authorized to sign a CTL')
    return parse_authroot(content, datetime.now(timezone.utc))


def check_previous(path, authroot):
    try:
        with path.open('rb') as bundle:
            header = bundle.readline(160)
    except FileNotFoundError:
        return
    if not header.startswith(AUTHROOT_MARKER):
        return  # existing bundles before CTL support
    match = re.fullmatch(rb' ([1-9A-F][0-9A-F]{0,31}) ([0-9a-f]{64})\n',
                         header[len(AUTHROOT_MARKER):])
    if not match:
        raise CTLError('invalid AuthRoot CTL header in the existing bundle')
    sequence = int(match[1], 16)
    digest = match[2]
    if sequence > authroot.sequence or (sequence == authroot.sequence
                                       and digest != authroot.digest.encode('ascii')):
        raise CTLError('AuthRoot CTL rollback or conflicting sequence')


def csv_rows(data, label, required):
    with io.TextIOWrapper(io.BytesIO(data), encoding='utf-8-sig', newline='') as stream:
        rows = csv.DictReader(stream, strict=True)
        try:
            fields = rows.fieldnames or []
            if not set(required).issubset(fields) or len(fields) != len(set(fields)):
                raise BundleError(f'{label}: unexpected CSV header: {fields!r}')
            for row in rows:
                if None in row or None in row.values():
                    raise BundleError(f'{label}:{rows.line_num}: wrong number of CSV fields')
                yield rows.line_num, row
        except (csv.Error, UnicodeError) as exc:
            raise BundleError(f'{label}: {exc}') from exc


def selected_roots(data):
    wanted = {}
    fields = (STATUS_COLUMN, SHA256_COLUMN, DATE_COLUMN, SUBJECT_COLUMN)
    for line, row in csv_rows(data, MICROSOFT_REPORT, fields):
        status = row[STATUS_COLUMN].strip()
        if status == 'Disabled':
            continue
        if status not in ('Included', 'NotBefore'):
            raise BundleError(f'{MICROSOFT_REPORT}:{line}: unknown Microsoft status {status!r}')
        fingerprint = row[SHA256_COLUMN].strip().upper()
        year = row[DATE_COLUMN].split(maxsplit=1)
        if not re.fullmatch(r'[0-9A-F]{64}', fingerprint):
            raise BundleError(f'{MICROSOFT_REPORT}:{line}: invalid SHA-256 fingerprint')
        if not year or not re.fullmatch(r'[0-9]{4}', year[0]):
            raise BundleError(f'{MICROSOFT_REPORT}:{line}: invalid {DATE_COLUMN}')
        decade = int(year[0]) // 10 * 10
        root = (decade, row[SUBJECT_COLUMN])
        if wanted.setdefault(fingerprint, root) != root:
            raise BundleError(f'{MICROSOFT_REPORT}:{line}: conflicting entries for {fingerprint}')
    if not wanted:
        raise BundleError(f'{MICROSOFT_REPORT}: no selected roots')
    return wanted


def escape_subject(subject):
    # Keep printable Unicode, but prevent line breaks and invisible control characters.
    return ''.join(char.encode('unicode_escape').decode('ascii')
                   if category(char) in ('Cc', 'Cf', 'Zl', 'Zp') else char
                   for char in subject)


def build_bundle(wanted, pem_reports):
    certificates = {}
    # Use OpenSSL to parse X.509, without using this private store for network requests.
    parser = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for name, data in pem_reports.items():
        for line, row in csv_rows(data, name, (SHA256_COLUMN, PEM_COLUMN)):
            fingerprint = row[SHA256_COLUMN].strip().upper()
            if fingerprint not in wanted:
                continue
            label = f'{name}:{line}: {fingerprint}'
            match = PEM_PATTERN.fullmatch(row[PEM_COLUMN].strip())
            if not match:
                raise BundleError(f'{label}: expected exactly one PEM certificate')
            try:
                der = base64.b64decode(''.join(match[1].splitlines()), validate=True)
            except binascii.Error as exc:
                raise BundleError(f'{label}: invalid PEM encoding') from exc
            if sha256(der).hexdigest().upper() != fingerprint:
                raise BundleError(f'{label}: certificate SHA-256 mismatch')
            if fingerprint in certificates:
                continue
            pem = ssl.DER_cert_to_PEM_cert(der)
            try:
                parser.load_verify_locations(cadata=pem)
            except ssl.SSLError as exc:
                raise BundleError(f'{label}: invalid X.509 certificate: {exc}') from exc
            _, subject = wanted[fingerprint]
            certificates[fingerprint] = f'# Subject: {escape_subject(subject)}\n{pem}'
    missing = wanted.keys() - certificates.keys()
    if missing:
        raise BundleError(f'{len(missing)} selected certificate(s) missing from CCADB PEM reports:\n'
                          + '\n'.join(sorted(missing)))
    return ''.join(certificates[key] for key in sorted(certificates)).encode('utf-8')


def download_pem_reports(decades):
    urls = [PEM_URL.format(decade) for decade in sorted(set(decades))]
    with ThreadPoolExecutor(max_workers=4) as executor:
        return dict(zip(urls, executor.map(download, urls)))


def replace_bundle(path, bundle):
    with TemporaryDirectory(dir=path.parent) as workdir:
        staged = Path(workdir) / 'bundle.pem'
        staged.write_bytes(bundle)
        try:
            mode = path.stat().st_mode
        except FileNotFoundError:
            pass  # For a new file, use the normal permissions from the umask.
        else:
            staged.chmod(mode & 0o777)
        staged.replace(path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)

    try:
        authroot = load_authroot()
        candidates = selected_roots(download(MICROSOFT_URL))
        wanted = {key: candidates[key] for key in candidates.keys() & authroot.fingerprints}
        if not wanted:
            raise BundleError('CCADB report and Microsoft AuthRoot CTL have no roots in common')
        reports = download_pem_reports(decade for decade, _ in wanted.values())
        bundle = authroot.header() + build_bundle(wanted, reports)
        check_previous(OUTPUT, authroot)
        replace_bundle(OUTPUT, bundle)
    except (BundleError, CTLError, OSError) as exc:
        print(f'{parser.prog}: {exc}', file=sys.stderr)
        return 1
    print(f'Wrote {len(wanted)} certificates to {OUTPUT}', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
