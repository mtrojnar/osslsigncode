#!/usr/bin/python3
"""Check attach-signature on a PE file: exit status, messages and output file.

Usage: check_attach.py SCENARIO OSSLSIGNCODE FILES_DIR CERTS_DIR

Scenarios:
  sha384_skip_verify  attach a SHA-384 signature without page hashes with
                      -skip-verify and without -h: the digest algorithm comes
                      from the signature, and the output file is not read back
  mismatch            attach the signature of a PE file to another PE file,
                      with and without -skip-verify: no output file is kept
  nosigner            attach unsigned data with -skip-verify: the readback is not
                      skipped and rejects the file, which is removed
  size_limit          attach a signature that takes the output file over 4 GB
                      (needs large_wrap.exe from make_large_pe.py): the file is
                      rejected, with and without -skip-verify
  write_failure       make the write of the output file fail after the PE file
                      is copied: no output file is kept (POSIX only)
"""

import os
import subprocess
import sys
import tempfile

SKIP = 77  # ctest SKIP_RETURN_CODE
VERIFIED = "Number of verified signatures"
SIGNING_TIME = "1556668800"  # May  1 00:00:00 2019 GMT
VERIFY_TIME = "1567296000"  # Sep  1 00:00:00 2019 GMT


class Tool:
    """Run osslsigncode in a work directory."""

    def __init__(self, exe, files, certs, work):
        self.exe, self.files, self.certs, self.work = exe, files, certs, work

    def run(self, *args, preexec_fn=None):
        """Return the exit status and the output."""
        proc = subprocess.run([self.exe, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, preexec_fn=preexec_fn, check=False)
        return proc.returncode, proc.stdout

    def path(self, name):
        """Return the path of a file in the work directory."""
        return os.path.join(self.work, name)

    def signature(self, pe_file, digest, name, description=""):
        """Create a signature of a PE file, without page hashes."""
        data = self.path(name + "_data.der")
        signed = self.path(name + ".der")
        opus = ["-n", description] if description else []
        status, out = self.run("extract-data", "-h", digest, "-in", pe_file, "-out", data)
        expect(status == 0, "extract-data failed", out)
        status, out = self.run("sign", "-pkcs12", os.path.join(self.certs, "cert.p12"),
                               "-readpass", os.path.join(self.certs, "password.txt"),
                               "-time", SIGNING_TIME, "-h", digest, *opus, "-in", data, "-out", signed)
        expect(status == 0, "sign failed", out)
        return signed


def expect(condition, message, output=""):
    """Exit with an error unless the condition holds."""
    if not condition:
        print("FAILED: " + message + "\n" + output, file=sys.stderr)
        sys.exit(1)


def sha384_skip_verify(tool):
    """The digest algorithm is taken from the signature, not from -h."""
    unsigned = os.path.join(tool.files, "unsigned.exe")
    signature = tool.signature(unsigned, "sha384", "sha384")
    attached = tool.path("attached.exe")
    status, out = tool.run("attach-signature", "-skip-verify", "-sigin", signature,
                           "-in", unsigned, "-out", attached)
    expect(status == 0, "attach-signature -skip-verify failed", out)
    expect("Signature successfully attached" in out, "no success message", out)
    expect(VERIFIED not in out, "the output file was read back", out)
    status, out = tool.run("verify", "-time", VERIFY_TIME,
                           "-CAfile", os.path.join(tool.certs, "CACert.pem"),
                           "-CRLfile", os.path.join(tool.certs, "CACertCRL.pem"), "-in", attached)
    expect(status == 0, "the attached file does not verify", out)


def mismatch(tool):
    """A signature of another file is rejected before the output file is written."""
    with open(os.path.join(tool.files, "unsigned.exe"), "rb") as file:
        data = bytearray(file.read())
    data[-1] ^= 0xFF
    other = tool.path("other.exe")
    with open(other, "wb") as file:
        file.write(data)
    signature = tool.signature(os.path.join(tool.files, "unsigned.exe"), "sha256", "sha256")
    for options in ([], ["-skip-verify"]):
        attached = tool.path("attached" + "".join(options) + ".exe")
        status, out = tool.run("attach-signature", *options, "-sigin", signature,
                               "-in", other, "-out", attached)
        expect(status == 1, "exit status {} instead of 1 with {}".format(status, options), out)
        expect("Signature mismatch" in out, "no mismatch message with {}".format(options), out)
        expect(not os.path.exists(attached), "output file left with {}".format(options), out)


def write_failure(tool):
    """A failed write is reported and the incomplete output file is removed."""
    # pylint: disable=import-outside-toplevel
    try:
        import resource
        import signal
    except ImportError:
        print("SKIP: no resource limits on this platform")
        sys.exit(SKIP)
    unsigned = os.path.join(tool.files, "unsigned.exe")
    signature = tool.signature(unsigned, "sha256", "sha256")
    limit = os.path.getsize(unsigned)

    def limit_file_size():
        # write() fails with EFBIG instead of the process being killed
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    for options in ([], ["-skip-verify"]):
        attached = tool.path("attached" + "".join(options) + ".exe")
        status, out = tool.run("attach-signature", *options, "-sigin", signature,
                               "-in", unsigned, "-out", attached, preexec_fn=limit_file_size)
        expect(status > 0, "exit status {} with {}".format(status, options), out)
        expect("Failed" in out and "Succeeded" not in out, "no failure reported with {}".format(options), out)
        expect(not os.path.exists(attached), "output file left with {}".format(options), out)


def nosigner(tool):
    """Without a signer, the output file is read back and rejected."""
    unsigned = os.path.join(tool.files, "unsigned.exe")
    data = tool.path("data.der")
    status, out = tool.run("extract-data", "-h", "sha256", "-in", unsigned, "-out", data)
    expect(status == 0, "extract-data failed", out)
    attached = tool.path("attached.exe")
    status, out = tool.run("attach-signature", "-skip-verify", "-sigin", data, "-in", unsigned, "-out", attached)
    expect(status > 0, "exit status {}".format(status), out)
    expect("Failed to create signature list" in out, "no signature list error", out)
    expect(not os.path.exists(attached), "output file left", out)


def size_limit(tool):
    """The output file must not exceed 4 GB, as the PE Certificate Table offset is 32 bits."""
    large = os.path.join(tool.files, "large_wrap.exe")
    # a signature larger than the space left in the file, which is about 3 KB
    signature = tool.signature(large, "sha256", "sha256", description="A" * 4096)
    for options in ([], ["-skip-verify"]):
        attached = tool.path("attached" + "".join(options) + ".exe")
        status, out = tool.run("attach-signature", *options, "-sigin", signature,
                               "-in", large, "-out", attached)
        expect(status > 0, "exit status {} with {}".format(status, options), out)
        expect("larger than 4 GB" in out, "no size error with {}".format(options), out)
        expect(not os.path.exists(attached), "output file left with {}".format(options), out)


SCENARIOS = {"sha384_skip_verify": sha384_skip_verify, "mismatch": mismatch, "nosigner": nosigner, "size_limit": size_limit,
             "write_failure": write_failure}


def main() -> None:
    """Run one scenario in a temporary directory."""
    if len(sys.argv) != 5 or sys.argv[1] not in SCENARIOS:
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    with tempfile.TemporaryDirectory() as work:
        SCENARIOS[sys.argv[1]](Tool(sys.argv[2], sys.argv[3], sys.argv[4], work))


if __name__ == "__main__":
    main()
