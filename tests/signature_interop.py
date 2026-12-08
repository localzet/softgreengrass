"""Cross-library ML-DSA-87 verification with cryptography/OpenSSL and Rust."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric import mldsa, x25519

PROFILES = (
    "core-siv", "core-stream", "fortress-2", "fortress-3",
    "fortress-c", "fortress-siv", "fortress-c-siv",
)

def run(binary, root, *args, ok=True):
    p = subprocess.run([binary, *args], cwd=root, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, (args, p.returncode, p.stdout, p.stderr)

def manifest(obj, packet, public):
    return (
        b"SGG4/SIGNED-TRANSFER/v1\0" + public
        + len(obj).to_bytes(8, "big")
        + hashlib.sha512(obj).digest() + hashlib.sha3_512(obj).digest()
        + len(packet).to_bytes(8, "big") + packet
    )

def main():
    binary = str(Path(sys.argv[1]).resolve())
    for suite in PROFILES:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "input").write_bytes(b"cross-library ML-DSA-87")
            run(binary, root, "seal", "input", "object", "--suite", suite,
                "--key", "key", "--block", "4096")
            run(binary, root, "pq-keygen", "--secret", "recipient.sk", "--public", "recipient.pk")
            recipient_secret = (root / "recipient.sk").read_bytes()
            recipient_public = (root / "recipient.pk").read_bytes()
            xkey = x25519.X25519PrivateKey.from_private_bytes(recipient_secret[72:104])
            assert xkey.public_key().public_bytes_raw() == recipient_public[1576:1608]
            run(binary, root, "pq-wrap", "--key", "key", "--public", "recipient.pk",
                "--output", "packet", "--trusted-recipient")
            run(binary, root, "sig-keygen", "--secret", "sender.sk", "--public", "sender.pk")
            run(binary, root, "sig-sign", "object", "--packet", "packet",
                "--secret", "sender.sk", "--signature", "rust.sig")
            obj = (root / "object").read_bytes()
            packet = (root / "packet").read_bytes()
            pk = (root / "sender.pk").read_bytes()
            sk = (root / "sender.sk").read_bytes()
            sig = (root / "rust.sig").read_bytes()
            assert len(pk) == 2600 and pk[:8] == b"SGG4SPK1"
            assert len(sk) == 40 and sk[:8] == b"SGG4SSK1"
            assert len(sig) == 4635 and sig[:8] == b"SGG4SIG1"
            pub = mldsa.MLDSA87PublicKey.from_public_bytes(pk[8:])
            priv = mldsa.MLDSA87PrivateKey.from_seed_bytes(sk[8:])
            assert priv.public_key().public_bytes_raw() == pk[8:]
            msg = manifest(obj, packet, pk)
            pub.verify(sig[8:], msg)
            (root / "python.sig").write_bytes(b"SGG4SIG1" + priv.sign(msg))
            args = ["sig-verify", "object", "--packet", "packet",
                    "--signature", "python.sig", "--sender-public", "sender.pk"]
            run(binary, root, *args, ok=False)
            run(binary, root, *args, "--trusted-sender")
            args = ["pq-unwrap-signed", "object", "--packet", "packet",
                    "--signature", "python.sig", "--sender-public", "sender.pk",
                    "--secret", "recipient.sk", "--key", "recovered"]
            run(binary, root, *args, ok=False)
            assert not (root / "recovered").exists()
            run(binary, root, *args, "--trusted-sender")
            assert (root / "key").read_bytes() == (root / "recovered").read_bytes()
            run(binary, root, "open", "object", "restored", "--key", "recovered")
            assert (root / "restored").read_bytes() == (root / "input").read_bytes()
            direct = ["pq-open-signed", "object", "direct", "--packet", "packet",
                      "--signature", "python.sig", "--sender-public", "sender.pk",
                      "--secret", "recipient.sk"]
            run(binary, root, *direct, ok=False)
            assert not (root / "direct").exists()
            run(binary, root, *direct, "--trusted-sender")
            assert (root / "direct").read_bytes() == (root / "input").read_bytes()
            bad = bytearray((root / "python.sig").read_bytes())
            bad[-1] ^= 1
            (root / "python.sig").write_bytes(bad)
            run(binary, root, "sig-verify", "object", "--packet", "packet",
                "--signature", "python.sig", "--sender-public", "sender.pk",
                "--trusted-sender", ok=False)
            direct[2] = "bad-direct"
            run(binary, root, *direct, "--trusted-sender", ok=False)
            assert not (root / "bad-direct").exists()
            print(f"{suite}: ML-DSA-87 cross-library OK", flush=True)
    print("7 bidirectional ML-DSA-87 signature cases passed")

if __name__ == "__main__":
    main()
