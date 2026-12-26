#!/usr/bin/env python3
# Copyright 2026 Rattle Foundation contributors
# SPDX-License-Identifier: Apache-2.0
"""Compares `src/mlkem768.rs` with the `openssl` command line (3.5 or newer), in both directions.

    python3 stack/crypto/outside_mlkem.py make 500 1 > cases.txt          # 500 cases, seed 1
    RATTLE_MLKEM_CASES=cases.txt RATTLE_MLKEM_OUT=ours.txt \\
        $STACK_OUT/crypto-tests --ignored mlkem768::tests::cases_from_openssl --nocapture
    python3 stack/crypto/outside_mlkem.py check ours.txt

`make`: for each case OpenSSL builds a key pair from a seed (`genpkey -pkeyopt hexseed:`) and encapsulates to it;
in every fourth case one bit of the ciphertext is then changed and the secret is the one OpenSSL decapsulates from
the changed ciphertext (implicit rejection). The test checks that the crate gets the same encapsulation key from the
seed and the same secret from the ciphertext. `check`: the test encapsulated to the same keys, and OpenSSL must
decapsulate the same secret from each ciphertext.

The seeds and the changed bits follow from the number given; OpenSSL's own encapsulation randomness does not, so
a run is not repeatable byte for byte. Without a suitable `openssl` the script says why on standard error and
exits with status 1.
"""
import hashlib
import os
import subprocess
import sys
import tempfile

EK_LEN = 1184


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def key_of(directory, seed):
    path = os.path.join(directory, "key.pem")
    openssl("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + seed.hex(), "-out", path)
    return path


def read(path):
    with open(path, "rb") as f:
        return f.read()


def decapsulate(directory, key, ciphertext):
    ct_path, secret_path = os.path.join(directory, "ct.bin"), os.path.join(directory, "secret.bin")
    with open(ct_path, "wb") as f:
        f.write(ciphertext)
    openssl("pkeyutl", "-decap", "-inkey", key, "-in", ct_path, "-secret", secret_path)
    return read(secret_path)


def make(directory, count, number):
    public, ct_path, secret_path = (os.path.join(directory, n) for n in ("pub.pem", "enc.bin", "enc-secret.bin"))
    for i in range(count):
        seed = hashlib.shake_256(b"seed %d %d" % (number, i)).digest(64)
        key = key_of(directory, seed)
        # The last bytes of the SubjectPublicKeyInfo are the encapsulation key.
        ek = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-EK_LEN:]
        openssl("pkey", "-in", key, "-pubout", "-out", public)
        openssl("pkeyutl", "-encap", "-pubin", "-inkey", public, "-out", ct_path, "-secret", secret_path)
        ciphertext, secret = bytearray(read(ct_path)), read(secret_path)
        if i % 4 == 3:
            bit = int.from_bytes(hashlib.sha256(b"bit %d %d" % (number, i)).digest()[:4], "big") % (8 * len(ciphertext))
            ciphertext[bit // 8] ^= 1 << (bit % 8)
            changed = decapsulate(directory, key, ciphertext)
            assert changed != secret
            secret = changed
        print(seed.hex(), ek.hex(), bytes(ciphertext).hex(), secret.hex())


def check(directory, path):
    count = 0
    with open(path, encoding="ascii") as f:
        for line in f:
            seed, ciphertext, secret = (bytes.fromhex(x) for x in line.split())
            got = decapsulate(directory, key_of(directory, seed), ciphertext)
            if got != secret:
                sys.exit("outside_mlkem.py: OpenSSL decapsulates something else for seed " + seed.hex())
            count += 1
    if count == 0:
        sys.exit("outside_mlkem.py: no cases")
    print("outside_mlkem.py: OpenSSL gets the same secret from %d ciphertexts of the crate" % count, file=sys.stderr)


def main():
    version = openssl("version").decode().split()
    if version[0] != "OpenSSL" or tuple(int(x) for x in version[1].split("-")[0].split(".")[:2]) < (3, 5):
        sys.exit("outside_mlkem.py: ML-KEM needs OpenSSL 3.5 or newer, found " + " ".join(version[:2]))
    with tempfile.TemporaryDirectory() as directory:
        if sys.argv[1:2] == ["make"] and len(sys.argv) == 4:
            make(directory, int(sys.argv[2]), int(sys.argv[3]))
        elif sys.argv[1:2] == ["check"] and len(sys.argv) == 3:
            check(directory, sys.argv[2])
        else:
            sys.exit(__doc__)
    print("outside_mlkem.py: with " + " ".join(version), file=sys.stderr)


if __name__ == "__main__":
    main()
