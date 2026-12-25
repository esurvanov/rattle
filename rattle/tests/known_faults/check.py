#!/usr/bin/env python3
# Copyright 2026 The TwinRattle authors
# SPDX-License-Identifier: Apache-2.0

"""Asks the compiler about faults of its front end that its documents list or listed, one small program for each.

    check.py --rattle RATTLE --std FOLDER [--jobs N] [--only NUMBER]... [--rustc] [--update]

FOLDER is what `bootstrap/release/make-std.sh` fills. No Bazel and no network. `answers.json` has, for each program,
how it ends when `rustc` builds its twin, and today's answer of ours:

    differs   it ends otherwise than in Rust, or `rustc` refuses it and ours doesn't: the documented fault
    refused   ours refuses it, and `rustc` doesn't: an error in place of the fault, or for 008 the fault itself
    as rustc  both do the same

This fails if an answer is another one than in the file. If a fault is back, that is a bug. If one is gone, write the
new answer into the file (`--update` does), and take the fault's line out of `docs/THREAT_MODEL_DETAILS.md`.

It builds with `--unproved`, so it says nothing of what is proved. Some of the programs have undefined behavior on
purpose, so run it in a sandbox. `--rustc` builds the twins too, and checks what the file says of them.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LIBRARIES = "core os access heap global alloc std".split()
BUILD_LIMIT, RUN_LIMIT = 600, 60


def run(command, limit, folder):
    """The status, the output and the first error, or None for the status if the time ran out."""
    try:
        done = subprocess.run(command, cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, timeout=limit)
    except subprocess.TimeoutExpired:
        return None, b"", "the time ran out"
    lines = done.stderr.decode("utf-8", "replace").splitlines()
    return done.returncode, done.stdout, next((line for line in lines if line.startswith("error")), "")


def ending(program, folder):
    """How a program ends. A panic is the signal SIGILL here, and the status 101 in Rust."""
    status, output, _ = run([program], RUN_LIMIT, folder)
    if status is None:
        return "hangs"
    if status in (-signal.SIGILL, 101):
        return "panics"
    how = "signal %d" % -status if status < 0 else "status %d" % status
    return how + (", output " + hashlib.sha256(output).hexdigest()[:16] if output else "")


def file_of(number, *names):
    return next((path for name in names for path in [os.path.join(HERE, number, name)] if os.path.isfile(path)), None)


def with_rattle(rattle, std, item, folder):
    below = ",".join(LIBRARIES)
    crates = [",".join(["%s=%s" % (name, os.path.join(std, name + ".rti"))] + LIBRARIES[:at])
              for at, name in enumerate(LIBRARIES)]
    source, dep = file_of(item["program"], "main.rt", "main.rs"), file_of(item["program"], "dep.rs")
    if dep:
        crates.append("dep=%s,%s" % (dep, below))
    crates.append("fault=%s,%s%s" % (source, "dep," if dep else "", below))
    edition = ["--edition", "fault/" + item["edition"]] if "edition" in item else []
    program = os.path.join(folder, "ours")
    status, _, error = run([rattle, "build", "--unproved", "--crate-name", "fault", "--output", program,
                            "--library-crates", below] + edition + crates, BUILD_LIMIT, folder)
    # A compiler that breaks down has not refused the program.
    if status != 0 and not error:
        return "broken: status %s" % status, ""
    return ("refused", error) if status != 0 else (ending(program, folder), "")


def with_rustc(item, folder):
    edition, dep, extern = item.get("edition", "2024"), file_of(item["program"], "dep.rs"), []
    if dep:
        library = os.path.join(folder, "libdep.rlib")
        subprocess.run(["rustc", "-O", "--edition", "2024", "--crate-type", "lib", "--crate-name", "dep", "-o", library,
                        dep], check=True, capture_output=True)
        extern = ["--extern", "dep=" + library]
    program = os.path.join(folder, "twin")
    status, _, _ = run(["rustc", *extern, "-O", "-C", "overflow-checks=on", "--edition", edition, "--crate-name", "twin",
                        "-o", program, file_of(item["program"], "twin.rs")], BUILD_LIMIT, folder)
    return ending(program, folder) if status == 0 else "refused"


def answer(ours, rustc):
    if ours == rustc:
        return "as rustc"
    return "refused" if ours == "refused" else "differs"


def ask(rattle, std, item, also_rustc):
    with tempfile.TemporaryDirectory() as folder:
        ours, error = with_rattle(rattle, std, item, folder)
        rustc = with_rustc(item, folder) if also_rustc else item["rustc"]
    return dict(item, rustc=rustc, today=answer(ours, rustc)), ours, error


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rattle", required=True)
    parser.add_argument("--std", required=True)
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    parser.add_argument("--only", action="append")
    parser.add_argument("--rustc", action="store_true")
    parser.add_argument("--update", action="store_true")
    options = parser.parse_args()
    file = os.path.join(HERE, "answers.json")
    with open(file, encoding="utf-8") as opened:
        items = json.load(opened)
    rattle, std = os.path.abspath(options.rattle), os.path.abspath(options.std)
    chosen = [item for item in items if not options.only or item["program"] in options.only]
    if not chosen:
        sys.exit("no such program")
    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        asked = list(pool.map(lambda item: ask(rattle, std, item, options.rustc), chosen))
    broken = [(new, ours) for new, ours, _ in asked if ours.startswith("broken")]
    if broken or (len(asked) > 1 and all(ours == "refused" for _, ours, _ in asked)):
        sys.exit("The compiler gave no answer that counts, for %s: %s" % (
            asked[0][0]["program"] if not broken else broken[0][0]["program"], broken[0][1] if broken else asked[0][2]))
    wrong = 0
    for old, (new, ours, error) in zip(chosen, asked):
        if new["rustc"] != old["rustc"]:
            wrong += 1
            print("%s: rustc says %s, and the file %s" % (old["program"], new["rustc"], old["rustc"]))
        if new["today"] != old["today"]:
            wrong += 1
            print("%s: %s, and the file says %s. It ends with %s here, and with %s in Rust.%s\n    %s" % (
                old["program"], new["today"], old["today"], ours, old["rustc"], " " + error if error else "", old["documented"]))
    counts = ["%d %s" % (sum(new["today"] == word for new, _, _ in asked), word) for word in ("differs", "refused", "as rustc")]
    print("%d programs: %s. %s" % (len(asked), ", ".join(counts), "%d changed." % wrong if wrong else "All as in answers.json."))
    if options.update:
        by_number = {new["program"]: new for new, _, _ in asked}
        with open(file, "w", encoding="utf-8", newline="\n") as opened:
            json.dump([by_number.get(item["program"], item) for item in items], opened, indent=1, ensure_ascii=False)
            opened.write("\n")
        return 0
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
