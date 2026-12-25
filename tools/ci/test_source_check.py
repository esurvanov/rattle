# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""source_check.py: which crates it translates, what it says, and that only a whole good run passes."""
import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import source_check as C  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
STAGE0 = "rattle/reference/stage0/stage0.sh"
LABELS = ["library/core", "compiler/base", "compiler/driver/files"]
FILES = {label: {f"rattle/{label}/src/lib.rt"} for label in LABELS}
# stage0.sh's own two lines that decide what a refusal is.
KEPT = r"""cut -d' ' -f3- skipped | awk '/: its header is refused$/ || !/::_*[a-z][A-Za-z0-9_]*: /' > skipped.paths"""


def judged(status, output, folders=None, root=ROOT):
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        result = C.judge(status, output, folders or {}, root)
    return result, said.getvalue()


class Choice(unittest.TestCase):
    def test_a_changed_file_selects_its_crate(self):
        self.assertEqual(C.affected(["rattle/compiler/driver/files/src/lib.rt"], LABELS, FILES.get), LABELS[2:])

    def test_a_change_elsewhere_selects_nothing(self):
        self.assertEqual(C.affected(["antt/lib/x.antt", "rattle/reference/README.md"], LABELS, FILES.get), [])

    def test_a_change_of_the_front_end_selects_every_crate(self):
        for path in ("rattle/reference/src/Encoding/Constants.antt", "rattle/bootstrap/skipped",
                     "rattle/compiler/syntax/specs/Ast.antt"):
            self.assertEqual(C.affected([path], LABELS, FILES.get), LABELS, path)


class Verdict(unittest.TestCase):
    LINE = "error: skipped lacks files::disk::READ: a call in a static or a pattern's constant\n"

    def tree(self, tmp):
        src = Path(tmp) / "rattle" / "files" / "src"
        src.mkdir(parents=True)
        (src / "lib.rt").write_text("mod disk;\n", encoding="utf-8")
        (src / "disk.rt").write_text("use x;\n\nstatic READ: u8 = one();\n", encoding="utf-8")
        return {"files": src}

    def test_a_refusal_names_the_file_the_line_the_item_and_what_to_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            status, said = judged(1, self.LINE, self.tree(tmp), Path(tmp))
        self.assertEqual(status, 1)
        self.assertIn("rattle/files/src/disk.rt:3: static files::disk::READ", said)
        self.assertIn("Instead: the reference can't compute this value", said)
        self.assertNotIn("before it could judge", said)

    def test_a_refusal_is_red_even_if_the_script_ended_well(self):
        self.assertEqual(judged(0, self.LINE)[0], 1)

    def test_a_script_that_failed_in_another_way_is_red(self):
        status, said = judged(255, "out of memory\n")
        self.assertEqual(status, 1)
        self.assertIn("before it could judge", said)

    def test_a_good_run_passes(self):
        self.assertEqual(judged(0, "check: nothing was refused\n")[0], 0)


class Stage0(unittest.TestCase):
    """The parts of stage0.sh that this check stands on. The planted run in CI exercises them for real."""

    def text(self):
        return (ROOT / STAGE0).read_text(encoding="utf-8")

    def test_the_check_and_the_build_judge_refusals_by_the_same_line(self):
        self.assertEqual(self.text().count(KEPT), 1)
        self.assertLess(self.text().index(KEPT), self.text().index('if [ "$check" ]; then'))

    def test_a_crate_with_nothing_to_translate_stops_the_check(self):
        self.assertRegex(self.text(), r'grep -q " \$name\\\$" batches \|\| \{ echo [^\n]*; exit 2; \}')

    def test_the_check_fails_on_an_unlisted_refusal(self):
        found = re.search(r'refused=\$\(unlisted "\$SKIPPED" skipped\.paths\)\n  \[ -z "\$refused" \] \|\| '
                          r'\{ echo "\$refused" >&2; exit 1; \}', self.text())
        self.assertIsNotNone(found)


if __name__ == "__main__":
    unittest.main()
