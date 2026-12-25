# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Negative controls for the live vs. fresh comparison, without the Linux kit."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import proof_attempts as proofs


class Answers(unittest.TestCase):
    def test_an_old_yes_for_a_now_weaker_lemma_is_not_an_answer(self):
        decl = {'name': 'restore', 'status': 'rejected', 'goals': [], 'errors': [
            {'kind': 'TypeMismatch', 'span': {'start': [7, 14], 'end': [7, 23]}}]}
        report = {'verdict': 'rejected:user', 'modules': [{'verdict': 'accepted'}], 'declarations': [decl]}
        with self.assertRaises(RuntimeError):
            proofs.compare([], report, 'rejected', 'weaker lemma')
        # Two refusals do not agree if the editor points at the previous mistake.
        old = {'severity': 1, 'code': 'TypeMismatch', 'range': {
            'start': {'line': 6, 'character': 13}, 'end': {'line': 6, 'character': 15}}}
        with self.assertRaises(RuntimeError):
            proofs.compare([old], report, 'rejected', 'weaker lemma')

    def test_an_open_goal_is_not_a_clean_document(self):
        decl = {'name': 'restore', 'status': 'admitted', 'goals': [], 'errors': []}
        report = {'verdict': 'accepted', 'modules': [], 'declarations': [decl]}
        goal = {'severity': 3, 'code': 'Goal', 'range': {
            'start': {'line': 6, 'character': 13}, 'end': {'line': 6, 'character': 14}}}
        with self.assertRaises(RuntimeError):
            proofs.compare([goal], report, 'admitted', 'fill')

    def test_watch_does_not_count_a_scan_or_a_late_answer_as_the_new_proof(self):
        lines = [
            {'cycle': 2, 'reason': 'check-finished', 'verdict': 'checks', 'proved': False},
            {'cycle': 2, 'reason': 'proof-state', 'state': 'proving'},
            {'cycle': 1, 'reason': 'proof-state', 'state': 'proved', 'seconds': 1.2},
            {'cycle': 2, 'reason': 'proof-state', 'state': 'proved', 'functions': 1},
        ]
        with self.assertRaises(RuntimeError):
            proofs.watch(map(json.dumps, lines), 2)
        lines.append({'cycle': 2, 'reason': 'proof-state', 'state': 'refused', 'verdict': 'refused', 'goals': 1})
        self.assertEqual(proofs.watch(map(json.dumps, lines), 2)[0], 'refused')

    def test_a_stopped_prover_is_not_a_counterexample(self):
        lines = [
            {'cycle': 1, 'reason': 'check-finished', 'verdict': 'checks', 'proved': False},
            {'cycle': 1, 'reason': 'proof-state', 'state': 'proving'},
            {'cycle': 1, 'reason': 'proof-state', 'state': 'refused', 'verdict': 'timed_out', 'goals': 1},
        ]
        with self.assertRaises(RuntimeError):
            proofs.watch(map(json.dumps, lines), 1)
