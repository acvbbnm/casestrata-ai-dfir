"""The first alpha test with a real case (2026-12-01), the check of a rule's pattern: with ``|re|i``
(``re.IGNORECASE``) no pattern at all was refused. One of the characters the check tries is ``ß``,
whose upper case is two characters (``SS``); ``ord`` of that raised, and ``backtracks`` took any error
for "no pattern" and answered that the pattern was safe. ``(a+)+$`` then ran on what an attacker
wrote.

The matcher folds one character to one character, so a form of another length is no form of it. And
an error in the reading itself is not an answer of "safe": what could not be read is not run.
"""
from __future__ import annotations

import json
import re

import pytest
import yaml

from casestrata.core import normalize, rules
from casestrata.core.rules import patterns

SPLITS = ["(a+)+$", r"(\w+\s?)*$", "([a-z]+.)+X", "(?:x+)+y", "(.*a){20}"]
RUNS = [r"(?:[a-z0-9-]+\.)+com", r"^\d{4}-\d{2}-\d{2}$", r"powershell(?:\.exe)?\s+-enc", "[a-z]+@[a-z]+", "straße"]


def test_the_pattern_of_the_report_is_refused_when_case_is_ignored():
    assert patterns.backtracks("(a+)+$", re.IGNORECASE) is True


@pytest.mark.parametrize("pattern", SPLITS)
def test_ignoring_case_refuses_what_is_refused_without(pattern):
    assert patterns.backtracks(pattern) is True
    assert patterns.backtracks(pattern, re.IGNORECASE) is True
    assert patterns.backtracks("(?i)" + pattern) is True                # the flag written in the pattern


@pytest.mark.parametrize("pattern", RUNS)
def test_ignoring_case_lets_through_what_runs(pattern):
    assert patterns.backtracks(pattern) is False
    assert patterns.backtracks(pattern, re.IGNORECASE) is False


def test_a_character_folds_to_one_character():
    """``ß`` and ``ŉ`` have an upper case of two characters, which the matcher does not use."""
    assert patterns._folds("ß") == ("ß",) and patterns._folds("ŉ") == ("ŉ",)
    assert set(patterns._folds("a")) == {"a", "A"} and set(patterns._folds("Ω")) == {"Ω", "ω"}
    assert patterns.backtracks("(ß+)+$", re.IGNORECASE) is True
    assert patterns.backtracks("(ŉ+)+$", re.IGNORECASE) is True         # a probe that comes from the pattern


def test_a_text_that_is_no_pattern_is_not_one_that_backtracks():
    assert patterns.backtracks("(a+") is False and patterns.backtracks("a{2,1}", re.IGNORECASE) is False


def test_a_pattern_that_could_not_be_read_is_not_run(monkeypatch):
    """Whatever goes wrong in the reading: the answer is not "safe"."""
    def broken(self, seq):
        raise TypeError("ord() expected a character, but string of length 2 found")
    monkeypatch.setattr(patterns._Reader, "paths", broken)
    assert patterns.backtracks("(a+)+$") is True
    assert patterns.backtracks("(a+)+$", re.IGNORECASE) is True


def compiled(pattern: str):
    norm = normalize.default()
    return rules.compile_rule(yaml.safe_load(
        "logsource: {product: windows, category: process_creation}\n"
        f"detection: {{sel: {{CommandLine|re|i: {json.dumps(pattern)}}}, condition: sel}}"),
        norm.sigma, frozenset(norm.fields) | rules.CONTEXT, "t")


def test_the_rule_with_such_a_pattern_is_skipped_and_says_why():
    rule = compiled("(a+)+$")
    assert (rule.active, rule.skip_reason) == (False, "unsupported:regex_backtracking")
    rule = compiled(r"whoami\s+/all")
    assert (rule.active, rule.skip_reason) == (True, None)
