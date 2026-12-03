"""Patch 3-1, the check of a rule's pattern with ``|re|i``: a negated class was read wrong when case is
ignored. A character is taken when any of its forms passes the test; asked "is some form not x", every
letter answers yes (``X`` is not ``x``), so ``[^x]`` was read as taking ``x`` too, nothing kept ``[^x]+``
apart from the ``x`` after it, and safe patterns of SigmaHQ (``(?:[^x]+x)+``) were refused as
``unsupported:regex_backtracking``.

The characters a negated part takes are those the part itself does not: the complement, taken after the
forms were looked at (De Morgan: not "some form is not x" but "no form is x").
"""
from __future__ import annotations

import re

import pytest

from casestrata.core.rules import patterns
from test_core_alpha1_patterns import compiled

# kept apart by a character the class leaves out: these run, with and without the flag
SAFE = [r"(?:[^x]+x)+", r"(?:[^a-z]+a)+", r"(?:[^\\]+\\)+cmd\.exe", r"(?:[^/]+/)+etc/passwd", r"(?:[^;]+;)+",
        r"(?:[^\d]+7)+", r"(?:\D+7)+end", r"(?:[^a-fA-F]+B)+"]
# not kept apart: the class takes what follows it
UNSAFE = [r"(?:[^x]+y)+$", r"(?:[^a-z]+7)+$", r"(?:[^x]+.)+$", r"(?:[^x]*[^y]*)+$", r"(?:[^\d]+a)+$"]


@pytest.mark.parametrize("pattern", SAFE)
def test_a_negated_class_kept_apart_by_what_it_leaves_out_runs_when_case_is_ignored(pattern):
    assert patterns.backtracks(pattern) is False
    assert patterns.backtracks(pattern, re.IGNORECASE) is False
    assert patterns.backtracks("(?i)" + pattern) is False


@pytest.mark.parametrize("pattern", UNSAFE)
def test_a_negated_class_that_takes_what_follows_is_still_refused(pattern):
    assert patterns.backtracks(pattern) is True
    assert patterns.backtracks(pattern, re.IGNORECASE) is True


def test_a_negated_part_takes_what_the_matcher_lets_it_take():
    """Against the matcher itself: with the flag, ``[^x]`` and a ``NOT_LITERAL`` take neither form of the
    letter, and ``[^a-z]`` no letter of either case."""
    for pattern in ("[^x]", "[^a-z]", "[^xY]", r"[^\dq]"):
        for flags in (0, re.IGNORECASE):
            tree = patterns._parser.parse(pattern, flags)
            read = patterns._Reader(tree, bool(flags))
            (op, av), = tree
            taken = read._one(op, av)
            matcher = re.compile(pattern, flags)
            assert taken == frozenset(ch for ch in read._probes if matcher.fullmatch(ch)), (pattern, flags)


def test_a_rule_with_such_a_pattern_is_active():
    rule = compiled(r"(?:[^\\]+\\)+powershell\.exe")
    assert (rule.active, rule.skip_reason) == (True, None)
    rule = compiled(r"(?:[^x]+.)+$")
    assert (rule.active, rule.skip_reason) == (False, "unsupported:regex_backtracking")
