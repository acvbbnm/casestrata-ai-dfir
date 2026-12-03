"""Which patterns of a rule (``|re``) are not run: those that try every split of a text.

A rule's pattern is run on what an attacker wrote into a log. Python's matcher steps back and tries
again when a match fails, and for a repeat inside a repeat whose iterations nothing keeps apart
(``(a+)+$``, ``(\\w+\\s?)*$``, ``([a-z]+.)+X``) the ways to split a text double with every character:
thirty characters made for it keep a process busy for hours. Such a pattern is refused when the rule
is compiled (the rule is ``skipped`` with ``unsupported:regex_backtracking`` and shows as such), where
it would otherwise end the stream it is run on (a worker's time limit) or hold up a rescan.

What is looked at is the pattern as Python reads it (``re._parser``), not its text:

    a repeat of many (``*``, ``+``, ``{n,}``, ``{,m}`` with m of ``MANY`` or more) ...
    ... whose body holds a repeat of many the matcher can step back into ...
    ... that is not kept apart from what the next iteration may begin with: between its end and
        the next thing that takes one of its characters there is nothing that must take a
        character of another kind

``(?:[a-z0-9-]+\\.)+`` runs: the dot must be there and is no letter. ``([a-z]+.)+`` does not: the
``.`` takes a letter too. An atomic group or a possessive repeat is not stepped back into and is left
alone. The check is of the commonest form of the fault, not a proof that a pattern is quick: what it
lets through is still bounded by the time a worker or a rescan's guard gives one evaluation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

try:                                            # the parser of the ``re`` module: not a public interface
    import re._constants as _c                  # type: ignore[import-not-found]
    import re._parser as _parser                # type: ignore[import-not-found]
except ImportError:                             # pragma: no cover  another Python: nothing is refused here
    _c = _parser = None                         # type: ignore[assignment]

MANY = 16                                       # a repeat of this many or more is one of many
PATHS_MAX = 32                                  # the ways through a repeat's body that are followed one by one
_BASE = frozenset(chr(n) for n in range(128)) | frozenset(" éßΩж中가–\U0001f600")


@dataclass(frozen=True)
class _Atom:
    chars: frozenset[str]                       # of the characters tried, those it can take
    nullable: bool                              # it can take nothing
    loops: bool                                 # a repeat of many (or one inside) the matcher steps back into


def _word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _folds(ch: str) -> tuple[str, ...]:
    """The forms of a character when case is ignored. The matcher folds one character to one
    character: the upper case of ``ß`` is ``SS``, two characters, and is no form of it."""
    return (ch,) + tuple(form for form in (ch.lower(), ch.upper()) if len(form) == 1 and form != ch)


def _categories() -> dict[Any, Any]:
    return {_c.CATEGORY_DIGIT: str.isdigit, _c.CATEGORY_NOT_DIGIT: lambda ch: not ch.isdigit(),
            _c.CATEGORY_SPACE: str.isspace, _c.CATEGORY_NOT_SPACE: lambda ch: not ch.isspace(),
            _c.CATEGORY_WORD: _word, _c.CATEGORY_NOT_WORD: lambda ch: not _word(ch)}


class _Reader:
    """Reads the parts of one parsed pattern as atoms."""

    def __init__(self, tree: Any, folded: bool) -> None:
        self._folded = folded
        self._categories = _categories()
        marks: set[int] = set()
        self._marks(tree, marks)
        near = {n + d for n in marks for d in (-1, 0, 1) if 0 <= n + d <= 0x10FFFF}
        self._probes = _BASE | frozenset(chr(n) for n in near if not 0xD800 <= n <= 0xDFFF)

    def _marks(self, seq: Any, out: set[int]) -> None:
        for op, av in seq:
            if op in (_c.LITERAL, _c.NOT_LITERAL):
                out.add(av)
            elif op is _c.IN:
                for kind, value in av:
                    if kind is _c.LITERAL:
                        out.add(value)
                    elif kind is _c.RANGE:
                        out.update(value)
            else:
                for inner in self._inside(op, av):
                    self._marks(inner, out)

    @staticmethod
    def _inside(op: Any, av: Any) -> list[Any]:
        """The sequences inside a part."""
        if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT):
            return [av[2]]
        if op is _c.SUBPATTERN:
            return [av[3]]
        if op is _c.ATOMIC_GROUP:
            return [av]
        if op is _c.BRANCH:
            return list(av[1])
        if op in (_c.ASSERT, _c.ASSERT_NOT):
            return [av[1]]
        if op is _c.GROUPREF_EXISTS:
            return [part for part in av[1:] if part is not None]
        return []

    # --- one character ---------------------------------------------------------------------------

    def _takes(self, test: Any) -> frozenset[str]:
        if not self._folded:
            return frozenset(ch for ch in self._probes if test(ch))
        return frozenset(ch for ch in self._probes if any(test(form) for form in _folds(ch)))

    def _one(self, op: Any, av: Any) -> frozenset[str] | None:
        """The characters a part that takes one character can take; None when it is no such part."""
        if op is _c.LITERAL:
            return self._takes(lambda ch: ord(ch) == av)
        # A negated part takes what the part itself does not: the complement, taken after the forms of a
        # character were looked at. Asked inside ("is some form not x") every letter said yes when case is
        # ignored, and ``[^x]`` was read as taking ``x`` (patch 3-1).
        if op is _c.NOT_LITERAL:
            return self._probes - self._takes(lambda ch: ord(ch) == av)
        if op is _c.ANY:
            return self._probes
        if op is _c.CATEGORY:
            return self._takes(self._categories.get(av, lambda ch: True))
        if op is _c.IN:
            negate = bool(av) and av[0][0] is _c.NEGATE
            items = av[1:] if negate else av

            def within(ch: str) -> bool:
                for kind, value in items:
                    if (kind is _c.LITERAL and ord(ch) == value) or \
                            (kind is _c.RANGE and value[0] <= ord(ch) <= value[1]) or \
                            (kind is _c.CATEGORY and self._categories.get(value, lambda c: True)(ch)):
                        return True
                return False
            matched = self._takes(within)
            return self._probes - matched if negate else matched
        return None

    # --- a sequence ------------------------------------------------------------------------------

    def chars(self, seq: Any) -> frozenset[str]:
        out: frozenset[str] = frozenset()
        for op, av in seq:
            one = self._one(op, av)
            if one is not None:
                out |= one
            elif op in (_c.GROUPREF,):
                out |= self._probes                 # whatever the group took
            elif op in (_c.ASSERT, _c.ASSERT_NOT, _c.AT):
                continue                            # they take no character
            else:
                inside = self._inside(op, av)
                if not inside and op not in (_c.GROUPREF_EXISTS,):
                    out |= self._probes             # a part this does not know: anything
                for inner in inside:
                    out |= self.chars(inner)
        return out

    def nullable(self, seq: Any) -> bool:
        for op, av in seq:
            if self._one(op, av) is not None:
                return False
            if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT):
                if av[0] > 0 and not self.nullable(av[2]):
                    return False
            elif op is _c.SUBPATTERN:
                if not self.nullable(av[3]):
                    return False
            elif op is _c.ATOMIC_GROUP:
                if not self.nullable(av):
                    return False
            elif op is _c.BRANCH:
                if not any(self.nullable(alt) for alt in av[1]):
                    return False
            # an anchor, a look around, a reference to a group, anything else: it may take nothing
        return True

    def loops(self, seq: Any) -> bool:
        """Whether a repeat of many the matcher steps back into is in ``seq``."""
        for op, av in seq:
            if op in (_c.MAX_REPEAT, _c.MIN_REPEAT):
                if av[1] >= MANY or self.loops(av[2]):
                    return True
            elif op in (_c.SUBPATTERN, _c.BRANCH, _c.GROUPREF_EXISTS):
                if any(self.loops(inner) for inner in self._inside(op, av)):
                    return True
            # an atomic group and a possessive repeat are not stepped back into
        return False

    def atom(self, op: Any, av: Any) -> _Atom:
        part = [(op, av)]
        return _Atom(self.chars(part), self.nullable(part), self.loops(part))

    def paths(self, seq: Any) -> list[list[_Atom]]:
        """The ways through ``seq``, each as its atoms in order: a group is what is in it, an
        alternation one way for each side. Beyond ``PATHS_MAX`` ways a part is one atom that takes
        whatever any of its ways takes."""
        out: list[list[_Atom]] = [[]]
        for op, av in seq:
            if op is _c.SUBPATTERN:
                ways = self.paths(av[3])
            elif op is _c.BRANCH:
                ways = [way for alt in av[1] for way in self.paths(alt)]
            else:
                ways = [[self.atom(op, av)]]
            if len(out) * len(ways) > PATHS_MAX:
                ways = [[self.atom(op, av)]]
            out = [a + b for a in out for b in ways]
        return out


def _after(atom: _Atom, rest: list[_Atom]) -> bool | None:
    """What follows a repeat: True when the next thing takes one of its characters before anything
    of another kind had to be there, False when something of another kind must come first, None when
    ``rest`` ends before either."""
    for other in rest:
        if other.chars & atom.chars:
            return True
        if not other.nullable:
            return False
    return None


def _splits(body: Any, read: _Reader) -> bool:
    """Whether the body of a repeat of many holds a repeat of many whose iterations run into the
    next thing that takes their characters: in the same iteration, or at the start of the next."""
    ways = read.paths(body)
    for way in ways:
        for at, atom in enumerate(way):
            if not atom.loops or not atom.chars:
                continue
            met = _after(atom, way[at + 1:])
            if met is True or (met is None and any(_after(atom, other) is True for other in ways)):
                return True
    return False


def _scan(seq: Any, read: _Reader) -> bool:
    for op, av in seq:
        if op in (_c.MAX_REPEAT, _c.MIN_REPEAT) and av[1] >= MANY and _splits(av[2], read):
            return True
        if any(_scan(inner, read) for inner in read._inside(op, av)):
            return True
    return False


def backtracks(pattern: str, flags: int = 0) -> bool:
    """Whether ``pattern`` is of the kind described above. A text that is no pattern at all is not:
    ``re.compile`` says what is wrong with it. A pattern that is one and could not be read here is
    taken for one of the kind: an error in the reading is no answer that the pattern is quick."""
    if _parser is None:
        return False
    try:
        tree = _parser.parse(pattern, flags)
    except RecursionError:
        return True                                 # nested deeper than can be read: not run
    except (re.error, OverflowError, ValueError, TypeError):
        return False                                # no pattern
    try:
        folded = bool((flags | tree.state.flags) & re.IGNORECASE)
        return _scan(tree, _Reader(tree, folded))
    except Exception:  # noqa: BLE001  a tree this does not know, a fault of the reader: not run
        return True
