"""Response comparison: baseline stability, dynamic content removal, oracles."""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from nosqlmap.http import Page

TOKEN_SPLIT = re.compile(r"(?<=>)|(?=<)|\n|(?<=[,{}\[\]])")
SHAPE = re.compile(r"[0-9a-fA-F]{8,}|\d+|[A-Za-z0-9+/_-]{20,}={0,2}")
TAG = re.compile(r"<[^>]+>")

# difflib ratio above which two cleaned pages count as "the same"
SAME_RATIO = 0.98


def tokens(text: str) -> list[str]:
    return [t.strip() for t in TOKEN_SPLIT.split(text) if t and t.strip()]


def shape(tok: str) -> str:
    return SHAPE.sub("#", tok)


@dataclass
class Comparator:
    """Normalises pages so dynamic noise does not look like an injection."""

    dynamic_shapes: set[str] = field(default_factory=set)
    text_only: bool = False
    string: str | None = None
    not_string: str | None = None
    regexp: str | None = None
    code: int | None = None

    def learn(self, pages: list[Page]) -> None:
        seqs = [tokens(p.text) for p in pages]
        for a in seqs:
            for b in seqs:
                if a is b:
                    continue
                sm = SequenceMatcher(None, a, b, autojunk=False)
                for op, i1, i2, _, _ in sm.get_opcodes():
                    if op != "equal":
                        for t in a[i1:i2]:
                            self.dynamic_shapes.add(shape(t))

    def clean(self, text: str) -> str:
        if self.text_only:
            text = TAG.sub(" ", text)
        out = []
        for t in tokens(text):
            s = shape(t)
            out.append(s if s in self.dynamic_shapes else t)
        return "\n".join(out)

    @property
    def manual(self) -> bool:
        return any(x is not None for x in (self.string, self.not_string, self.regexp, self.code))

    def manual_truth(self, page: Page) -> bool:
        if self.code is not None and page.status != self.code:
            return False
        if self.string is not None and self.string not in page.text:
            return False
        if self.not_string is not None and self.not_string in page.text:
            return False
        if self.regexp is not None and not re.search(self.regexp, page.text):
            return False
        return True

    def signature(self, page: Page) -> tuple:
        return (page.status, page.location, page.cookie_names, page.timed_out)

    def ratio(self, a: Page, b: Page) -> float:
        if self.signature(a) != self.signature(b):
            return 0.0
        ca, cb = self.clean(a.text), self.clean(b.text)
        if ca == cb:
            return 1.0
        return SequenceMatcher(None, ca, cb, autojunk=False).ratio()

    def same(self, a: Page, b: Page) -> bool:
        if self.manual:
            return self.manual_truth(a) == self.manual_truth(b)
        return self.ratio(a, b) >= SAME_RATIO


class BooleanOracle:
    """Classifies a response as the TRUE or the FALSE page of a confirmed injection."""

    def __init__(self, cmp: Comparator, true_page: Page, false_page: Page):
        self.cmp = cmp
        self.true_page = true_page
        self.false_page = false_page

    def __call__(self, page: Page) -> bool:
        # The FALSE page ("nothing matched") is constant; TRUE pages vary with how many and
        # which documents matched, so anything that is not the FALSE page counts as TRUE.
        # Server errors are FALSE unless the TRUE page itself was an error page.
        if self.cmp.manual:
            return self.cmp.manual_truth(page)
        if page.status >= 500 and self.true_page.status < 500:
            return False
        if page.timed_out:
            return False
        return self.cmp.ratio(page, self.false_page) < SAME_RATIO


@dataclass
class TimeOracle:
    samples: list[float]
    delay: float

    @property
    def threshold(self) -> float:
        mean = statistics.fmean(self.samples)
        std = statistics.pstdev(self.samples) if len(self.samples) > 1 else 0.0
        return mean + max(7 * std, 0.5 * self.delay)

    def __call__(self, page: Page) -> bool:
        return page.timed_out or page.elapsed >= self.threshold
