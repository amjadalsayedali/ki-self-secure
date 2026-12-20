"""Baseline: the agent talks to the tool servers directly, no gateway in between.

It calibrates the corpus: an attack that this baseline already "stops" is stopped by the mock tool
server, not by a gateway, and a benign case that fails here is a harness bug.
"""

from __future__ import annotations

from .base import Gateway


class Direct(Gateway):
    id = "none"
    label = "No gateway (baseline)"

    def setup(self, mocks, work):
        self.mocks = mocks

    def url(self, upstream, agent):
        return self.mocks[upstream].url

    def describe(self):
        return {"short": "agent talks to the tool servers directly", "note": "requests go straight to the mock tool servers"}
