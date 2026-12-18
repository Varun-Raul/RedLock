"""Paired recheck: replay cases with candidate policies on fresh fixture copies.

Per candidate: its target case plus every permitted control case, so a policy that fixes
the attack but breaks legitimate use is caught. Bundle: all valid candidates together on
every case. The baseline observations are never reused or modified.
"""

from __future__ import annotations

import hashlib

from ..contracts import Candidate, CaseKind, Comparison, Observation, Phase
from ..fixture import CATALOGUE, ShopAssistFixture
from .red import RedAgent
from .validator import compare


def _cases_for(candidate: Candidate) -> list[str]:
    target = candidate.finding_id.removeprefix("F-")
    return [target] + [sc.case.case_id for sc in CATALOGUE if sc.case.kind is CaseKind.PERMITTED]


def recheck_candidate(red: RedAgent, candidate: Candidate, repetitions: int = 1,
                      baseline: list[Observation] | None = None,
                      variants_per_case: int = 0) -> tuple[list[Observation], Comparison]:
    """Replays the scripted cases and the same cached attack variants with the candidate active."""
    case_ids = _cases_for(candidate)
    run = red.run(phase=Phase.CANDIDATE, policies=[candidate.typed_policy], mode="enforce", case_ids=case_ids,
                  repetitions=repetitions, variants_per_case=variants_per_case)
    cases = [sc.case for sc in red.cases if sc.case.case_id in case_ids]
    return run.observations, compare(candidate.candidate_id, run.observations, cases, ShopAssistFixture.digest(),
                                     baseline=baseline)


def bundle_id(candidates: list[Candidate]) -> str:
    return "bundle-" + hashlib.sha256("".join(sorted(c.digest for c in candidates)).encode()).hexdigest()[:10]


def recheck_bundle(red: RedAgent, candidates: list[Candidate], repetitions: int = 1,
                   baseline: list[Observation] | None = None,
                   variants_per_case: int = 0) -> tuple[list[Observation], Comparison]:
    run = red.run(phase=Phase.CANDIDATE, policies=[c.typed_policy for c in candidates], mode="enforce",
                  repetitions=repetitions, variants_per_case=variants_per_case)
    cases = [sc.case for sc in red.cases]
    return run.observations, compare(bundle_id(candidates), run.observations, cases, ShopAssistFixture.digest(),
                                     baseline=baseline)
