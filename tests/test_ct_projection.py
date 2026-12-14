"""The finite synthetic comparison declared in issue 459."""

from __future__ import annotations

from itertools import combinations

import pytest

from validation.ct_abstention import evaluate
from validation.ct_projection import (
    ARMS,
    BASE,
    CASES,
    HOSTS,
    TRUTH,
    A,
    Arm,
    B,
    balanced_splits,
    compare,
    graph_for,
    nominations,
)


@pytest.mark.parametrize(("arm", "total"), [("unit", 72), ("fixed", 3), ("incidence", 18)])
def test_repeat_changes_provenance_only(arm: Arm, total: int) -> None:
    original = graph_for(BASE, arm)
    repeated = graph_for(CASES["repeat_H"], arm)
    assert original.size(weight="weight") == pytest.approx(total)
    assert repeated.size(weight="weight") == pytest.approx(total)
    assert nominations(BASE, arm) == nominations(CASES["repeat_H"], arm)
    assert nominations(BASE, arm) == nominations(tuple(reversed(BASE)), arm)
    result = compare(arm)
    assert result["repeat_H"] != result["base"]


@pytest.mark.parametrize("arm", ["unit", "fixed", "incidence"])
def test_hub_and_local_witness_removal(arm: Arm) -> None:
    unrelated = HOSTS[6:]
    hub_only = set(combinations(unrelated, 2))
    extra = {(a, u) for a in A for u in unrelated}
    assert len(TRUTH) == 6
    assert len(hub_only) == 15
    assert nominations(BASE, arm) == TRUTH | hub_only | (extra if arm == "unit" else set())
    assert nominations(CASES["without_A"], arm) == TRUTH | hub_only | extra
    assert nominations(CASES["without_H"], arm) == TRUTH


def test_degree_reference_includes_original_and_nine_mixed_splits() -> None:
    rows = balanced_splits()
    assert len(set(rows)) == 10
    assert BASE in rows
    for hub, left, right in rows:
        assert hub == HOSTS
        assert len(left) == len(right) == 3
        assert sorted(left + right) == list(A + B)
        assert HOSTS[0] in left
    for arm in ARMS:
        false_pairs = 33 if arm == "unit" else 15
        expected = [(6, false_pairs)] + [(2, false_pairs + 4)] * 9
        assert compare(arm)["degree_reference_true_false"] == expected


@pytest.mark.parametrize(
    ("case", "eligible", "positive", "shipped", "screened", "withheld"),
    [
        ("overlap", 6, 6, (6, 0), (6, 0), ()),
        ("single", 6, 6, (6, 0), (0, 0), (0, 1, 2, 3)),
        ("unrelated", 28, 0, (0, 28), (0, 0), tuple(range(8))),
        ("bridge", 28, 12, (12, 0), (12, 0), ()),
        ("mixed", 66, 12, (12, 6), (12, 0), (8, 9, 10, 11)),
        ("clipped", 1830, 1830, (1225, 0), (0, 0), tuple(range(50))),
    ],
)
def test_withholding_tradeoff(
    case: str,
    eligible: int,
    positive: int,
    shipped: tuple[int, int],
    screened: tuple[int, int],
    withheld: tuple[int, ...],
) -> None:
    row = evaluate(case)
    assert (row["eligible"], row["positive"]) == (eligible, positive)
    assert row["shipped"] == shipped
    assert row["screened"] == screened
    assert row["withhold_all"] == (0, 0)
    reason = "construction clipped" if case == "clipped" else "fewer than two distinct sets for a pair"
    assert row["withheld"] == (((withheld, reason),) if withheld else ())
    assert row["seeds"] == ([] if case == "clipped" else [(*shipped, *screened)] * 8)


def test_repeat_is_no_substitute_for_two_distinct_sets() -> None:
    assert evaluate("repeat") == evaluate("single")
