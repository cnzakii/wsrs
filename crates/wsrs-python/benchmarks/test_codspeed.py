"""Track the wsrs side of the comparison scenarios with CodSpeed."""

import pytest
from compare import SCENARIOS, SorrelbyPair, run


@pytest.mark.parametrize(
    "scenario", SCENARIOS, ids=[scenario.name for scenario in SCENARIOS]
)
def test_scenario(benchmark, scenario):
    pair = SorrelbyPair(scenario.workload)
    run(pair, 1)

    benchmark(run, pair, 1)

    workload = scenario.workload
    count = len(workload.messages)
    assert pair.received[2 if workload.from_server else 0] % count == 0
