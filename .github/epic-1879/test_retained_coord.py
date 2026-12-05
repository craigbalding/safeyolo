"""Run the retained-store regression on the three-host-binary Coord fixture."""
from tests.proxy_contracts.test_native_coord_operator import (
    test_retained_membership_lookups_stay_bounded_after_bootstrap,
)
from tests.proxy_contracts.test_work_timeline import instance

__all__ = ["instance", "test_retained_membership_lookups_stay_bounded_after_bootstrap"]
