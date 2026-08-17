import pytest

from looselips.detectors import PersonalContext


@pytest.fixture
def ctx():
    """A fake identity so tests never depend on the machine they run on."""
    return PersonalContext(
        username="alice",
        home=r"C:\Users\alice",
        hostname="ALICE-PC",
    )
