"""「aren't on the KEV list」 is a denial (12-08 audit: cyberscoop on OpenEMR made the Veeam event P1 confirmed)."""
import pytest

from radar import signals


@pytest.mark.parametrize("text", [
    "But they aren’t on the known exploited vulnerabilities list.",
    "But they aren't on CISA's Known Exploited Vulnerabilities catalog.",
    "The flaw isn't yet in the KEV catalog.",
])
def test_not_on_the_kev_list_is_not_a_claim_of_exploitation(text):
    assert signals.exploited(text) == "no"


def test_a_denial_in_another_clause_does_not_cancel_a_kev_addition():
    assert signals.exploited("It is not known how many were hit, but CISA added it on Monday to the Known Exploited "
                             "Vulnerabilities catalog.") == "yes"
