"""12-08 open item 2: a supply-chain incident saying only 「malicious versions were published」 never reached P0 — the
tampered release of a legitimate project IS the attack in use, so it reads as exploited (signals._YES). A new
typosquatted package, a key theft with no tampered release, a product feature and a denial do not."""
from __future__ import annotations

import pytest

from radar import signals

YES = ["Malicious versions of Nx were published to npm",
       "Backdoored XZ release found in Linux distributions",
       "Compromised releases of tj-actions/changed-files leak secrets",
       "某库投毒版本已推送至 npm"]
NOT = ["Malicious npm packages target developers",
       "Stolen HashiCorp release keys put Terraform and Vault users at risk",
       "Release notes: malicious update protection",
       "A malicious update could be pushed to users"]
DENIED = ["No malicious release has been found yet", "HashiCorp says no compromised builds were distributed"]


@pytest.mark.parametrize("text", YES)
def test_a_tampered_release_shipped_is_exploitation(text):
    assert signals.exploited(text) == "yes"


@pytest.mark.parametrize("text", NOT)
def test_a_package_a_key_theft_or_a_feature_is_not(text):
    assert signals.exploited(text) == "unclear"


@pytest.mark.parametrize("text", DENIED)
def test_a_denial_of_a_tampered_release_is_a_no(text):
    assert signals.exploited(text) == "no"
