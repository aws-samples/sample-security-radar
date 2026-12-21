"""An inflection is stripped to a stop word only from a stem of ≥ 4 letters (12-08: 「aes」 → 「a」 dropped AES)."""
import pytest

from radar import keys


@pytest.mark.parametrize("word", ["aes", "aid", "mars", "ones"])
def test_a_short_word_is_not_an_inflected_stop_word(word):
    assert not keys._stop(word)


@pytest.mark.parametrize("word", ["wallets", "networks", "exploits"])
def test_a_plural_of_a_stop_word_is_still_one(word):
    assert keys._stop(word)
