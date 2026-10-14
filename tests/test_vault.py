import keyring
import pytest
from keyring.backends import fail

from secret_triage import vault


def test_a_secret_goes_in_comes_back_and_is_forgotten(keychain):
    vault.store("ab12cd34", "Hiver-2023")
    assert keychain.items == {("secret-triage", "ab12cd34"): "Hiver-2023"}
    assert vault.fetch("ab12cd34") == "Hiver-2023"
    vault.forget("ab12cd34")
    assert vault.fetch("ab12cd34") is None
    vault.forget("ab12cd34")  # already gone: nothing to do


def test_no_keychain_says_what_to_do():
    keyring.set_keyring(fail.Keyring())
    with pytest.raises(vault.VaultError, match="keychain is not available"):
        vault.store("ab12cd34", "Hiver-2023")
