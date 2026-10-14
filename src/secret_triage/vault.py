"""The passwords and tokens sources log in with, kept in the system's keychain, never in a file.

Windows Credential Manager, the macOS Keychain, the Secret Service on Linux
(GNOME Keyring, KWallet): whichever the machine has, through `keyring`. Each
entry is under the service "secret-triage" and the source's id.
"""

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

SERVICE = "secret-triage"


class VaultError(RuntimeError):
    """No keychain to keep it in, or the keychain refused."""


def store(source_id: str, secret: str) -> None:
    try:
        keyring.set_password(SERVICE, source_id, secret)
    except KeyringError as error:
        raise VaultError(_explain(error)) from error


def fetch(source_id: str) -> str | None:
    try:
        return keyring.get_password(SERVICE, source_id)
    except KeyringError as error:
        raise VaultError(_explain(error)) from error


def forget(source_id: str) -> None:
    try:
        keyring.delete_password(SERVICE, source_id)
    except PasswordDeleteError:
        pass  # nothing kept for it: nothing to forget
    except KeyringError as error:
        raise VaultError(_explain(error)) from error


def _explain(error: KeyringError) -> str:
    return (
        f"the system keychain is not available ({error}). On a Linux server without a "
        "desktop session, start a Secret Service such as gnome-keyring, or run "
        "secret-triage from a desktop session"
    )
