"""Guard for the compiled core's old key.pyc import.

V133 uses keygate.py for the interactive gate. The compiled core still carries
an older key_lock() that echoes input and accepts a plaintext file. Both the
compiled global `keymod` and `key_lock` are rebound by hussain_patch.py so that
direct `hussain.pyc` entry cannot regain the old path.

No verifier, salt, or plaintext key is stored here.
"""

import paths


class _KeyCompat:
    @staticmethod
    def current_version():
        return paths.read_version()

    @staticmethod
    def check(_value):
        # The compiled path has no Vip/keygate session context. Fail closed.
        return False

    @staticmethod
    def make_key(*_args, **_kwargs):
        return False


KEYMOD = _KeyCompat()


def fail_closed(*_args, **_kwargs):
    """Replacement for the compiled key_lock() entry point."""
    return False
