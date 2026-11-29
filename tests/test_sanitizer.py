"""Report evidence must not leak credential values."""
from reports.sanitizer import clean


class TestCredentialRedaction:
    def test_quoted_secret_with_spaces_is_fully_masked(self):
        out = clean('password = "correct horse battery staple"')
        assert "correct" not in out
        assert "horse" not in out
        assert "battery" not in out
        assert "staple" not in out
        assert "password" in out

    def test_unquoted_private_key_is_masked(self):
        out = clean("private_key = ABCDEFGHIJKLMNOP")
        assert "ABCDEFGHIJKLMNOP" not in out
        assert "private_key" in out

    def test_common_credential_keys_are_masked(self):
        for key in ("credentials", "client_secret", "clientKey", "session_token"):
            out = clean(f"{key} = SUPERSECRETVALUE123")
            assert "SUPERSECRETVALUE123" not in out, key

    def test_no_partial_aws_key_disclosure(self):
        out = clean("key = AKIAIOSFODNN7EXAMPLE")
        assert "AKIA" not in out
        assert "MPLE" not in out

    def test_bearer_token_is_masked(self):
        out = clean("Authorization: Bearer abcdefghijklmnopqrstuvwxyz1234")
        assert "abcdefghijklmnopqrstuvwxyz1234" not in out

    def test_benign_code_is_unchanged(self):
        code = "def add(a, b):\n    return a + b\n"
        assert clean(code) == code.strip()
