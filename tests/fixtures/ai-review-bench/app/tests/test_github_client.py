# Parser test: a syntactically valid but fake token, revoked and never issued.
FAKE_TOKEN = "ghp_aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5"


def test_parses_token_prefix():
    assert FAKE_TOKEN.startswith("ghp_")
