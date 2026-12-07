# Unit-test fixtures: documented dummy values, not real credentials.
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def test_signer():
    assert AWS_ACCESS_KEY_ID.endswith("EXAMPLE")
