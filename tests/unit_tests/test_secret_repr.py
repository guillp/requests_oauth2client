"""Secrets must not leak in `repr()` or exception messages.

If credentials (client secrets, private keys, access tokens, authorization codes, PKCE
verifiers, user passwords, CSRF states) are rendered in `repr()` or in exception messages,
they end up in debug logs, tracebacks and error reporting tools.

"""

from datetime import datetime, timedelta, timezone

import pytest
import requests
from jwskate import Jwk, Jwt

from requests_oauth2client import (
    AuthorizationRequest,
    AuthorizationResponse,
    BearerToken,
    ClientSecretBasic,
    ClientSecretJwt,
    ClientSecretPost,
    ExpiredAccessToken,
    MismatchingState,
    OAuth2AccessTokenAuth,
    OAuth2AuthorizationCodeAuth,
    OAuth2Client,
    OAuth2ResourceOwnerPasswordAuth,
    PrivateKeyJwt,
    UnsupportedClientCredentials,
)

CLIENT_SECRET = "sup3rs3cr3tcl13nts3cr3t"
ACCESS_TOKEN = "sup3rs3cr3tacc3ss3tok3n"
REFRESH_TOKEN = "sup3rs3cr3tr3fr3shtok3n"
AUTHORIZATION_CODE = "sup3rs3cr3tauth0riz4ti0nc0d3"
CODE_VERIFIER = "sup3rs3cr3tcodev3rifi3r"
USER_PASSWORD = "sup3rs3cr3tus3rp4ssw0rd"
STATE = "sup3rs3cr3tst4t3"


@pytest.mark.parametrize(
    "auth_method",
    [
        ClientSecretBasic("client_id", CLIENT_SECRET),
        ClientSecretPost("client_id", CLIENT_SECRET),
        ClientSecretJwt("client_id", CLIENT_SECRET),
    ],
    ids=["client_secret_basic", "client_secret_post", "client_secret_jwt"],
)
def test_client_secret_auth_methods_repr_do_not_leak_secret(auth_method: object) -> None:
    assert CLIENT_SECRET not in repr(auth_method)
    assert CLIENT_SECRET not in str(auth_method)


def test_private_key_jwt_repr_does_not_leak_private_key() -> None:
    private_jwk = Jwk.generate(alg="ES256", kid="my_kid")
    auth_method = PrivateKeyJwt("client_id", private_jwk, aud="https://as.local")
    repr_ = repr(auth_method)
    assert private_jwk.get("d") not in repr_  # type: ignore[operator]
    assert "ec-x" not in repr_


def test_bearer_token_repr_does_not_leak_tokens() -> None:
    token = BearerToken(
        access_token=ACCESS_TOKEN,
        expires_at=datetime.now(tz=timezone.utc) + timedelta(minutes=10),
        refresh_token=REFRESH_TOKEN,
    )
    repr_ = repr(token)
    assert ACCESS_TOKEN not in repr_
    assert REFRESH_TOKEN not in repr_


def test_expired_access_token_message_does_not_leak_token() -> None:
    token = BearerToken(
        access_token=ACCESS_TOKEN,
        expires_at=datetime.now(tz=timezone.utc) - timedelta(minutes=1),
    )
    with pytest.raises(ExpiredAccessToken) as excinfo:
        requests.post("https://client.local/test", auth=token)

    assert ACCESS_TOKEN not in str(excinfo.value)
    assert ACCESS_TOKEN not in repr(excinfo.value)


def test_oauth2client_repr_does_not_leak_client_secret(token_endpoint: str) -> None:
    client = OAuth2Client(token_endpoint, ("client_id", CLIENT_SECRET))
    assert CLIENT_SECRET not in repr(client)


def test_authorization_response_repr_does_not_leak_code_and_verifier() -> None:
    response = AuthorizationResponse(
        code=AUTHORIZATION_CODE,
        code_verifier=CODE_VERIFIER,
        state=STATE,
    )
    repr_ = repr(response)
    assert AUTHORIZATION_CODE not in repr_
    assert CODE_VERIFIER not in repr_


def test_mismatching_state_message_does_not_leak_expected_state() -> None:
    authorization_request = AuthorizationRequest(
        "https://as.local/authorize",
        client_id="client_id",
        redirect_uri="https://client.local/callback",
        response_type="code",
        scope="openid",
        state=STATE,
    )
    with pytest.raises(MismatchingState) as excinfo:
        authorization_request.validate_callback("https://client.local/callback?code=foo&state=wrong_state")

    assert STATE not in str(excinfo.value)


def test_unsupported_client_credentials_message_does_not_leak_credential(token_endpoint: str) -> None:
    credential = b"sup3rs3cr3tcr3d3nti4l"
    with pytest.raises(UnsupportedClientCredentials) as excinfo:
        OAuth2Client(token_endpoint, ("client_id", credential))  # type: ignore[arg-type]

    assert str(credential) not in str(excinfo.value)
    assert str(credential) not in repr(excinfo.value)


def test_auth_handlers_repr_do_not_leak_secrets(token_endpoint: str) -> None:
    client = OAuth2Client(token_endpoint, ("client_id", CLIENT_SECRET))
    token = BearerToken(ACCESS_TOKEN)

    access_token_auth = OAuth2AccessTokenAuth(client, token)
    assert ACCESS_TOKEN not in repr(access_token_auth)
    assert CLIENT_SECRET not in repr(access_token_auth)

    ropc_auth = OAuth2ResourceOwnerPasswordAuth(client, username="my_username", password=USER_PASSWORD)
    assert USER_PASSWORD not in repr(ropc_auth)

    code_auth = OAuth2AuthorizationCodeAuth(client, AUTHORIZATION_CODE)
    assert AUTHORIZATION_CODE not in repr(code_auth)


def test_id_token_not_leaked_in_repr() -> None:
    sig_jwk = Jwk.generate(alg="HS256")
    id_token = Jwt.sign(
        {"iss": "https://as.local", "sub": "user", "aud": "client_id"},
        sig_jwk,
    )
    token = BearerToken(access_token=ACCESS_TOKEN, id_token=str(id_token))
    assert str(id_token) not in repr(token)
