"""This module implements OAuth 2.0 Client Authentication Methods.

An OAuth 2.0 Client must authenticate to the AS whenever it sends a request to the Token Endpoint, by including
appropriate credentials. This module contains helper classes and methods that implement the standardized and commonly
used Client Authentication Methods.

"""

from __future__ import annotations

import warnings
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs
from uuid import uuid4

import requests
import requests.auth
from attrs import field, frozen
from binapy import BinaPy
from jwskate import Jwk, Jwt, SignatureAlgs, SymmetricJwk, to_jwk

from requests_oauth2client.enums import JwtTypes

if TYPE_CHECKING:
    from collections.abc import Callable


class InvalidRequestForClientAuthentication(RuntimeError):
    """Raised when a request is not suitable for OAuth 2.0 client authentication."""

    def __init__(self, request: requests.PreparedRequest) -> None:
        super().__init__("This request is not suitabe for OAuth 2.0 client authentication.")
        self.request = request


@frozen
class BaseClientAuthenticationMethod(requests.auth.AuthBase):
    """Base class for all Client Authentication methods. This extends [requests.auth.AuthBase][].

    This base class checks that requests are suitable to add Client Authentication parameters to, and does not modify
    the request.

    """

    client_id: str

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        """Check that the request is suitable for Client Authentication.

        It checks:

        * that the method is `POST`
        * that the Content-Type is "application/x-www-form-urlencoded" or None

        Args:
            r: a [requests.PreparedRequest][]

        Returns:
            a [requests.PreparedRequest][], unmodified

        Raises:
            RuntimeError: if the request is not suitable for OAuth 2.0 Client Authentication

        """
        if r.method != "POST" or r.headers.get("Content-Type") not in (
            "application/x-www-form-urlencoded",
            None,
        ):
            raise InvalidRequestForClientAuthentication(r)
        return r


@frozen(init=False)
class ClientSecretBasic(BaseClientAuthenticationMethod):
    """Implement `client_secret_basic` authentication.

    With this method, the client sends its Client ID and Secret, in the HTTP `Authorization` header, with
    the `Basic` scheme, in each authenticated request to the Authorization Server.

    Args:
        client_id: Client ID
        client_secret: Client Secret

    Example:
        ```python
        from requests_oauth2client import ClientSecretBasic, OAuth2Client

        auth = ClientSecretBasic("my_client_id", "my_client_secret")
        client = OAuth2Client("https://url.to.the/token_endpoint", auth=auth)
        ```

    """

    client_secret: str = field(repr=False)

    def __init__(self, client_id: str, client_secret: str) -> None:
        self.__attrs_init__(
            client_id=client_id,
            client_secret=client_secret,
        )

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        """Add the appropriate `Authorization` header in each request.

        The Authorization header is formatted as such:
        `Authorization: Basic BASE64('<client_id:client_secret>')`

        Args:
            r: the request

        Returns:
            a [requests.PreparedRequest][] with the added Authorization header.

        """
        r = super().__call__(r)
        b64encoded_credentials = BinaPy(f"{self.client_id}:{self.client_secret}").to("b64").ascii()
        r.headers["Authorization"] = f"Basic {b64encoded_credentials}"
        return r


@frozen(init=False)
class ClientSecretPost(BaseClientAuthenticationMethod):
    """Implement `client_secret_post` client authentication method.

    With this method, the client inserts its client_id and client_secret in each authenticated
    request to the AS.

    Args:
        client_id: Client ID
        client_secret: Client Secret

    Example:
        ```python
        from requests_oauth2client import ClientSecretPost, OAuth2Client

        auth = ClientSecretPost("my_client_id", "my_client_secret")
        client = OAuth2Client("https://url.to.the/token_endpoint", auth=auth)
        ```

    """

    client_secret: str = field(repr=False)

    def __init__(self, client_id: str, client_secret: str) -> None:
        self.__attrs_init__(
            client_id=client_id,
            client_secret=client_secret,
        )

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        """Add the `client_id` and `client_secret` parameters in the request body.

        Args:
            r: a [requests.PreparedRequest][].

        Returns:
            a [requests.PreparedRequest][] with the added client credentials fields.

        """
        r = super().__call__(r)
        params = (
            parse_qs(r.body, strict_parsing=True, keep_blank_values=True)  # type: ignore[type-var]
            if isinstance(r.body, (str, bytes))
            else {}
        )
        params["client_id"] = [self.client_id]
        params["client_secret"] = [self.client_secret]
        r.prepare_body(params, files=None)
        return r


@frozen
class BaseClientAssertionAuthenticationMethod(BaseClientAuthenticationMethod):
    """Base class for assertion-based client authentication methods."""

    lifetime: int
    jti_gen: Callable[[], str]
    aud: str | None
    alg: str | None
    typ: str

    def client_assertion(self, audience: str) -> str:
        """Generate a Client Assertion for a specific audience.

        Args:
            audience: the audience to use for the `aud` claim of the generated Client Assertion.

        Returns:
            a Client Assertion, as `str`.

        """
        raise NotImplementedError

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        """Add a `client_assertion` field in the request body.

        Args:
            r: a [requests.PreparedRequest][].

        Returns:
            a [requests.PreparedRequest][] with the added `client_assertion` field.

        """
        r = super().__call__(r)
        audience: str | None
        if self.aud is not None:
            audience = self.aud
        else:
            audience = r.url
            warnings.warn(
                "No audience (`aud`) provided for the client assertion."
                " The target endpoint URL will be used as audience."
                " As per RFC 10070, the AS Issuer identifier should be used as the sole `aud` value instead.",
                DeprecationWarning,
                stacklevel=2,
            )
        if audience is None:
            raise InvalidRequestForClientAuthentication(r)  # pragma: no cover
        params = (
            parse_qs(r.body, strict_parsing=True, keep_blank_values=True)  # type: ignore[type-var]
            if r.body
            else {}
        )
        client_assertion = self.client_assertion(audience)
        params["client_id"] = [self.client_id]
        params["client_assertion"] = [client_assertion]
        params["client_assertion_type"] = ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"]
        r.prepare_body(params, files=None)
        return r


@frozen(init=False)
class ClientSecretJwt(BaseClientAssertionAuthenticationMethod):
    """Implement `client_secret_jwt` client authentication method.

    With this method, the client generates a client assertion, then symmetrically signs it with its Client Secret.
    The assertion is then sent to the AS in a `client_assertion` field with each authenticated request.

    Args:
        client_id: the `client_id` to use.
        client_secret: the `client_secret` to use to sign generated Client Assertions.
        alg: the alg to use to sign generated Client Assertions.
        lifetime: the lifetime to use for generated Client Assertions.
        jti_gen: a function to generate JWT Token Ids (`jti`) for generated Client Assertions.
        aud: the audience value to use. If `None` (default), the endpoint URL will be used, but as per
            [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html), the AS Issuer identifier should be
            used as the sole `aud` value instead.

    Example:
        ```python
        from requests_oauth2client import OAuth2Client, ClientSecretJwt

        auth = ClientSecretJwt("my_client_id", "my_client_secret")
        client = OAuth2Client("https://url.to.the/token_endpoint", auth=auth)
        ```

    """

    client_secret: str = field(repr=False)

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        lifetime: int = 60,
        alg: str = SignatureAlgs.HS256,
        jti_gen: Callable[[], str] = lambda: str(uuid4()),
        aud: str | None = None,
        typ: str = JwtTypes.CLIENT_AUTHENTICATION_JWT,
    ) -> None:
        if aud is None:
            warnings.warn(
                "No audience (`aud`) provided for `ClientSecretJwt` authentication method."
                " The target endpoint URL will be used as audience."
                " It is recommended to provide the AS Issuer identifier as `aud` value,"
                " as required by RFC 10070.",
                stacklevel=2,
            )

        self.__attrs_init__(
            client_id=client_id,
            client_secret=client_secret,
            lifetime=lifetime,
            alg=alg,
            jti_gen=jti_gen,
            aud=aud,
            typ=typ,
        )

    def client_assertion(self, audience: str) -> str:
        """Generate a symmetrically signed Client Assertion.

        Assertion is signed with the `client_secret` as key and the `alg` passed at init time.

        Args:
            audience: the audience to use for the generated Client Assertion.

        Returns:
            a Client Assertion, as `str`.

        """
        iat = int(datetime.now(tz=timezone.utc).timestamp())
        exp = iat + self.lifetime
        jti = str(self.jti_gen())

        jwk = SymmetricJwk.from_bytes(self.client_secret.encode())

        jwt = Jwt.sign(
            claims={
                "iss": self.client_id,
                "sub": self.client_id,
                "aud": audience,
                "iat": iat,
                "exp": exp,
                "jti": jti,
            },
            key=jwk,
            alg=self.alg,
            typ=self.typ,
        )
        return str(jwt)


class InvalidClientAssertionSigningKeyOrAlg(ValueError):
    """Raised when the client assertion signing alg is not specified or invalid."""

    def __init__(self, alg: str | None) -> None:
        super().__init__("""\
An asymmetric private signing key, and an alg that is supported by the signing key is required.
It can be provided either:
- as part of the private `Jwk`, in the parameter 'alg'
- or passed as parameter `alg` when initializing a `PrivateKeyJwt`.
Examples of valid `alg` values and matching key type:
- 'RS256', 'RS512' (with a key of type RSA)
- 'ES256', 'ES512' (with a key of type EC)
The private key must include a Key ID (in its 'kid' parameter).
""")
        self.alg = alg


@frozen(init=False)
class PrivateKeyJwt(BaseClientAssertionAuthenticationMethod):
    """Implement `private_key_jwt` client authentication method.

    With this method, the client generates and sends a client_assertion, that is asymmetrically
    signed with a private key, on each direct request to the Authorization Server.

    The private key must be supplied as a [`jwskate.Jwk`][jwskate.jwk.Jwk] instance,
    or any key material that can be used to initialize one.

    Args:
        client_id: the `client_id` to use.
        private_jwk: the private key to use to sign generated Client Assertions.
        alg: the alg to use to sign generated Client Assertions.
        lifetime: the lifetime to use for generated Client Assertions.
        jti_gen: a function to generate JWT Token Ids (`jti`) for generated Client Assertions.
        aud: the audience value to use. If `None` (default), the endpoint URL will be used, but as per
            [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html), the AS Issuer identifier should be
            used as the sole `aud` value instead.

    Example:
        ```python
        from jwskate import Jwk
        from requests_oauth2client import OAuth2Client, PrivateKeyJwt

        # load your private key from wherever it is stored:
        with open("my_private_key.pem") as f:
            my_private_key = Jwk.from_pem(f.read(), password="my_private_key_password")

        auth = PrivateKeyJwt("my_client_id", my_private_key, alg="RS256")
        client = OAuth2Client("https://url.to.the/token_endpoint", auth=auth)
        ```

    """

    private_jwk: Jwk = field(repr=False)

    def __init__(
        self,
        client_id: str,
        private_jwk: Jwk | dict[str, Any] | Any,
        *,
        alg: str | None = None,
        lifetime: int = 60,
        jti_gen: Callable[[], str] = lambda: str(uuid4()),
        aud: str | None = None,
        typ: str = JwtTypes.CLIENT_AUTHENTICATION_JWT,
    ) -> None:
        private_jwk = to_jwk(private_jwk)

        alg = private_jwk.alg or alg
        if not alg:
            raise InvalidClientAssertionSigningKeyOrAlg(alg)

        if alg not in private_jwk.supported_signing_algorithms():
            raise InvalidClientAssertionSigningKeyOrAlg(alg)

        if not private_jwk.is_private or private_jwk.is_symmetric:
            raise InvalidClientAssertionSigningKeyOrAlg(alg)

        kid = private_jwk.get("kid")
        if not kid:
            raise InvalidClientAssertionSigningKeyOrAlg(alg)

        if aud is None:
            warnings.warn(
                "No audience (`aud`) provided for `PrivateKeyJwt` authentication method."
                " The target endpoint URL will be used as audience."
                " It is recommended to provide the AS Issuer identifier as `aud` value."
                " If you initialized an `OAuth2Client` without specifying its AS `issuer`,"
                " the `aud` value will default to the target endpoint URL at runtime.",
                stacklevel=2,
            )

        self.__attrs_init__(
            client_id=client_id,
            private_jwk=private_jwk,
            alg=alg,
            lifetime=lifetime,
            jti_gen=jti_gen,
            aud=aud,
            typ=typ,
        )

    def client_assertion(self, audience: str) -> str:
        """Generate a Client Assertion, asymmetrically signed with `private_jwk` as key.

        Args:
            audience: the audience to use for the generated Client Assertion.

        Returns:
            a Client Assertion.

        """
        iat = int(datetime.now(tz=timezone.utc).timestamp())
        exp = iat + self.lifetime
        jti = str(self.jti_gen())

        jwt = Jwt.sign(
            claims={
                "iss": self.client_id,
                "sub": self.client_id,
                "aud": audience,
                "iat": iat,
                "exp": exp,
                "jti": jti,
            },
            key=self.private_jwk,
            alg=self.alg,
            typ=self.typ,
        )
        return str(jwt)


@frozen
class PublicApp(BaseClientAuthenticationMethod):
    """Implement the `none` authentication method for public apps.

    This scheme is used for Public Clients, which do not have any secret credentials. Those only
    send their client_id to the Authorization Server.

    Example:
        ```python
        from requests_oauth2client import OAuth2Client, PublicApp

        auth = PublicApp("my_client_id")
        client = OAuth2Client("https://url.to.the/token_endpoint", auth=auth)
        ```

    """

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        """Add the `client_id` field in the request body.

        Args:
            r: a request.

        Returns:
            the request with the added `client_id` form field.

        """
        r = super().__call__(r)
        params = (
            parse_qs(r.body, strict_parsing=True, keep_blank_values=True)  # type: ignore[type-var]
            if r.body
            else {}
        )
        params["client_id"] = [self.client_id]
        r.prepare_body(params, files=None)
        return r


class UnsupportedClientCredentials(TypeError, ValueError):
    """Raised when unsupported client credentials are provided."""


def client_auth_factory(
    auth: requests.auth.AuthBase | tuple[str, str] | tuple[str, Jwk] | tuple[str, dict[str, Any]] | str | None,
    *,
    client_id: str | None = None,
    client_secret: str | None = None,
    private_key: Jwk | dict[str, Any] | None = None,
    audience: str | None = None,
    default_auth_handler: type[ClientSecretPost | ClientSecretBasic | ClientSecretJwt] = ClientSecretPost,
) -> requests.auth.AuthBase:
    """Initialize the appropriate Auth Handler based on the provided parameters.

    This initializes a `ClientAuthenticationMethod` subclass based on the provided parameters.

    Args:
        auth: can be:

            - a `requests.auth.AuthBase` instance (which will be used directly)
            - a tuple of (client_id, client_secret) which will be used to initialize an instance of
              `default_auth_handler`,
            - a tuple of (client_id, jwk), used to initialize a `PrivateKeyJwk` (`jwk` being an
              instance of `jwskate.Jwk` or a `dict`). Parameter `audience` must be provided in this case,
              with the target AS Issuer identifier as value.
            - a `client_id`, as `str`,
            - or `None`, to pass `client_id` and other credentials as dedicated parameters, see
              below.
        client_id: the Client ID to use for this client
        client_secret: the Client Secret to use for this client, if any (for clients using
            an authentication method based on a secret)
        private_key: the private key to use for private_key_jwt authentication method
        audience: the Audience value to use, which must be the Issuer identifier of the target AS.
        default_auth_handler: if a client_id and client_secret are provided, initialize an
            instance of this class with those 2 parameters.
            You can choose between `ClientSecretBasic`, `ClientSecretPost`, or `ClientSecretJwt`.

    Returns:
        an Auth Handler that will manage client authentication to the AS Token Endpoint or other
        backend endpoints.

    Raises:
        UnsupportedClientCredentials: if the provided parameters are not suitable to guess the
            desired authentication method.

    """
    if auth is not None and (client_id is not None or client_secret is not None or private_key is not None):
        msg = """\
Please use either `auth` parameter to provide an authentication method,
or use `client_id` and one of `client_secret` or `private_key`.
"""
        raise UnsupportedClientCredentials(msg)

    if isinstance(auth, str):
        client_id = auth
    elif isinstance(auth, requests.auth.AuthBase):
        return auth
    elif isinstance(auth, tuple) and len(auth) == 2:  # noqa: PLR2004
        client_id, credential = auth
        if isinstance(credential, (Jwk, dict)):
            private_key = credential
        elif isinstance(credential, str):
            client_secret = credential
        else:
            msg = f"This credential type is not supported: {type(credential)}"
            raise UnsupportedClientCredentials(msg)

    if client_id is None:
        msg = "A client_id must be provided."
        raise UnsupportedClientCredentials(msg)

    if private_key is not None:
        return PrivateKeyJwt(client_id, private_jwk=private_key, aud=audience)
    if client_secret is None:
        return PublicApp(str(client_id))

    return _secret_auth_handler(str(client_id), str(client_secret), audience, default_auth_handler)


def _secret_auth_handler(
    client_id: str,
    client_secret: str,
    audience: str | None,
    default_auth_handler: type[ClientSecretPost | ClientSecretBasic | ClientSecretJwt],
) -> requests.auth.AuthBase:
    if default_auth_handler is ClientSecretJwt and audience is not None:
        return ClientSecretJwt(client_id, client_secret, aud=audience)
    return default_auth_handler(client_id, client_secret)
