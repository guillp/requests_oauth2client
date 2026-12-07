"""Implements Metadata discovery documents URLS.

This is as defined in [RFC8615](https://datatracker.ietf.org/doc/html/rfc8615),
[RFC8414](https://datatracker.ietf.org/doc/html/rfc8414),
[RFC9728](https://datatracker.ietf.org/doc/html/rfc9728) and [OpenID Connect
Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).

"""

from __future__ import annotations

from posixpath import join
from typing import TYPE_CHECKING, Any

from yarl import URL

if TYPE_CHECKING:
    import requests


class InvalidProtectedResourceMetadata(ValueError):
    """Raised when a Protected Resource Metadata document is invalid."""

    def __init__(self, message: str, metadata: dict[str, Any]) -> None:
        super().__init__(f"Invalid protected resource metadata document: {message}")
        self.metadata = metadata


class WellKnownDocument:
    """Some well-known documents for use with RFC5785."""

    OPENID_CONFIGURATION = "openid-configuration"
    OAUTH_AUTHORIZATION_SERVER = "oauth-authorization-server"
    OAUTH_PROTECTED_RESOURCE = "oauth-protected-resource"


def well_known_uri(origin: str, name: str, *, at_root: bool = True) -> str:
    """Return the location of a well-known document on an origin url.

    See [RFC8615](https://datatracker.ietf.org/doc/html/rfc8615) and [OIDC
    Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).

    Args:
        origin: origin to use to build the well-known uri.
        name: document name to use to build the well-known uri.
        at_root: if `True`, assume the well-known document is at root level, as defined in [RFC8615](https://datatracker.ietf.org/doc/html/rfc8615).
            If `False`, assume the well-known location is per-directory, as defined in [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).

    Returns:
        the well-know uri, relative to origin, where the well-known document `name` should be found.

    """
    url = URL(origin)
    if at_root:
        return str(url.with_path(join(".well-known", url.path.lstrip("/"), name.lstrip("/"))))
    return str(url.with_path(join(url.path.lstrip("/"), ".well-known", name.lstrip("/"))))


def oidc_discovery_document_url(issuer: str) -> str:
    """Construct the OIDC discovery document url for a given `issuer`.

    Given an `issuer` identifier, return the standardised URL where the OIDC discovery document can
    be retrieved.

    The returned URL is biuilt as specified in [OpenID Connect Discovery
    1.0](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).

    Args:
        issuer: an OIDC Authentication Server `issuer`

    Returns:
        the standardised discovery document URL. Note that no attempt to fetch this document is
        made.

    """
    return well_known_uri(issuer, WellKnownDocument.OPENID_CONFIGURATION, at_root=False)


def oauth2_discovery_document_url(issuer: str) -> str:
    """Construct the standardised OAuth 2.0 discovery document url for a given `issuer`.

    Based an `issuer` identifier, returns the standardised URL where the OAuth20 server metadata can
    be retrieved.

    The returned URL is built as specified in
    [RFC8414](https://datatracker.ietf.org/doc/html/rfc8414).

    Args:
        issuer: an OAuth20 Authentication Server `issuer`

    Returns:
        the standardised discovery document URL. Note that no attempt to fetch this document is
        made.

    """
    return well_known_uri(issuer, WellKnownDocument.OAUTH_AUTHORIZATION_SERVER, at_root=True)


def oauth2_protected_resource_metadata_url(
    resource: str,
) -> str:
    """Construct the standardised OAuth 2.0 protected resource metadata url for a given `resource`.

    Based on a `resource` identifier, returns the standardised URL where the OAuth20 server metadata can
    be retrieved.

    The returned URL is built as specified in
    [RFC9728](https://datatracker.ietf.org/doc/html/rfc9728).

    Args:
        resource: an OAuth20 protected resource `resource`

    Returns:
        the standardised discovery document URL. Note that no attempt to fetch this document is
        made.

    """
    return well_known_uri(resource, WellKnownDocument.OAUTH_PROTECTED_RESOURCE, at_root=True)


def protected_resource_metadata_document_url(resource: str) -> str:
    """Construct the standardised Protected Resource Metadata document url for a given `resource`.

    Given a protected resource identifier, returns the standardised URL where its metadata can be
    retrieved, as specified in [RFC9728](https://datatracker.ietf.org/doc/html/rfc9728#section-3).

    Args:
        resource: a protected resource identifier (an `https` URL without fragment).

    Returns:
        the standardised protected resource metadata document URL. Note that no attempt to fetch
        this document is made.

    """
    url = URL(resource)
    path = url.path.lstrip("/")
    well_known_path = (
        join(".well-known", "oauth-protected-resource", path)
        if path
        else join(".well-known", "oauth-protected-resource")
    )
    return str(url.with_path(well_known_path))


def fetch_protected_resource_metadata(session: requests.Session, resource: str, *, timeout: int = 10) -> dict[str, Any]:
    """Fetch and validate the Protected Resource Metadata document for a given `resource`.

    The metadata document is retrieved from the URL built by
    [protected_resource_metadata_document_url()][requests_oauth2client.discovery.protected_resource_metadata_document_url],
    as specified in [RFC9728](https://datatracker.ietf.org/doc/html/rfc9728#section-3).

    The `resource` metadata parameter value MUST be identical to the `resource` identifier used to
    build the metadata URL; if it is not, an error is raised.

    Args:
        session: the [requests.Session][] to use to fetch the metadata document.
        resource: a protected resource identifier (an `https` URL without fragment).
        timeout: a timeout value for the call.

    Returns:
        the protected resource metadata document, as a `dict`.

    Raises:
        InvalidProtectedResourceMetadata: if the `resource` metadata value does not match the
            requested resource identifier.
        requests.HTTPError: if an error happens while fetching the document.

    """
    url = URL(resource)
    if url.scheme != "https" or url.fragment:
        msg = f"resource identifier must be an https URL without fragment: {resource}"
        raise InvalidProtectedResourceMetadata(msg, {})
    metadata_url = protected_resource_metadata_document_url(resource)
    response = session.get(metadata_url, timeout=timeout)
    response.raise_for_status()
    metadata: dict[str, Any] = response.json()
    if metadata.get("resource") != resource:
        msg = f"received '{metadata.get('resource')}', expected '{resource}'"
        raise InvalidProtectedResourceMetadata(msg, metadata)
    return metadata
