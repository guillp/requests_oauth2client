from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from requests_oauth2client import (
    InvalidProtectedResourceMetadata,
    fetch_protected_resource_metadata,
    oauth2_discovery_document_url,
    oauth2_protected_resource_metadata_url,
    oidc_discovery_document_url,
    protected_resource_metadata_document_url,
    well_known_uri,
)

if TYPE_CHECKING:
    import requests

    from tests.utils import RequestsMocker


def test_well_known_uri() -> None:
    assert well_known_uri("http://www.example.com", "example") == "http://www.example.com/.well-known/example"
    assert well_known_uri("http://www.example.com/", "example") == "http://www.example.com/.well-known/example"

    assert well_known_uri("http://www.example.com/foo", "example") == "http://www.example.com/.well-known/foo/example"
    assert well_known_uri("http://www.example.com/foo/", "example") == "http://www.example.com/.well-known/foo/example"

    assert (
        well_known_uri("http://www.example.com/foo/bar", "example")
        == "http://www.example.com/.well-known/foo/bar/example"
    )
    assert (
        well_known_uri("http://www.example.com/foo/bar/", "example")
        == "http://www.example.com/.well-known/foo/bar/example"
    )

    assert well_known_uri("http://www.example.com", "/example") == "http://www.example.com/.well-known/example"
    assert (
        well_known_uri("http://www.example.com/foo/bar", "/example")
        == "http://www.example.com/.well-known/foo/bar/example"
    )


def test_oidc_discovery() -> None:
    assert oidc_discovery_document_url("https://issuer.com") == "https://issuer.com/.well-known/openid-configuration"
    assert (
        oidc_discovery_document_url("https://issuer.com/oidc")
        == "https://issuer.com/oidc/.well-known/openid-configuration"
    )
    assert (
        oidc_discovery_document_url("https://issuer.com/oidc/")
        == "https://issuer.com/oidc/.well-known/openid-configuration"
    )


def test_oauth20_discovery() -> None:
    assert (
        oauth2_discovery_document_url("https://issuer.com")
        == "https://issuer.com/.well-known/oauth-authorization-server"
    )
    assert (
        oauth2_discovery_document_url("https://issuer.com/oauth2")
        == "https://issuer.com/.well-known/oauth2/oauth-authorization-server"
    )
    assert (
        oauth2_discovery_document_url("https://issuer.com/oauth2/")
        == "https://issuer.com/.well-known/oauth2/oauth-authorization-server"
    )


def test_protected_resource_metadata_url() -> None:
    assert (
        protected_resource_metadata_document_url("https://resource.example.com")
        == "https://resource.example.com/.well-known/oauth-protected-resource"
    )
    assert (
        protected_resource_metadata_document_url("https://resource.example.com/resource1")
        == "https://resource.example.com/.well-known/oauth-protected-resource/resource1"
    )
    assert (
        protected_resource_metadata_document_url("https://resource.example.com/resource1/")
        == "https://resource.example.com/.well-known/oauth-protected-resource/resource1/"
    )


def test_oauth2_protected_resource_metadata_url() -> None:
    assert (
        oauth2_protected_resource_metadata_url("https://resource.example.com")
        == "https://resource.example.com/.well-known/oauth-protected-resource"
    )
    assert (
        oauth2_protected_resource_metadata_url("https://resource.example.com/resource1")
        == "https://resource.example.com/.well-known/resource1/oauth-protected-resource"
    )


def test_fetch_protected_resource_metadata(
    requests_mock: RequestsMocker,
    session: requests.Session,
) -> None:
    resource = "https://resource.example.com/api"
    metadata_url = protected_resource_metadata_document_url(resource)
    metadata = {
        "resource": resource,
        "authorization_servers": ["https://as.example.com"],
        "scopes_supported": ["read", "write"],
        "bearer_methods_supported": ["header"],
    }
    requests_mock.get(metadata_url, json=metadata)

    assert fetch_protected_resource_metadata(session, resource) == metadata
    assert requests_mock.called_once


def test_fetch_protected_resource_metadata_mismatch(
    requests_mock: RequestsMocker,
    session: requests.Session,
) -> None:
    resource = "https://resource.example.com/api"
    metadata_url = protected_resource_metadata_document_url(resource)
    requests_mock.get(metadata_url, json={"resource": "https://attacker.example.com"})

    with pytest.raises(InvalidProtectedResourceMetadata):
        fetch_protected_resource_metadata(session, resource)


def test_fetch_protected_resource_metadata_invalid_resource(session: requests.Session) -> None:
    with pytest.raises(InvalidProtectedResourceMetadata):
        fetch_protected_resource_metadata(session, "http://resource.example.com")
    with pytest.raises(InvalidProtectedResourceMetadata):
        fetch_protected_resource_metadata(session, "https://resource.example.com#frag")
