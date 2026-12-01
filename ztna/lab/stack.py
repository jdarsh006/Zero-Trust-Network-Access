"""Wiring of the six services, either as real HTTP services or in-process."""
from __future__ import annotations

from dataclasses import dataclass, field

from flask import Flask

from ..common.config import Settings
from ..common.transport import ServiceClient
from ..idp.app import create_app as idp_app
from ..pdp.app import create_app as pdp_app
from ..pep.app import create_app as pep_app
from ..pip.app import create_app as pip_app
from ..resources.file_service import create_app as files_app
from ..resources.research_api import create_app as research_app

SERVICES = ("idp", "pip", "pdp", "research-api", "file-service", "pep")


def http_client(settings: Settings, name: str) -> ServiceClient:
    return ServiceClient(name, base_url=settings.url(name), timeout=settings.http_timeout_s)


def build_service(name: str, settings: Settings, clients: dict[str, ServiceClient]) -> Flask:
    if name == "idp":
        return idp_app(settings)
    if name == "pip":
        return pip_app(settings)
    if name == "pdp":
        return pdp_app(settings, pip_client=clients.get("pip-for-pdp", clients["pip"]))
    if name == "research-api":
        return research_app(settings)
    if name == "file-service":
        return files_app(settings)
    if name == "pep":
        return pep_app(
            settings, idp=clients["idp"], pip=clients["pip"], pdp=clients["pdp"],
            upstreams={
                "research-api": clients["research-api"],
                "file-service": clients["file-service"],
                "pdp-admin": clients["pdp"],
                "idp-admin": clients["idp"],
            },
        )
    raise ValueError(f"unknown service {name}")


def build_http_app(name: str, settings: Settings) -> Flask:
    clients = {n: http_client(settings, n) for n in SERVICES}
    return build_service(name, settings, clients)


@dataclass
class InProcessStack:
    settings: Settings
    apps: dict[str, Flask] = field(default_factory=dict)
    clients: dict[str, ServiceClient] = field(default_factory=dict)


def build_inprocess(settings: Settings) -> InProcessStack:
    stack = InProcessStack(settings)
    for name in SERVICES:  # dependency order
        app = build_service(name, settings, stack.clients)
        app.config["PROPAGATE_EXCEPTIONS"] = False  # behave like the deployed service on errors
        stack.apps[name] = app
        stack.clients[name] = ServiceClient(name, app=app)
        if name == "pip":  # separate handle so tests can simulate the PDP losing the PIP
            stack.clients["pip-for-pdp"] = ServiceClient("pip", app=app)
    return stack
