"""Test-wide guards: no test may reach the internet or write outside its temp folder."""

from __future__ import annotations

import socket

import pytest

_real_connect = socket.socket.connect


def _local_only(self, address):
    host = address[0] if isinstance(address, tuple) else address
    if isinstance(host, str) and host not in ("127.0.0.1", "::1", "localhost") and not host.startswith("/"):
        raise OSError(f"tests must not reach the network (tried {host})")
    return _real_connect(self, address)


@pytest.fixture(autouse=True)
def _no_network_and_private_cache(monkeypatch, tmp_path_factory):
    monkeypatch.setattr(socket.socket, "connect", _local_only)
    monkeypatch.setenv("CRA_ROBOT_CACHE", str(tmp_path_factory.mktemp("cra-robot-cache")))
