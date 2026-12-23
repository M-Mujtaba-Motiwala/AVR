import pytest

from app import chain, config


def test_w3_uses_basic_auth_when_configured(monkeypatch):
    monkeypatch.setattr(config, "RPC_AUTH_USERNAME", "rpc-user")
    monkeypatch.setattr(config, "RPC_AUTH_PASSWORD", "rpc-password")

    web3 = chain._w3("https://rpc.example")

    assert web3.provider._request_kwargs == {
        "timeout": 30,
        "auth": ("rpc-user", "rpc-password"),
    }


def test_w3_keeps_auth_disabled_without_credentials(monkeypatch):
    monkeypatch.setattr(config, "RPC_AUTH_USERNAME", None)
    monkeypatch.setattr(config, "RPC_AUTH_PASSWORD", None)

    web3 = chain._w3("https://rpc.example")

    assert web3.provider._request_kwargs == {"timeout": 30}


def test_w3_rejects_partial_basic_auth_configuration(monkeypatch):
    monkeypatch.setattr(config, "RPC_AUTH_USERNAME", "rpc-user")
    monkeypatch.setattr(config, "RPC_AUTH_PASSWORD", None)

    with pytest.raises(chain.ChainError, match="requires both username and password"):
        chain._w3("https://rpc.example")


def test_chain_info_reports_the_configured_rpc_endpoint(monkeypatch):
    class DisconnectedWeb3:
        @staticmethod
        def is_connected():
            return False

    monkeypatch.setattr(chain, "_w3", lambda rpc_url=None: DisconnectedWeb3())

    with pytest.raises(
        chain.ChainError,
        match=r"configured RPC endpoint at https://rpc\.example",
    ):
        chain.chain_info("https://rpc.example")
