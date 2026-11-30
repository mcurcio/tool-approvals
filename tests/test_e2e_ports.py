"""The e2e stack publishes every port the harness dials, from stack.PUBLISHED alone. Not under tests/e2e: it renders
and reads files only and runs in the unit run, image or not."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from ruamel.yaml import YAML

from tests.e2e import agentgateway, stack
from tests.e2e.agents import AUDIENCE, WAITER_AUDIENCE

_YAML = YAML(typ="safe", pure=True)


def _listener_ports(section: object) -> Iterator[int]:
    """Every listener port under `section` of the service configuration (a mapping naming a host and a port)."""
    if isinstance(section, dict):
        if "host" in section and "port" in section:
            yield section["port"]
        for value in section.values():
            yield from _listener_ports(value)


def test_compose_yaml_publishes_nothing_itself() -> None:
    services = _YAML.load(stack.COMPOSE_FILE)["services"]
    assert {name: service["ports"] for name, service in services.items() if "ports" in service} == {}
    assert set(stack.PUBLISHED) <= set(services)


def test_the_rendered_ports_file_publishes_every_port_the_harness_dials(tmp_path: Path) -> None:
    rendered = stack.render(tmp_path, guardrails=True)
    services = _YAML.load(rendered.directory / stack.PORTS_FILE)["services"]
    published = {name: [entry.rpartition(":")[2] for entry in service["ports"]] for name, service in services.items()}
    assert published == {
        **{name: [str(port) for port in ports] for name, ports in stack.PUBLISHED.items()},
        "approvals": [str(port) for port in (*stack.PUBLISHED["approvals"], stack.APPROVALS_DESK_PORT)],
    }
    assert services["approvals"]["ports"][-1] == f"127.0.0.1:{rendered.desk_port}:{stack.APPROVALS_DESK_PORT}"


def test_every_answers_api_listener_is_published_with_tls(tmp_path: Path) -> None:
    # An integrated surface on the host dials both bindings; each carries the surface's bearer, so each has tls.
    rendered = stack.render(tmp_path, guardrails=True)
    listeners = _YAML.load(rendered.directory / "mounted" / "config.yaml")["approvals"]["listeners"]
    answers = {name: listeners[name] for name in ("answers_grpc", "answers_json")}
    assert {listener["port"] for listener in answers.values()} == set(stack.PUBLISHED["approvals"])
    assert all("tls" in listener for listener in answers.values())


def test_every_gate_listener_but_health_is_published(tmp_path: Path) -> None:
    # The host dials each: a Check API caller both bindings, the relays both hooks. Health is the container's own.
    rendered = stack.render(tmp_path, guardrails=True)
    gate = _YAML.load(rendered.directory / "mounted" / "config.yaml")["gate"]
    listeners = set(_listener_ports(gate)) - {stack.HEALTH_PORT}
    assert listeners == set(stack.PUBLISHED["gate"])


async def test_compose_refuses_a_port_it_does_not_publish(tmp_path: Path) -> None:
    compose = stack.Compose(tmp_path, "unused")
    with pytest.raises(stack.ComposeError, match="not in PUBLISHED"):
        await compose.port("gate", stack.HEALTH_PORT)


def test_the_waiter_route_is_the_wait_target_alone_for_the_waiter_audience(tmp_path: Path) -> None:
    rendered = stack.render(tmp_path, guardrails=True)
    binds = _YAML.load(rendered.directory / "mounted" / "agentgateway.yaml")["binds"]
    (agents_bind,) = [bind for bind in binds if bind["port"] == agentgateway.PORT]
    (waiter_bind,) = [bind for bind in binds if bind["port"] == agentgateway.WAITER_PORT]
    ((agents_route,),) = [listener["routes"] for listener in agents_bind["listeners"]]
    ((route,),) = [listener["routes"] for listener in waiter_bind["listeners"]]
    (backend,) = route["backends"]
    agents_wait = [t for t in agents_route["backends"][0]["mcp"]["targets"] if t["name"] == stack.WAIT_SERVER]
    assert backend["mcp"]["targets"] == agents_wait  # the same wait target, and nothing else
    (provider,) = route["policies"]["jwtAuth"]["providers"]
    assert provider["audiences"] == [WAITER_AUDIENCE]
    assert agents_route["policies"]["jwtAuth"]["providers"][0]["audiences"] == [AUDIENCE]
    assert route["policies"]["transformations"] == {"request": {"remove": [stack.PRINCIPAL_HEADER]}}
    assert "mcpGuardrails" not in route["policies"]
