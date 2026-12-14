"""The golden cases through the gate's real listeners: the Check API over gRPC and JSON (with and without
`replaces_params`), ext_mcp and ext_authz agree on every verdict and its agent text, and Approvals sees the exact
params bytes the gateway received."""

from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.fixtures.certs import TlsFiles, tls_files
from tests.fixtures.scripted_requests import Script
from tests.gate.cases import CASES, Case, approvals_calls, expected
from tests.gate.expect import assert_allowed, assert_denied, assert_ext_mcp_shows
from tests.gate.harness import (
    WAIT_TOOL,
    Gate,
    authz_request,
    check_grpc,
    check_json,
    check_request,
    ext_authz,
    ext_mcp,
    mcp_request,
    running_gate,
    tools_call,
)
from tests.gate.v1_client import CapabilityFiltered, from_json, read_verdict
from tool_approvals.contract.check.v1 import check_pb2
from tool_approvals.gate.core.check import CapabilitiesRefused, CheckVerdict, Pass, Pending
from tool_approvals.gate.core.wording import agent_text


@pytest.fixture
def tls(tmp_path: Path) -> TlsFiles:
    return tls_files(tmp_path, ["localhost"])


def _on_the_wire(verdict: CheckVerdict) -> CheckVerdict | CapabilityFiltered:
    """What a Check API caller reads back: a Pending's exempt forms, the names a filter would cut, and who the wait
    route's caller is (which it attested itself) are not among its fields."""
    match verdict:
        case Pending():
            return replace(verdict, exemptions=())
        case CapabilitiesRefused():
            return CapabilityFiltered()
        case Pass():
            return replace(verdict, attested=None)
        case _:
            return verdict


def _check_request(case: Case, replaces_params: bool) -> check_pb2.CheckRequest:
    return check_request(case.params, replaces_params=replaces_params, principal=case.principal, server=case.server)


async def _over_check_grpc(gate: Gate, case: Case, replaces_params: bool) -> None:
    response = await check_grpc(gate, _check_request(case, replaces_params))
    verdict = expected(case, replaces_params=replaces_params)
    assert read_verdict(response) == _on_the_wire(verdict)
    assert response.agent_text == agent_text(verdict, WAIT_TOOL)


async def _over_check_json(gate: Gate, case: Case, replaces_params: bool) -> None:
    reply = await check_json(gate, _check_request(case, replaces_params))
    assert reply.status_code == 200
    assert reply.headers["content-type"] == "application/json"
    response = from_json(reply.text)
    verdict = expected(case, replaces_params=replaces_params)
    assert read_verdict(response) == _on_the_wire(verdict)
    assert response.agent_text == agent_text(verdict, WAIT_TOOL)


async def _over_ext_mcp(gate: Gate, case: Case, replaces_params: bool) -> None:
    assert_ext_mcp_shows(
        await ext_mcp(gate, mcp_request(case.params, server=case.server, principal=case.principal)),
        expected(case, replaces_params=True),
    )


async def _over_ext_authz(gate: Gate, case: Case, replaces_params: bool) -> None:
    response = await ext_authz(
        gate, authz_request(tools_call(case.params, b"7"), principal=case.principal, server=case.server)
    )
    verdict = expected(case, replaces_params=False)
    if isinstance(verdict, Pass):
        assert_allowed(response, verdict.attested)
    else:
        assert_denied(response, verdict, b"" if case.unreadable else b"7")


# Each mapping, and whether it can replace params: agentgateway's ext_mcp can (`mutated`), Envoy's ext_authz cannot
# (it changes headers, never the body), a Check API caller can when it says so (`replaces_params`).
MAPPINGS: Final[dict[str, tuple[Callable[[Gate, Case, bool], Awaitable[None]], bool]]] = {
    "check-grpc": (_over_check_grpc, False),
    "check-json": (_over_check_json, False),
    "check-grpc-replacing": (_over_check_grpc, True),
    "check-json-replacing": (_over_check_json, True),
    "ext_mcp": (_over_ext_mcp, True),
    "ext_authz": (_over_ext_authz, False),
}


@pytest.mark.parametrize("mapping", MAPPINGS)
@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
async def test_golden_case(case: Case, mapping: str, tls: TlsFiles) -> None:
    over, replaces_params = MAPPINGS[mapping]
    script = Script(claim=list(case.claim), request=list(case.request), delay=case.delay)
    async with running_gate(script, tls, case.budget, case.capability_filter) as gate:
        await over(gate, case, replaces_params)
    assert script.calls == approvals_calls(case, replaces_params=replaces_params)
