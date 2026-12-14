"""Each command's view of the reference file: its sections in kernel types, its own secrets and no other's."""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

from tool_approvals.config.file import load
from tool_approvals.config.views import (
    ExemptionView,
    ListenerView,
    NameMatcher,
    RuleView,
    TlsView,
    WaitRouteView,
    WebAppIconView,
    WebAppView,
    approvals_view,
    gate_view,
    migrate_view,
    wait_view,
)
from tool_approvals.kernel.capabilities import CapabilityFilter, NameFilter
from tool_approvals.kernel.methods import Method
from tool_approvals.kernel.names import AssuranceName, RequirementName, ServerName, SurfaceName
from tool_approvals.kernel.requirements import Floor, GroupRef, Requirement, SurfaceRule
from tool_approvals.kernel.whitelists import ArgumentSpec, Value, ValueKind, Whitelist

EXAMPLE = Path(__file__).parents[2] / "examples" / "config.yaml"
SESSION_KEY = b"s" * 32
FORM_KEY = b"f" * 40
# The example's channel secrets, which approvals serve resolves from the environment.
CHANNEL_ENV = {
    "NOTICES_SIGNING_SECRET": "whsec_bm90aWNlcy1zaWduaW5nLWtleQ==",
    "AUDIT_SIGNING_SECRET": "whsec_YXVkaXQtc2lnbmluZy1rZXk=",
    "VAPID_PRIVATE_KEY": "not parsed by the view",
}


def _yaml() -> YAML:
    return YAML(typ="safe", pure=True)


def _example() -> Any:
    return _yaml().load(EXAMPLE)


def _write(tmp_path: Path, document: Any) -> Path:
    path = tmp_path / "config.yaml"
    _yaml().dump(document, path)
    return path


def _glob(pattern: str) -> NameMatcher:
    return NameMatcher(pattern, None, None)


# The configuration reference's exempting rule: deploy on builds, unasked in two forms.
_EXEMPTING_RULE: Any = {
    "server": {"regex": "builds|builds-eu"},
    "tool": ["deploy"],
    "require": "reviewed",
    "no_approval_when": [
        {
            "arguments": {
                "mode": {"values": ["dry-run", "plan"]},
                "target": {"regex": "[a-z][a-z0-9-]{0,62}", "optional": True},
                "verbose": {"values": [True, False, 3], "optional": True},
            }
        },
        {"arguments": {}},
    ],
}


def test_an_exempting_rule_reaches_the_gate_as_matchers_and_whitelists(tmp_path: Path) -> None:
    document = _example()
    document["gate"]["policy"]["rules"] = [_EXEMPTING_RULE]
    (rule,) = gate_view(load(_write(tmp_path, document)), {"GATE_APPROVALS_BEARER": "b"}).policy.rules
    assert rule.server.regex is not None
    assert rule.server.regex.source == "builds|builds-eu"
    assert [rule.server.matches(name) for name in ("builds", "builds-eu", "builds-e", "xbuilds")] == [
        True,
        True,
        False,
        False,
    ]
    assert rule.tool.matches("deploy")
    assert not rule.tool.matches("deploy2")
    first, empty = rule.exemptions
    assert list(first.whitelist.arguments) == ["mode", "target", "verbose"]  # file order
    assert first.whitelist.arguments["mode"] == ArgumentSpec(
        (Value(ValueKind.STR, "dry-run"), Value(ValueKind.STR, "plan")), None, optional=False
    )
    assert first.whitelist.arguments["target"] == ArgumentSpec((), "[a-z][a-z0-9-]{0,62}", optional=True)
    # YAML is read with strict types: true stays a boolean and 3 an integer, never collapsed into one another.
    assert first.whitelist.arguments["verbose"].values == (
        Value(ValueKind.BOOL, True),
        Value(ValueKind.BOOL, False),
        Value(ValueKind.INT, 3),
    )
    assert list(first.patterns) == ["target"]
    assert first.patterns["target"].matches("web-1")
    assert empty == ExemptionView(Whitelist({}), {})


_TASKS = "io.modelcontextprotocol/tasks"


@pytest.mark.parametrize(
    ("configured", "expected"),
    [
        (
            {"capabilities": {"deny": ["sampling"]}, "extensions": {"deny": [_TASKS]}},
            CapabilityFilter(NameFilter(frozenset({"sampling"}), False), NameFilter(frozenset({_TASKS}), False)),
        ),
        (
            {"capabilities": {"allow": ["elicitation", "Elicitation"]}},
            CapabilityFilter(NameFilter(frozenset({"elicitation", "Elicitation"}), True), None),
        ),
        ({"extensions": {"allow": []}}, CapabilityFilter(None, NameFilter(frozenset(), True))),  # cuts every one
    ],
    ids=["deny both", "allow capabilities", "allow no extension"],
)
def test_the_capability_filter_reaches_the_gate(configured: Any, expected: CapabilityFilter, tmp_path: Path) -> None:
    document = _example()  # it runs Envoy too: a filter beside a gateway that cannot cut is no error
    assert "ext_authz" in document["gate"]
    document["gate"]["client_capabilities"] = configured
    view = gate_view(load(_write(tmp_path, document)), {"GATE_APPROVALS_BEARER": "b"})
    assert view.capability_filter == expected


def test_a_name_matcher_is_exactly_one_form() -> None:
    with pytest.raises(ValueError, match="exactly one"):
        NameMatcher("*", frozenset({"a"}), None)
    with pytest.raises(ValueError, match="exactly one"):
        NameMatcher(None, None, None)


def test_the_gate_view_mirrors_its_sections() -> None:
    view = gate_view(load(EXAMPLE), {"GATE_APPROVALS_BEARER": "gate-bearer"})
    assert view.health == ListenerView("0.0.0.0", 8081, None)  # noqa: S104 - a listen address, not a bind-all bug
    assert view.check_budget == timedelta(seconds=5)
    assert view.drain == timedelta(seconds=5)
    assert view.approvals.bearer == "gate-bearer"
    assert view.approvals.address == "dns:///approvals.example.com:9443"
    assert view.approvals.ca == Path("/etc/tool-approvals/ca.pem")
    assert view.check_api is not None
    assert view.check_api.grpc is not None
    assert view.check_api.grpc.tls == TlsView(
        Path("/etc/tool-approvals/gate.pem"), Path("/etc/tool-approvals/gate-key.pem"), None
    )
    assert view.ext_mcp is not None
    assert view.ext_mcp.hook_timeout == timedelta(seconds=10)
    assert view.ext_authz is not None
    assert view.ext_authz.principal_path == ("envoy.filters.http.jwt_authn", "payload", "sub")
    assert view.ext_authz.server_key == "server"
    assert view.policy.rules == (
        RuleView(_glob("files"), _glob("delete_*"), RequirementName("reviewed"), ()),
        RuleView(_glob("billing"), _glob("*"), RequirementName("reviewed"), ()),
        RuleView(_glob("*"), _glob("read_*"), None, ()),
    )
    assert view.policy.default is None
    assert view.requirements == {RequirementName("reviewed")}
    assert view.capability_filter is None  # nothing is filtered unless the operator says so
    assert view.wait_route == WaitRouteView(ServerName("approvals-wait"), "x-approvals-principal")
    assert [entry.name for entry in view.registry] == [
        "gateway-hook",
        "gate",
        "wait-server",
        "gateway-wait-route",
        "ticketing",
        "auditor",
    ]
    assert view.registry[0].grants == {Method.CHECK}
    assert view.registry[0].bearer_sha256 == bytes.fromhex(
        "1f0b6c6e2a2d4b5f8e9a0c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f7"
    )


def test_the_wait_view_needs_no_secret_without_approvals(tmp_path: Path) -> None:
    document = _example()
    del document["wait"]["approvals"]
    view = wait_view(load(_write(tmp_path, document)), {})
    assert view.approvals is None
    assert view.tool == "approval_wait"
    assert view.max_hold == timedelta(minutes=15)
    assert view.task_poll_interval == timedelta(seconds=5)
    assert view.tasks is True  # Wait Tasks served by default
    assert view.registry[3].grants == {Method.WAIT_CALL}


def test_an_operator_can_turn_wait_tasks_off(tmp_path: Path) -> None:
    document = _example()
    document["wait"]["tasks"] = "disabled"
    assert wait_view(load(_write(tmp_path, document)), {"WAIT_APPROVALS_BEARER": "b"}).tasks is False


def test_the_wait_view_resolves_only_its_own_credential() -> None:
    view = wait_view(load(EXAMPLE), {"WAIT_APPROVALS_BEARER": "wait-bearer"})
    assert view.approvals is not None
    assert view.approvals.bearer == "wait-bearer"


def _approvals_document(tmp_path: Path) -> Any:
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "dsn").write_text("postgresql://approvals@db.example.com/approvals\n")
    (secrets / "session").write_bytes(SESSION_KEY)
    (secrets / "form").write_bytes(FORM_KEY + b"\n")
    document = _example()
    approvals = document["approvals"]
    approvals["database"]["dsn"] = {"file": str(secrets / "dsn")}
    approvals["idp"]["client_secret"] = {"env": "IDP_SECRET"}
    approvals["desk"]["session_key"] = {"file": str(secrets / "session")}
    approvals["desk"]["form_key"] = {"file": str(secrets / "form")}
    return document


def test_the_approvals_view_resolves_its_secrets_and_kernel_values(tmp_path: Path) -> None:
    view = approvals_view(
        load(_write(tmp_path, _approvals_document(tmp_path))), {"IDP_SECRET": "idp-secret", **CHANNEL_ENV}
    )
    assert view.database.dsn == "postgresql://approvals@db.example.com/approvals"  # one trailing newline dropped
    assert view.database.lock_timeout == timedelta(seconds=1)
    assert view.idp.client_secret == "idp-secret"  # noqa: S105 - a test value
    assert view.idp.groups_claim == "groups"
    assert view.desk.session_key == SESSION_KEY
    assert view.desk.form_key == FORM_KEY
    desk = SurfaceRule(SurfaceName("desk"), AssuranceName("passkey"), binds_digest=True)
    assert view.desk.surface == desk
    ticketing = SurfaceRule(SurfaceName("ticketing"), AssuranceName("passkey"), binds_digest=True)
    assert view.surfaces == {SurfaceName("desk"): desk, SurfaceName("ticketing"): ticketing}
    assert view.integrated == {SurfaceName("ticketing"): ticketing}
    assert view.scale.rank(AssuranceName("password")) == 0
    assert view.scale.level_of_acr("urn:example:acr:passkey") == "passkey"
    assert view.floor == Floor(AssuranceName("passkey"), timedelta(minutes=5))
    assert view.requirements == {
        RequirementName("reviewed"): Requirement(
            name=RequirementName("reviewed"),
            approver_groups=frozenset({GroupRef("groups", "approvers")}),
            allowed_surfaces=frozenset({SurfaceName("desk"), SurfaceName("ticketing")}),
            min_assurance=AssuranceName("passkey"),
            max_sign_in_age=timedelta(minutes=3),
            answer_deadline=timedelta(hours=2),
            use_window=timedelta(minutes=15),
        )
    }
    assert view.retention == timedelta(days=90)
    assert (view.caps.waiting_per_principal, view.caps.live_waits_per_principal) == (10, 10)
    assert view.approvers.tls is None
    assert view.requests.tls is not None


def test_the_desk_web_app_defaults_to_its_own_name_and_icons(tmp_path: Path) -> None:
    document = _approvals_document(tmp_path)
    del document["approvals"]["desk"]["web_app"]
    view = approvals_view(load(_write(tmp_path, document)), {"IDP_SECRET": "idp-secret", **CHANNEL_ENV})
    assert view.desk.web_app == WebAppView("Approvals", ())


def test_the_desk_web_app_reads_each_icon_file_as_it_is(tmp_path: Path) -> None:
    document = _approvals_document(tmp_path)
    icon = tmp_path / "icon.svg"
    icon.write_bytes(b"<svg/>\n")  # an icon's trailing line break is its own, unlike a secret's
    document["approvals"]["desk"]["web_app"] = {
        "name": "Example Approvals",
        "icons": [{"file": str(icon), "sizes": "any", "type": "image/svg+xml"}],
    }
    view = approvals_view(load(_write(tmp_path, document)), {"IDP_SECRET": "idp-secret", **CHANNEL_ENV})
    assert view.desk.web_app == WebAppView("Example Approvals", (WebAppIconView(b"<svg/>\n", "any", "image/svg+xml"),))


def test_migrate_reads_only_the_database_secret(tmp_path: Path) -> None:
    document = _approvals_document(tmp_path)
    # The IdP secret is unset and the desk keys unreadable: migrate never resolves them.
    document["approvals"]["desk"]["session_key"] = {"file": str(tmp_path / "absent")}
    view = migrate_view(load(_write(tmp_path, document)), {})
    assert view.database.dsn == "postgresql://approvals@db.example.com/approvals"


def test_defaults_fill_what_the_file_leaves_out(tmp_path: Path) -> None:
    document = _example()
    del document["gate"]["check_budget"]
    del document["gate"]["ext_mcp"]["hook_timeout"]
    del document["gate"]["ext_authz"]["server_key"]
    document["gate"]["policy"]["rules"] = [{"require": "reviewed"}]
    view = gate_view(load(_write(tmp_path, document)), {"GATE_APPROVALS_BEARER": "b"})
    assert view.check_budget == timedelta(seconds=5)
    assert view.ext_mcp is not None
    assert view.ext_mcp.hook_timeout == timedelta(seconds=10)
    assert view.ext_authz is not None
    assert view.ext_authz.server_key == "server"
    assert view.policy.rules == (RuleView(_glob("*"), _glob("*"), RequirementName("reviewed"), ()),)


CERT_SHA256 = "5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"


@pytest.mark.parametrize(
    ("entry", "listener"),
    [
        (0, ("gate", "check_api", "grpc")),
        (0, ("gate", "check_api", "json")),
        (0, ("gate", "ext_mcp", "listener")),
        (0, ("gate", "ext_authz", "listener")),
        (3, ("wait", "listeners", "mcp")),
    ],
)
def test_a_client_certificate_entry_loads_where_a_listener_serving_its_grant_asks_for_one(
    tmp_path: Path, entry: int, listener: tuple[str, ...]
) -> None:
    document = _example()
    document["registry"][entry]["credential"] = {"client_cert_sha256": CERT_SHA256.upper()}
    node = document
    for key in listener:
        node = node[key]
    node["tls"]["client_ca"] = "/etc/tool-approvals/gateway-ca.pem"
    cfg = load(_write(tmp_path, document))
    env = {"GATE_APPROVALS_BEARER": "gate-bearer", "WAIT_APPROVALS_BEARER": "wait-bearer"}
    view = gate_view(cfg, env) if listener[0] == "gate" else wait_view(cfg, env)
    certified = view.registry[entry]
    assert certified.bearer_sha256 is None
    assert certified.client_cert_sha256 == bytes.fromhex(CERT_SHA256)
    assert view.registry[1].bearer_sha256 is not None
    assert view.registry[1].client_cert_sha256 is None
