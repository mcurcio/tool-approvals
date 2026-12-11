"""kernel.calls: the exact `arguments` bytes, the key allow-list, every refusal, and the Tasks rule (a `task` member
refused, a declaration cut out of the forwarded params, its postcondition)."""

import hashlib
import json
from collections.abc import Callable, Sequence
from typing import Any

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from tool_approvals.kernel import calls
from tool_approvals.kernel.calls import (
    ALLOWED_PARAMS_KEYS,
    CLIENT_CAPABILITIES_META_KEY,
    MAX_JSON_DEPTH,
    MAX_PARAMS_BYTES,
    TASKS_EXTENSION,
    CallIdentity,
    CallRejected,
    ParsedCall,
    RejectReason,
    declares_tasks,
    parse_call,
)
from tool_approvals.kernel.folding import lookalike_fold
from tool_approvals.kernel.names import Principal, ServerName, ToolName, is_ticket

PRINCIPAL = Principal("agent-1")
SERVER = ServerName("tools")

# Argument keys and strings never hold a NUL (test_malformed_params); st.text() already leaves out lone surrogates.
texts = st.text(st.characters(codec="utf-8", exclude_characters="\x00"))
json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | texts
    | st.just("arguments"),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(texts, children, max_size=4),
    max_leaves=12,
)
json_objects = st.dictionaries(texts | st.just("arguments"), json_values, max_size=4)
# Strings that would fool a scanner looking for the text "arguments" rather than the top-level key.
tricky_strings = st.text() | st.builds(
    lambda before, after: f'{before}"arguments":{{"x":1}}, "arguments": {after}',
    st.text(max_size=8),
    st.text(max_size=8),
)
# A NUL in a `_meta` key is MALFORMED (test_a_fold_variant_on_the_declaration_path_is_malformed).
meta_keys = tricky_strings.filter(lambda text: "\x00" not in text) | st.just("arguments")
metas = st.dictionaries(meta_keys, json_values | tricky_strings, max_size=4)
whitespace = st.sampled_from(["", " ", "\n", "\t ", "\r\n  "])


def _encode(members: list[tuple[str, object]], ws: str, ensure_ascii: bool) -> bytes:
    body = ",".join(
        f"{ws}{json.dumps(key)}{ws}:{ws}{json.dumps(value, ensure_ascii=ensure_ascii)}{ws}" for key, value in members
    )
    return f"{ws}{{{body}}}{ws}".encode()


@st.composite
def params_members(draw: st.DrawFn) -> list[tuple[str, object]]:
    name = draw(tricky_strings.filter(lambda text: text and "\x00" not in text) | st.just("arguments"))
    members: list[tuple[str, object]] = [("name", name)]  # empty, or a NUL in it: test_malformed_params
    if draw(st.booleans()):
        members.append(("arguments", draw(json_objects)))
    if draw(st.booleans()):
        members.append(("_meta", draw(metas)))
    return draw(st.permutations(members))


def _parsed(params: bytes) -> ParsedCall:
    result = parse_call(PRINCIPAL, SERVER, params)
    assert isinstance(result, ParsedCall), result
    return result


def _rejected(params: bytes) -> RejectReason:
    result = parse_call(PRINCIPAL, SERVER, params)
    assert isinstance(result, CallRejected), result
    return result.reason


@given(members=params_members(), ws=whitespace, ensure_ascii=st.booleans())
def test_arguments_are_the_exact_bytes_of_the_top_level_value(
    members: list[tuple[str, object]], ws: str, ensure_ascii: bool
) -> None:
    params = _encode(members, ws, ensure_ascii)
    assume(len(params) <= MAX_PARAMS_BYTES)
    parsed = _parsed(params)
    identity = parsed.identity
    fields = dict(members)
    assert identity.principal == PRINCIPAL
    assert identity.server == SERVER
    assert identity.tool == fields["name"]
    if "arguments" in fields:
        assert parsed.arguments == fields["arguments"]
        assert identity.arguments_json == json.dumps(fields["arguments"], ensure_ascii=ensure_ascii).encode()
        assert identity.arguments_json in params
    else:
        assert parsed.arguments == {}
        assert identity.arguments_json == b""


@given(members=params_members(), meta=metas, ws=whitespace)
def test_meta_never_changes_the_identity(members: list[tuple[str, object]], meta: object, ws: str) -> None:
    without_meta = [(k, v) for k, v in members if k != "_meta"]
    plain = _encode(without_meta, "", True)
    with_meta = _encode([*without_meta, ("_meta", meta)], ws, True)
    assume(len(with_meta) <= MAX_PARAMS_BYTES)
    assert _parsed(plain).identity == _parsed(with_meta).identity
    assert _parsed(plain).identity.fingerprint == _parsed(with_meta).identity.fingerprint


@given(
    first=json_objects,
    second=json_objects,
    first_indent=st.sampled_from([None, 0, 1, 2]),
    second_indent=st.sampled_from([None, 0, 1, 2]),
)
def test_the_identity_changes_with_any_argument_byte(
    first: dict[str, object], second: dict[str, object], first_indent: int | None, second_indent: int | None
) -> None:
    # Equal values written with different whitespace are different calls: the bytes are the identity.
    first_json = json.dumps(first, indent=first_indent)
    second_json = json.dumps(second, indent=second_indent)
    first_parsed = _parsed(f'{{"name": "t", "arguments": {first_json}}}'.encode())
    second_parsed = _parsed(f'{{"name": "t", "arguments": {second_json}}}'.encode())
    same_bytes = first_json == second_json
    assert (first_parsed.identity == second_parsed.identity) is same_bytes
    assert (first_parsed.identity.fingerprint == second_parsed.identity.fingerprint) is same_bytes


@given(arguments=json_objects.filter(bool), data=st.data())
def test_changing_any_argument_value_changes_the_identity(arguments: dict[str, object], data: st.DataObject) -> None:
    key = data.draw(st.sampled_from(sorted(arguments)))
    changed = {**arguments, key: data.draw(json_values.filter(lambda value: value != arguments[key]))}
    assume(json.dumps(changed) != json.dumps(arguments))  # 0 and 0.0, False and 0: equal in Python, not in JSON
    before = _parsed(json.dumps({"name": "t", "arguments": arguments}).encode()).identity
    after = _parsed(json.dumps({"name": "t", "arguments": changed}).encode()).identity
    assert before.fingerprint != after.fingerprint


@given(members=params_members(), key=st.text(), value=json_values)
def test_an_unknown_top_level_key_is_malformed(members: list[tuple[str, object]], key: str, value: object) -> None:
    assume(key not in ALLOWED_PARAMS_KEYS and key != "task")
    params = _encode([*members, (key, value)], "", True)
    assume(len(params) <= MAX_PARAMS_BYTES)
    assert _rejected(params) is RejectReason.MALFORMED


# ---- The Tasks rule: a `task` member is refused; a declaration is cut out of the forwarded params ----

_CAPS = CLIENT_CAPABILITIES_META_KEY
_ID = TASKS_EXTENSION


def _with_extensions(extensions: str) -> bytes:
    """Params with `extensions` (its exact text) declared, among odd whitespace, non-ASCII arguments and other
    `_meta` members, so a cut that moved any other byte would show."""
    return (
        '{ "name" : "a",\n "arguments" : {"s": "é€", "n": 1.50},  "_meta" : {"progressToken": 7, '
        f'"{_CAPS}" : {{"other": true, "extensions" : {extensions}}}, "z": [1]}} }}'
    ).encode()


@pytest.mark.parametrize(
    ("extensions", "cut"),
    [
        pytest.param('{ "io.modelcontextprotocol/tasks" : {} }', "{  }", id="only member"),
        pytest.param(
            '{"io.modelcontextprotocol/tasks": {}, "a/b": 1, "c/d": {"x": [1]}}',
            '{"a/b": 1, "c/d": {"x": [1]}}',
            id="first member",
        ),
        pytest.param(
            '{"a/b": 1,  "io.modelcontextprotocol/tasks": {"v": "}"}, "c/d": 2}', '{"a/b": 1,  "c/d": 2}', id="middle"
        ),
        pytest.param('{"a/b": 1,"io.modelcontextprotocol/tasks":{}}', '{"a/b": 1}', id="last member"),
        pytest.param('{"io.modelcontextprotocol\\/t\\u0061sks": {}, "a/b": 1}', '{"a/b": 1}', id="escaped member key"),
        pytest.param('["io.modelcontextprotocol/tasks"]', "[]", id="list once"),
        pytest.param(
            '["io.modelcontextprotocol/tasks", "a/b", "io.modelcontextprotocol/tasks"]', '["a/b"]', id="list twice"
        ),
        pytest.param('[ "a/b" , "io.modelcontextprotocol\\/tasks" ]', '[ "a/b" ]', id="list escaped"),
        pytest.param('[1, "io.modelcontextprotocol/tasks", {"k": []}]', '[1, {"k": []}]', id="list of mixed values"),
    ],
)
def test_a_tasks_declaration_is_cut_out_and_nothing_else_moves(extensions: str, cut: str) -> None:
    params = _with_extensions(extensions)
    parsed = _parsed(params)
    assert parsed.forward_params == _with_extensions(cut)
    again = _parsed(parsed.forward_params)
    assert again.forward_params is None
    assert (
        again.identity
        == parsed.identity
        == _parsed(b'{"name":"a","arguments" : {"s": "\xc3\xa9\xe2\x82\xac", "n": 1.50}}').identity
    )


def test_a_declaration_under_an_escaped_meta_key_is_cut() -> None:
    params = b'{"name": "a", "_m\\u0065ta": {"' + _CAPS.encode() + b'": {"extensions": ["' + _ID.encode() + b'"]}}}'
    expected = b'{"name": "a", "_m\\u0065ta": {"' + _CAPS.encode() + b'": {"extensions": []}}}'
    assert _parsed(params).forward_params == expected


@pytest.mark.parametrize(
    "meta",
    [
        pytest.param("{}", id="empty meta"),
        pytest.param('{"progressToken": "p"}', id="no capabilities"),
        pytest.param(f'{{"{_CAPS}": {{"extensions": {{"io.example/other": {{}}}}}}}}', id="another extension"),
        pytest.param(f'{{"{_CAPS}": {{"extensions": "{_ID}"}}}}', id="extensions a string"),
        pytest.param(f'{{"{_CAPS}": {{"extensions": null}}}}', id="extensions null"),
        pytest.param(f'{{"{_CAPS}": ["extensions", "{_ID}"]}}', id="capabilities a list"),
        pytest.param(f'{{"{_CAPS}": {{"extensions": {{"x": "{_ID}"}}}}}}', id="the id as a value"),
        pytest.param(f'{{"{_ID}": {{}}, "extensions": ["{_ID}"]}}', id="the id off the declaration path"),
        # Path keys are compared under the key fold only, not the lookalike fold (the design record, new question 2).
        pytest.param(
            '{"io.modelcontextprotocol\u2215clientCapabilities": {"extensions": []}}', id="path key, division slash"
        ),
    ],
)
def test_a_meta_declaring_nothing_is_forwarded_as_received(meta: str) -> None:
    parsed = _parsed(f'{{"name": "a", "_meta": {meta}}}'.encode())
    assert parsed.forward_params is None


@pytest.mark.parametrize(
    "meta",
    [
        pytest.param(f'{{"{_CAPS}": {{"extensions": {{}}, "Extensions": {{"{_ID}": {{}}}}}}}}', id="Extensions beside"),
        pytest.param(f'{{"{_CAPS}": {{"Extensions": ["{_ID}"]}}}}', id="Extensions alone"),
        pytest.param(f'{{"{_CAPS}": {{"ext\\u200bensions": ["{_ID}"]}}}}', id="extensions with a format character"),
        pytest.param(f'{{"{_CAPS}": {{"\\uff45xtensions": ["{_ID}"]}}}}', id="fullwidth extensions"),
        pytest.param('{"IO.modelcontextprotocol/clientCapabilities": {"extensions": []}}', id="capabilities case"),
        pytest.param(
            f'{{"{_CAPS}": {{}}, "io.modelcontextprotocol/clientcapabilities": {{}}}}', id="capabilities beside"
        ),
        pytest.param(f'{{"{_CAPS}": {{"extensions": {{"io.modelcontextprotocol/Tasks": {{}}}}}}}}', id="id case"),
        pytest.param(f'{{"{_CAPS}": {{"extensions": ["io.modelcontextprotocol/Tasks"]}}}}', id="id case, list"),
        pytest.param(f'{{"{_CAPS}": {{"extensions": ["{_ID}", "{_ID.upper()}"]}}}}', id="exact and variant ids"),
        pytest.param(
            f'{{"{_CAPS}": {{"extensions": {{"io.modelcontextprotocol/ta\\u00adsks": {{}}}}}}}}', id="id soft hyphen"
        ),
        pytest.param(
            f'{{"{_CAPS}": {{"extensions": {{"io.modelcontextprotocol/ tasks": {{}}}}}}}}', id="id lookalike, space"
        ),
        pytest.param(
            f'{{"{_CAPS}": {{"extensions": ["io.modelcontextprotocol/ tasks"]}}}}', id="id lookalike, space, list"
        ),
        pytest.param(
            f'{{"{_CAPS}": {{"extensions": {{"io.modelcontextprotocol\\u2215tasks": {{}}}}}}}}',
            id="id lookalike, division slash",
        ),
        pytest.param(
            f'{{"{_CAPS}": {{"extensions": ["io.modelcontextprotocol\u2215tasks"]}}}}',
            id="id lookalike, division slash, list",
        ),
        pytest.param(
            f'{{"{_CAPS}": {{"extensions": {{"io.modelcontextprotocol\u2044tasks": {{}}}}}}}}',
            id="id lookalike, fraction slash",
        ),
        pytest.param(
            f'{{"{_CAPS}": {{"extensions": ["io.modelcontextprotocol\\u2044tasks"]}}}}',
            id="id lookalike, fraction slash, list",
        ),
        pytest.param(
            f'{{"{_CAPS}": {{"extensions": ["io.modelcontextprotocol/tasks\\t"]}}}}', id="id lookalike, tab, list"
        ),
        pytest.param(f'{{"{_CAPS}": {{"extensions": {{"{_ID}\\u0000": {{}}}}}}}}', id="id NUL"),
        pytest.param(f'{{"{_CAPS}": {{"extensions": ["{_ID}\\udc80"]}}}}', id="id lone surrogate, list"),
        pytest.param(f'{{"{_CAPS}": {{"extensions\\u0000": ["{_ID}"]}}}}', id="extensions NUL"),
        pytest.param(f'{{"{_CAPS}\\u0000": {{"extensions": ["{_ID}"]}}}}', id="capabilities NUL"),
        pytest.param(f'{{"{_CAPS}\\ud800": {{"extensions": ["{_ID}"]}}}}', id="capabilities lone surrogate"),
    ],
)
def test_a_fold_variant_on_the_declaration_path_is_malformed(meta: str) -> None:
    assert _rejected(f'{{"name": "a", "_meta": {meta}}}'.encode()) is RejectReason.MALFORMED


@pytest.mark.parametrize(
    "params",
    [
        pytest.param(b'{"name": "a", "task": {"ttl": 60000}}', id="task member"),
        pytest.param(b'{"name": "a", "arguments": {}, "task": {}}', id="task member with arguments"),
        pytest.param(b'{"name": "a", "t\\u0061sk": {}}', id="escaped task member"),
        pytest.param(
            b'{"name": "a", "task": {}, "_meta": {"'
            + _CAPS.encode()
            + b'": {"extensions": ["'
            + _ID.encode()
            + b'"]}}}',
            id="task member beside a declaration",
        ),
    ],
)
def test_a_task_request_however_written_is_refused(params: bytes) -> None:
    assert _rejected(params) is RejectReason.TASK_REQUESTED


def test_other_client_capabilities_are_not_a_task_request() -> None:
    meta: object = {CLIENT_CAPABILITIES_META_KEY: {"extensions": {"io.modelcontextprotocol/other": {}}}}
    parsed = _parsed(_encode([("name", "x"), ("_meta", meta)], "", True))
    assert parsed.identity.tool == "x"
    assert parsed.forward_params is None


_RIGHT_SPLICE = calls._splice
_DECLARING = _with_extensions('{"a/b": 1, "io.modelcontextprotocol/tasks": {}}')


# Wrong splices, each a different way to fail the postcondition. The seam is the kernel's private `_splice`.
def _left_standing(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return text  # cuts nothing


def _moved_outside_meta(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return _RIGHT_SPLICE(text, items, cut).replace('"name" : "a"', '"name": "a"')


def _changed_the_arguments(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return _RIGHT_SPLICE(text, items, cut).replace('"n": 1.50', '"n": 1.5')


def _broke_the_json(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return text[: items[0].start] + "{" + text[items[-1].end :]


@pytest.mark.parametrize("splice", [_left_standing, _moved_outside_meta, _changed_the_arguments, _broke_the_json])
def test_a_cut_that_fails_its_postcondition_is_refused(
    splice: Callable[..., str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _parsed(_DECLARING).forward_params is not None
    monkeypatch.setattr(calls, "_splice", splice)
    assert _rejected(_DECLARING) is RejectReason.TASK_REQUESTED


# Other extension ids: none a lookalike of the Tasks id, and none holding a NUL (both refused on the path).
_OTHER_IDS = st.lists(
    st.text(max_size=12).filter(lambda text: lookalike_fold(text) != TASKS_EXTENSION and "\x00" not in text),
    max_size=3,
    unique=True,
)


@st.composite
def declarations(draw: st.DrawFn) -> bytes:
    """Params declaring Tasks in either form, among other ids, once or more (list form), escaped or not, placed
    anywhere, with odd whitespace around every item."""
    ws = draw(whitespace)
    escape = draw(st.booleans())

    def string(text: str) -> str:
        encoded = json.dumps(text, ensure_ascii=escape)
        return encoded.replace("/", "\\/") if escape else encoded

    others = draw(_OTHER_IDS)
    as_list = draw(st.booleans())
    ids = draw(st.permutations([*others, *[TASKS_EXTENSION] * (draw(st.integers(1, 3)) if as_list else 1)]))
    if as_list:
        container = f"[{ws}{f'{ws},{ws}'.join(string(i) for i in ids)}{ws}]"
    else:
        members = (f"{string(i)}{ws}:{ws}{json.dumps(draw(json_values))}" for i in ids)
        container = f"{{{ws}{f'{ws},{ws}'.join(members)}{ws}}}"
    meta_members = [
        f'"progressToken":{ws}1',
        f"{string(CLIENT_CAPABILITIES_META_KEY)}:{{{ws}{string('extensions')}:{container}}}",
    ]
    meta = "{" + f",{ws}".join(draw(st.permutations(meta_members))) + "}"
    top = [f'"name":{ws}"t"', f'"arguments":{ws}{json.dumps(draw(json_objects))}', f'"_meta":{ws}{meta}']
    return ("{" + ws + f",{ws}".join(draw(st.permutations(top))) + ws + "}").encode()


def _without_declarations(value: dict[str, object]) -> dict[str, object]:
    meta = dict(value["_meta"])  # type: ignore[call-overload]
    capabilities = dict(meta[CLIENT_CAPABILITIES_META_KEY])
    extensions = capabilities["extensions"]
    if isinstance(extensions, list):
        capabilities["extensions"] = [item for item in extensions if item != TASKS_EXTENSION]
    else:
        capabilities["extensions"] = {k: v for k, v in extensions.items() if k != TASKS_EXTENSION}
    return {**value, "_meta": {**meta, CLIENT_CAPABILITIES_META_KEY: capabilities}}


@given(params=declarations())
def test_every_cut_parses_with_the_same_identity_and_declares_nothing(params: bytes) -> None:
    assume(len(params) <= MAX_PARAMS_BYTES)
    parsed = _parsed(params)
    assert parsed.forward_params is not None
    again = _parsed(parsed.forward_params)
    assert again.forward_params is None
    assert again.identity == parsed.identity
    forwarded = json.loads(parsed.forward_params)
    assert not declares_tasks(forwarded["_meta"])
    assert forwarded == _without_declarations(json.loads(params))


@pytest.mark.parametrize(
    "params",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b'["name"]', id="array"),
        pytest.param(b'"name"', id="string"),
        pytest.param(b"{}", id="no name"),
        pytest.param(b'{"name": 1}', id="number name"),
        pytest.param(b'{"name": null}', id="null name"),
        pytest.param(b'{"name": ""}', id="empty name"),
        pytest.param(b'{"name": "\\ud800"}', id="lone surrogate name"),
        pytest.param(b'{"name": "a\\u0000b"}', id="NUL in name"),
        pytest.param(b'{"name": "a", "arguments": null}', id="null arguments"),
        pytest.param(b'{"name": "a", "arguments": []}', id="array arguments"),
        pytest.param(b'{"name": "a", "arguments": "{}"}', id="string arguments"),
        pytest.param(b'{"name": "a", "arguments": 1}', id="number arguments"),
        pytest.param(b'{"name": "a", "name": "b"}', id="duplicate top-level key"),
        pytest.param(b'{"name": "a", "na\\u006de": "b"}', id="escaped duplicate top-level key"),
        pytest.param(b'{"name": "a", "arguments": {"x": 1, "x": 2}}', id="duplicate nested key"),
        pytest.param(b'{"name": "a", "arguments": {"x": 1, "\\u0078": 2}}', id="escaped duplicate nested key"),
        pytest.param(b'{"name": "a", "arguments": {"y": [{"x": 1, "x": 1}]}}', id="duplicate deep key"),
        pytest.param(b'{"name": "a", "_meta": {"p": 1, "p": 2}}', id="duplicate key in _meta"),
        pytest.param(b'{"name": "a", "arguments": {"x": NaN}}', id="NaN"),
        pytest.param(b'{"name": "a", "arguments": {"x": Infinity}}', id="Infinity"),
        pytest.param(b'{"name": "a", "arguments": {"x": 1e400}}', id="number overflowing to inf"),
        pytest.param(b'{"name": "a", "arguments": {"x": [-1E+400]}}', id="number overflowing to -inf"),
        pytest.param(b'{"name": "a", "arguments": {"\\ud800": 1}}', id="lone surrogate in argument key"),
        pytest.param(b'{"name": "a", "arguments": {"x": "a\\udfffb"}}', id="lone surrogate in argument string"),
        pytest.param(b'{"name": "a", "arguments": {"x": [{"y": ["\\ud83d"]}]}}', id="deep lone surrogate"),
        pytest.param(b'{"name": "a", "arguments": {"a\\u0000b": 1}}', id="NUL in argument key"),
        pytest.param(b'{"name": "a", "arguments": {"x": "a\\u0000"}}', id="NUL in argument string"),
        pytest.param(b'{"name": "a", "arguments": {"x": {"y": ["\\u0000"]}}}', id="deep NUL"),
        pytest.param(b'{"name": "a"} {}', id="trailing data"),
        pytest.param(b'{"name": "a"}x', id="trailing garbage"),
        pytest.param(b'{"name": "a",}', id="trailing comma"),
        pytest.param(b'{"name" "a"}', id="no colon"),
        pytest.param(b'{"name": "a" "arguments": {}}', id="no comma"),
        pytest.param(b'{"name": "a", "_meta": []}', id="meta not an object"),
        pytest.param(b'\xef\xbb\xbf{"name": "a"}', id="byte order mark"),
        pytest.param(b'{"name": "\xff"}', id="invalid utf-8"),
    ],
)
def test_malformed_params(params: bytes) -> None:
    assert _rejected(params) is RejectReason.MALFORMED


@pytest.mark.parametrize(
    ("principal", "server"),
    [
        pytest.param(Principal(""), SERVER, id="empty principal"),
        pytest.param(PRINCIPAL, ServerName(""), id="empty server"),
        pytest.param(Principal("agent\x001"), SERVER, id="NUL in principal"),
        pytest.param(PRINCIPAL, ServerName("to\x00ols"), id="NUL in server"),
        pytest.param(Principal("agent\ud8001"), SERVER, id="lone surrogate in principal"),
        pytest.param(PRINCIPAL, ServerName("to\udfffols"), id="lone surrogate in server"),
    ],
)
def test_a_principal_or_server_that_names_nobody_is_malformed(principal: Principal, server: ServerName) -> None:
    assert parse_call(principal, server, b'{"name": "a"}') == CallRejected(RejectReason.MALFORMED)


@pytest.mark.parametrize(
    ("text", "ticket"),
    [
        ("Ab0_-" * 4 + "xyzw", True),
        ("t-1", True),
        ("x" * 64, True),
        ("", False),
        ("t\x00", False),
        ("t 1", False),
        ("t=", False),
        ("x" * 65, False),
    ],
)
def test_is_ticket(text: str, ticket: bool) -> None:
    assert is_ticket(text) is ticket


def _nested(depth: int) -> bytes:
    """Params nesting exactly `depth` objects and arrays, the params object the first."""
    inner = depth - 2  # the params object and `arguments`
    return b'{"name": "a", "arguments": {"x": ' + b"[" * inner + b'"[{"' + b"]" * inner + b"}}"


def test_nesting_up_to_the_depth_limit_is_accepted() -> None:
    assert MAX_JSON_DEPTH == 32
    params = _nested(MAX_JSON_DEPTH)
    assert _parsed(params).identity.arguments_json == params[len(b'{"name": "a", "arguments": ') : -1]


@pytest.mark.parametrize("depth", [MAX_JSON_DEPTH + 1, 8000])
def test_nesting_past_the_depth_limit_is_malformed(depth: int) -> None:
    assert _rejected(_nested(depth)) is RejectReason.MALFORMED


def test_large_finite_numbers_and_large_integers_are_kept() -> None:
    parsed = _parsed(b'{"name": "a", "arguments": {"x": 1e308, "y": 123456789012345678901234567890}}')
    assert parsed.arguments == {"x": 1e308, "y": 123456789012345678901234567890}


def test_size_limit_is_inclusive() -> None:
    head = b'{"name": "a", "arguments": {"x": "'
    fits = head + b"x" * (MAX_PARAMS_BYTES - len(head) - 3) + b'"}}'
    assert len(fits) == MAX_PARAMS_BYTES
    assert isinstance(parse_call(PRINCIPAL, SERVER, fits), ParsedCall)
    assert _rejected(fits + b" ") is RejectReason.TOO_LARGE


def test_arguments_cannot_be_changed_through_the_parsed_call() -> None:
    parsed = _parsed(b'{"name": "a", "arguments": {"x": 1}}')
    with pytest.raises(TypeError):
        parsed.arguments["x"] = 2  # type: ignore[index]
    assert parsed.arguments == {"x": 1}


def test_fingerprint_is_sha256_of_length_prefixed_fields() -> None:
    identity = CallIdentity(PRINCIPAL, SERVER, ToolName("do"), b'{"x":1}')
    expected = hashlib.sha256()
    for part in (b"agent-1", b"tools", b"do", b'{"x":1}'):
        expected.update(len(part).to_bytes(8, "big") + part)
    assert identity.fingerprint == expected.digest()
    assert len(identity.fingerprint) == 32


def test_length_prefixes_keep_field_boundaries_apart() -> None:
    first = CallIdentity(Principal("ab"), ServerName("c"), ToolName("t"), b"")
    second = CallIdentity(Principal("a"), ServerName("bc"), ToolName("t"), b"")
    assert first.fingerprint != second.fingerprint


def test_absent_and_empty_arguments_are_different_calls() -> None:
    absent = _parsed(b'{"name": "a"}')
    empty = _parsed(b'{"name": "a", "arguments": {}}')
    assert absent.arguments == empty.arguments == {}
    assert absent.identity.arguments_json == b""
    assert empty.identity.arguments_json == b"{}"
    assert absent.identity.fingerprint != empty.identity.fingerprint
