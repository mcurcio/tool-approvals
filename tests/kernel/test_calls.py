"""kernel.calls: the exact `arguments` bytes, the other params in the identity, every refusal, and the wait server's
reader of a Tasks declaration."""

import hashlib
import itertools
import json

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from tool_approvals.kernel.calls import (
    CLIENT_CAPABILITIES_META_KEY,
    MAX_PARAMS_BYTES,
    CallIdentity,
    CallRejected,
    ParsedCall,
    RejectReason,
    declares_tasks,
    parse_call,
)
from tool_approvals.kernel.json_text import MAX_JSON_DEPTH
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
# A NUL anywhere in `_meta` is MALFORMED (test_a_nul_or_lone_surrogate_anywhere_in_meta_is_malformed).
meta_strings = tricky_strings.filter(lambda text: "\x00" not in text)
meta_keys = meta_strings | st.just("arguments")
metas = st.dictionaries(meta_keys, json_values | meta_strings, max_size=4)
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


# ---- The other params: any other top-level member passes, inside the identity ----

_OWN_KEYS = {"name", "arguments", "_meta"}
# `inputResponses`, `requestState` and `task` are today's; any other key is a later revision's, or nobody's. One of the
# call's own keys in another letter case is refused (test_an_own_key_in_another_letter_case_is_malformed).
other_keys = (st.sampled_from(["task", "inputResponses", "requestState", "names", "meta"]) | texts).filter(
    lambda key: key.casefold() not in _OWN_KEYS
)
others = st.dictionaries(other_keys, json_values, max_size=3)


def _identity(members: list[tuple[str, object]], ws: str = "") -> CallIdentity:
    params = _encode(members, ws, True)
    assume(len(params) <= MAX_PARAMS_BYTES)
    return _parsed(params).identity


@pytest.mark.parametrize(
    ("params", "other_params_json", "other_params"),
    [
        pytest.param(b'{"name":"a"}', b"", {}, id="none"),
        pytest.param(b'{"name":"a","task":{"ttl":1}}', b'{"task":{"ttl":1}}', {"task": {"ttl": 1}}, id="task"),
        pytest.param(
            b'{ "inputResponses" : {"q": 1.50} , "name": "a",\n"requestState":"\xc3\xa9" , "_meta": {} }',
            b'{"inputResponses" : {"q": 1.50},"requestState":"\xc3\xa9"}',
            {"inputResponses": {"q": 1.5}, "requestState": "é"},
            id="two, their own bytes in the order sent",
        ),
        pytest.param(b'{"t\\u0061sk":null,"name":"a"}', b'{"t\\u0061sk":null}', {"task": None}, id="an escaped key"),
        pytest.param(b'{"name":"a","x":[1, 2]}', b'{"x":[1, 2]}', {"x": [1, 2]}, id="an array"),
        pytest.param(b'{"name":"a","":false}', b'{"":false}', {"": False}, id="the empty key"),
        # Only letter case is judged: any other near spelling is another field, shown to the approver like any other.
        *(
            pytest.param(f'{{"name":"a",{key}:1}}'.encode(), f"{{{key}:1}}".encode(), {json.loads(key): 1}, id=key)
            for key in ('" name"', '"name "', '"na-me"', '"names"', '"meta"', '"_-meta"', '"__meta"', '"argument"')
        ),
        pytest.param(
            '{"name":"a","\uff4e\uff41\uff4d\uff45":1}'.encode(),
            '{"\uff4e\uff41\uff4d\uff45":1}'.encode(),
            {"\uff4e\uff41\uff4d\uff45": 1},
            id="fullwidth name",
        ),
        pytest.param(
            b'{"name":"a","x":{"Name":1,"Arguments":{},"_META":2}}',
            b'{"x":{"Name":1,"Arguments":{},"_META":2}}',
            {"x": {"Name": 1, "Arguments": {}, "_META": 2}},
            id="nested keys are not judged",
        ),
    ],
)
def test_any_other_member_passes_as_its_exact_bytes(
    params: bytes, other_params_json: bytes, other_params: object
) -> None:
    parsed = _parsed(params)
    assert parsed.identity.tool == "a"
    assert parsed.identity.other_params_json == other_params_json
    assert parsed.other_params == other_params


@pytest.mark.parametrize(
    "key", ["Name", "NAME", "nAme", "N\\u0061me", "Arguments", "ARGUMENTS", "argument\u017f", "_Meta", "_META"]
)
@pytest.mark.parametrize(
    "rest", ['"name":"a"', '"name":"a","arguments":{},"_meta":{}'], ids=["name alone", "all three"]
)
def test_an_own_key_in_another_letter_case_is_malformed(key: str, rest: str) -> None:
    # A server that ignores letter case in field names could run this member in place of the one the gate judged.
    for value in ('"b"', "{}"):
        assert _rejected(f'{{{rest},"{key}":{value}}}'.encode()) is RejectReason.MALFORMED
        assert _rejected(f'{{"{key}":{value},{rest}}}'.encode()) is RejectReason.MALFORMED


def test_the_letter_case_rule_is_gos_simple_folding_and_nothing_wider() -> None:
    """Go's encoding/json folds names by Unicode simple folding (src/encoding/json/fold.go): besides the two cases of
    an ASCII letter, only U+017F folds to `s` and U+212A to `k`, which none of the three keys holds. So one character
    in place of one to three of a key's is refused exactly when it is that letter's other case, or U+017F for `s`."""
    # Every character any Python case mapping could take for ASCII text, and all of ASCII itself.
    near = [
        char
        for char in map(chr, [*range(1, 0xD800), *range(0xE000, 0x110000)])
        if any(mapped.isascii() for mapped in (char, char.casefold(), char.lower(), char.upper()))
    ]
    assert {"\u017f", "\u212a", "\u00df"} <= set(near)
    for own in sorted(_OWN_KEYS):
        for place, width in itertools.product(range(len(own)), (1, 2, 3)):
            letters = own[place : place + width]
            folded = {letters.swapcase(), *("\u017f" if letters == "s" else "")} if len(letters) == 1 else set()
            for char in near:
                key = own[:place] + char + own[place + width :]
                if key in _OWN_KEYS:
                    continue
                params = json.dumps({"name": "a", key: 1}).encode()
                refused = isinstance(parse_call(PRINCIPAL, SERVER, params), CallRejected)
                assert refused == (char in folded), key


def test_argument_keys_are_not_judged_by_letter_case() -> None:
    parsed = _parsed(b'{"name":"a","arguments":{"Name":1,"name":2},"_meta":{"Name":1}}')
    assert parsed.arguments == {"Name": 1, "name": 2}


@given(members=params_members(), extra=others, ws=whitespace)
def test_the_other_params_are_one_json_object_of_every_other_member(
    members: list[tuple[str, object]], extra: dict[str, object], ws: str
) -> None:
    parsed = _parsed_or_skip(_encode([*members, *extra.items()], ws, True))
    assert parsed.other_params == extra
    assert json.loads(parsed.identity.other_params_json or b"{}") == extra
    assert (parsed.identity.other_params_json == b"") is (not extra)


@given(members=params_members(), extra=others, data=st.data(), ws=whitespace)
def test_changing_any_other_param_changes_the_identity_and_any_change_to_meta_does_not(
    members: list[tuple[str, object]], extra: dict[str, object], data: st.DataObject, ws: str
) -> None:
    own = [(key, value) for key, value in members if key != "_meta"]
    before = _identity([*own, *extra.items()])
    meta = data.draw(metas)
    assert _identity([("_meta", meta), *own, *extra.items()]).fingerprint == before.fingerprint
    key = data.draw(other_keys)
    changed = {**extra, key: data.draw(json_values)}
    assume(json.dumps(changed) != json.dumps(extra))
    after = _identity([*own, *changed.items()])
    assert after.other_params_json != before.other_params_json
    assert after.fingerprint != before.fingerprint


@pytest.mark.parametrize(
    "params",
    [
        pytest.param(b'{"name":"a","task":{"ttl":2}}', id="another value"),
        pytest.param(b'{"name":"a"}', id="without it"),
        pytest.param(b'{"name":"a","task":{"ttl": 1}}', id="whitespace inside the value"),
        pytest.param(b'{"name":"a","task" :{"ttl":1}}', id="whitespace after its key"),
        pytest.param(b'{"name":"a","t\\u0061sk":{"ttl":1}}', id="its key escaped"),
        pytest.param(b'{"name":"a","arguments":{"task":{"ttl":1}}}', id="inside arguments"),
    ],
)
def test_any_byte_of_an_other_param_is_part_of_the_call(params: bytes) -> None:
    asked = _parsed(b'{"name":"a","task":{"ttl":1}}').identity
    assert _parsed(params).identity.fingerprint != asked.fingerprint


def test_where_the_other_members_stand_is_not_part_of_the_call_but_their_order_is() -> None:
    asked = _parsed(b'{"name":"a","arguments":{},"x":1,"y":2}').identity
    moved = _parsed(b'{ "x":1 , "_meta":{"progressToken":3}, "arguments":{},  "y":2, "name":"a" }').identity
    swapped = _parsed(b'{"name":"a","arguments":{},"y":2,"x":1}').identity
    assert moved == asked
    assert swapped.fingerprint != asked.fingerprint


def _parsed_or_skip(params: bytes) -> ParsedCall:
    assume(len(params) <= MAX_PARAMS_BYTES)
    return _parsed(params)


def test_the_other_params_cannot_be_changed_through_the_parsed_call() -> None:
    parsed = _parsed(b'{"name": "a", "x": 1}')
    with pytest.raises(TypeError):
        parsed.other_params["x"] = 2  # type: ignore[index]


_CAPS = CLIENT_CAPABILITIES_META_KEY


@pytest.mark.parametrize("where", ['"_meta": %s', '"vendorField": %s'], ids=["_meta", "another member"])
@pytest.mark.parametrize(
    "value",
    [
        pytest.param('{"progressToken": "p\\u0000"}', id="string NUL"),
        pytest.param('{"progressToken": "\\ud800"}', id="string lone surrogate"),
        pytest.param('{"k\\u0000": 1}', id="key NUL"),
        pytest.param('{"\\udc80": 1}', id="key lone surrogate"),
        pytest.param('{"z": [{"y": ["\\u0000"]}]}', id="a deep string NUL"),
        pytest.param(f'{{"{_CAPS}": {{"extensions": ["x\\udc80"]}}}}', id="an extension id lone surrogate"),
    ],
)
def test_a_nul_or_lone_surrogate_anywhere_is_malformed(where: str, value: str) -> None:
    assert _rejected(f'{{"name": "a", {where % value}}}'.encode()) is RejectReason.MALFORMED


@pytest.mark.parametrize(
    "extensions",
    [
        pytest.param({"io.modelcontextprotocol/tasks": {}}, id="object"),
        pytest.param(["io.modelcontextprotocol/tasks"], id="list"),
    ],
)
def test_the_wait_servers_reader_sees_a_tasks_declaration(extensions: object) -> None:
    assert declares_tasks({_CAPS: {"extensions": extensions}})


@pytest.mark.parametrize(
    "meta",
    [
        pytest.param({_CAPS: {"extensions": {"io.modelcontextprotocol/Tasks": {}}}}, id="case"),
        pytest.param({_CAPS: {"extensions": {"IO.MODELCONTEXTPROTOCOL/TASKS": {}}}}, id="upper"),
        pytest.param({_CAPS: {"extensions": {"io.modelcontextprotocol\u2215tasks": {}}}}, id="slash"),
        pytest.param({_CAPS: {"extensions": {" io.modelcontextprotocol/tasks": {}}}}, id="space"),
        pytest.param({_CAPS: {"extensions": ["io.modelcontextprotocol/Tasks"]}}, id="list case"),
        pytest.param({_CAPS: {"Extensions": {"io.modelcontextprotocol/tasks": {}}}}, id="key case"),
        pytest.param(
            {"io.modelcontextprotocol/ClientCapabilities": {"extensions": {"io.modelcontextprotocol/tasks": {}}}},
            id="meta case",
        ),
        pytest.param({_CAPS: {"extensions": "io.modelcontextprotocol/tasks"}}, id="string"),
        pytest.param([_CAPS], id="not an object"),
    ],
)
def test_the_wait_servers_reader_compares_exact_keys(meta: object) -> None:
    # Signals carry precise keys: a look-alike of the Tasks id, or of a key on the way to it, declares nothing.
    assert not declares_tasks(meta)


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
        pytest.param(b'{"name": "a", "_meta": []}', id="meta an array"),
        pytest.param(b'{"name": "a", "_meta": "tasks"}', id="meta a string"),
        pytest.param(b'{"name": "a", "x": 1, "x": 1}', id="duplicate other member"),
        pytest.param(b'{"name": "a", "task": {}, "t\\u0061sk": {}}', id="escaped duplicate other member"),
        pytest.param(b'{"name": "a", "x": {"y": 1, "y": 2}}', id="duplicate key inside an other member"),
        pytest.param(b'{"name": "a", "x": 1e400}', id="number overflowing in an other member"),
        pytest.param(b'{"name": "a", "x\\u0000": 1}', id="NUL in an other member's key"),
        pytest.param(b'{"name": "a", "\\ud800": 1}', id="lone surrogate in an other member's key"),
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


def _nested(depth: int, member: bytes = b"arguments") -> bytes:
    """Params nesting exactly `depth` objects and arrays, the params object the first, inside `member`."""
    inner = depth - 2  # the params object and the member's own
    return b'{"name": "a", "' + member + b'": {"x": ' + b"[" * inner + b'"[{"' + b"]" * inner + b"}}"


def test_nesting_up_to_the_depth_limit_is_accepted() -> None:
    assert MAX_JSON_DEPTH == 32
    params = _nested(MAX_JSON_DEPTH)
    assert _parsed(params).identity.arguments_json == params[len(b'{"name": "a", "arguments": ') : -1]


@pytest.mark.parametrize("member", [b"arguments", b"task"])
@pytest.mark.parametrize("depth", [MAX_JSON_DEPTH + 1, 8000])
def test_nesting_past_the_depth_limit_is_malformed(depth: int, member: bytes) -> None:
    assert isinstance(parse_call(PRINCIPAL, SERVER, _nested(MAX_JSON_DEPTH, member)), ParsedCall)
    assert _rejected(_nested(depth, member)) is RejectReason.MALFORMED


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
    identity = CallIdentity(PRINCIPAL, SERVER, ToolName("do"), b'{"x":1}', b'{"task":{}}')
    expected = hashlib.sha256()
    for part in (b"agent-1", b"tools", b"do", b'{"x":1}', b'{"task":{}}'):
        expected.update(len(part).to_bytes(8, "big") + part)
    assert identity.fingerprint == expected.digest()
    assert len(identity.fingerprint) == 32


def test_length_prefixes_keep_field_boundaries_apart() -> None:
    first = CallIdentity(Principal("ab"), ServerName("c"), ToolName("t"), b"", b"")
    second = CallIdentity(Principal("a"), ServerName("bc"), ToolName("t"), b"", b"")
    assert first.fingerprint != second.fingerprint
    # Always five fields: the same bytes as arguments or as other params are two calls.
    sent = CallIdentity(PRINCIPAL, SERVER, ToolName("t"), b"{}", b"")
    other = CallIdentity(PRINCIPAL, SERVER, ToolName("t"), b"", b"{}")
    assert sent.fingerprint != other.fingerprint


def test_absent_and_empty_arguments_are_different_calls() -> None:
    absent = _parsed(b'{"name": "a"}')
    empty = _parsed(b'{"name": "a", "arguments": {}}')
    assert absent.arguments == empty.arguments == {}
    assert absent.identity.arguments_json == b""
    assert empty.identity.arguments_json == b"{}"
    assert absent.identity.fingerprint != empty.identity.fingerprint
