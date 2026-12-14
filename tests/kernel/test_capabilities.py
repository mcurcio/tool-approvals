"""kernel.capabilities: what each allow or deny list cuts out of the client capabilities and what it names, every
other byte kept, and a cut that breaks its postcondition refused."""

import json
from collections.abc import Callable, Sequence
from typing import Any, Final

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from tool_approvals.kernel import capabilities
from tool_approvals.kernel.calls import CLIENT_CAPABILITIES_META_KEY, MAX_PARAMS_BYTES, ParsedCall, parse_call
from tool_approvals.kernel.capabilities import (
    CapabilityFilter,
    CutNames,
    Filtered,
    FilterFailed,
    NameFilter,
    filter_params,
)
from tool_approvals.kernel.names import Principal, ServerName

_CAPS: Final = CLIENT_CAPABILITIES_META_KEY
_ID: Final = "io.modelcontextprotocol/tasks"


def allow(*names: str) -> NameFilter:
    return NameFilter(frozenset(names), allow=True)


def deny(*names: str) -> NameFilter:
    return NameFilter(frozenset(names), allow=False)


_DENY_TASKS: Final = CapabilityFilter(None, deny(_ID))


def _with_capabilities(declared: str) -> bytes:
    """Params with the client capabilities `declared` (its exact text), among odd whitespace, non-ASCII arguments,
    other params and other `_meta` members, so a cut that moved any other byte would show."""
    return (
        '{ "name" : "a",\n "arguments" : {"s": "é€", "n": 1.50},  "_meta" : {"progressToken": 7, '
        f'"{_CAPS}" : {declared}, "z": [1]}}, "task" : {{"ttl": 1.0}} }}'
    ).encode()


def _with_extensions(extensions: str) -> bytes:
    return _with_capabilities(f'{{"sampling": {{}}, "extensions" : {extensions}}}')


def _parsed(params: bytes) -> ParsedCall:
    result = parse_call(Principal("agent-1"), ServerName("tools"), params)
    assert isinstance(result, ParsedCall), result
    return result


@pytest.mark.parametrize(
    ("extensions", "left"),
    [
        pytest.param(f'{{ "{_ID}" : {{}} }}', "{  }", id="only member"),
        pytest.param(
            f'{{"{_ID}": {{}}, "a/b": 1, "c/d": {{"x": [1]}}}}', '{"a/b": 1, "c/d": {"x": [1]}}', id="first member"
        ),
        pytest.param(f'{{"a/b": 1,  "{_ID}": {{"v": "}}"}}, "c/d": 2}}', '{"a/b": 1,  "c/d": 2}', id="middle"),
        pytest.param(f'{{"a/b": 1,"{_ID}":{{}}}}', '{"a/b": 1}', id="last member"),
        pytest.param('{"io.modelcontextprotocol\\/t\\u0061sks": {}, "a/b": 1}', '{"a/b": 1}', id="escaped member key"),
        pytest.param(f'["{_ID}"]', "[]", id="list once"),
        pytest.param(f'["{_ID}", "a/b", "{_ID}"]', '["a/b"]', id="list twice"),
        pytest.param('[ "a/b" , "io.modelcontextprotocol\\/tasks" ]', '[ "a/b" ]', id="list escaped"),
        pytest.param(f'[1, "{_ID}", {{"k": []}}]', '[1, {"k": []}]', id="a deny list keeps what has no name"),
    ],
)
def test_a_denied_extension_is_cut_and_named_once_and_nothing_else_moves(extensions: str, left: str) -> None:
    params = _with_extensions(extensions)
    filtered = filter_params(params, _DENY_TASKS)
    assert filtered == Filtered(_with_extensions(left), CutNames((), (_ID,)))
    assert filter_params(filtered.params, _DENY_TASKS) is None
    assert _parsed(filtered.params).identity == _parsed(params).identity


_TWO_LEVELS: Final = f'{{"sampling": {{}}, "extensions": {{"{_ID}": {{}}, "a/b": 1}}, "vendor": 1}}'


@pytest.mark.parametrize(
    ("rule", "declared", "left", "cut"),
    [
        pytest.param(
            CapabilityFilter(deny("sampling"), None),
            '{"sampling": {}, "vendor": 1}',
            '{"vendor": 1}',
            CutNames(("sampling",), ()),
            id="deny one capability, an unknown one kept",
        ),
        pytest.param(
            CapabilityFilter(allow("elicitation", "extensions"), None),
            f'{{"vendor": 1, "elicitation": {{}}, "Extensions": ["{_ID}"], "extensions": ["{_ID}"]}}',
            f'{{"elicitation": {{}}, "extensions": ["{_ID}"]}}',
            CutNames(("vendor", "Extensions"), ()),
            id="allow, another spelling is another name",
        ),
        pytest.param(
            CapabilityFilter(allow(), None), _TWO_LEVELS, "{}", CutNames(("sampling", "extensions", "vendor"), ())
        ),
        pytest.param(
            CapabilityFilter(None, allow()),
            _TWO_LEVELS,
            '{"sampling": {}, "extensions": {}, "vendor": 1}',
            CutNames((), (_ID, "a/b")),
            id="allow no extension",
        ),
        pytest.param(
            CapabilityFilter(deny("vendor"), allow("a/b")),
            _TWO_LEVELS,
            '{"sampling": {}, "extensions": {"a/b": 1}}',
            CutNames(("vendor",), (_ID,)),
            id="both levels",
        ),
        pytest.param(
            CapabilityFilter(deny("extensions"), deny(_ID)),
            _TWO_LEVELS,
            '{"sampling": {}, "vendor": 1}',
            CutNames(("extensions",), ()),
            id="the extensions member cut, its ids not named",
        ),
        pytest.param(
            CapabilityFilter(None, allow("a/b")),
            '{"extensions": [1, "a/b", {"k": [2]}, null, 1]}',
            '{"extensions": ["a/b"]}',
            CutNames((), ("1", '{"k": [2]}', "null")),
            id="an allow list cuts what has no name, shown as its JSON text",
        ),
        pytest.param(
            CapabilityFilter(allow("a"), None), '{"": 1, "a": 2}', '{"a": 2}', CutNames(("",), ()), id="the empty name"
        ),
    ],
)
def test_each_list_keeps_and_cuts_by_exact_name(
    rule: CapabilityFilter, declared: str, left: str, cut: CutNames
) -> None:
    assert filter_params(_with_capabilities(declared), rule) == Filtered(_with_capabilities(left), cut)


def test_a_declaration_under_an_escaped_meta_key_is_cut() -> None:
    params = '{"name": "a", "_m\\u0065ta": {"' + _CAPS + '": {"extensions": ["' + _ID + '"]}}}'
    left = '{"name": "a", "_m\\u0065ta": {"' + _CAPS + '": {"extensions": []}}}'
    filtered = filter_params(params.encode(), _DENY_TASKS)
    assert filtered is not None
    assert filtered.params == left.encode()


_STRICT: Final = CapabilityFilter(allow("extensions"), allow())


@pytest.mark.parametrize(
    "params",
    [
        pytest.param('{"name": "a"}', id="no _meta"),
        pytest.param('{"name": "a", "_meta": {}}', id="empty _meta"),
        pytest.param('{"name": "a", "_meta": {"progressToken": 1}}', id="no capabilities"),
        pytest.param(f'{{"name": "a", "_meta": {{"{_CAPS}": {{}}}}}}', id="empty capabilities"),
        pytest.param(f'{{"name": "a", "_meta": {{"{_CAPS}": ["sampling"]}}}}', id="capabilities a list"),
        pytest.param(f'{{"name": "a", "_meta": {{"{_CAPS}": {{"extensions": "{_ID}"}}}}}}', id="extensions a string"),
        pytest.param(f'{{"name": "a", "_meta": {{"{_CAPS}": {{"extensions": null}}}}}}', id="extensions null"),
        pytest.param(f'{{"name": "a", "_meta": {{"{_CAPS}": {{"extensions": []}}}}}}', id="extensions empty"),
        pytest.param(f'{{"name": "a", "_meta": {{"{_CAPS.upper()}": {{"sampling": 1}}}}}}', id="another key spelling"),
        pytest.param(f'{{"name": "a", "{_CAPS}": {{"sampling": {{}}}}}}', id="the key outside _meta"),
        pytest.param('{"name": "a", "arguments": {"_meta": {"' + _CAPS + '": {"x": 1}}}}', id="inside arguments"),
    ],
)
def test_params_with_nothing_to_cut_are_left_alone(params: str) -> None:
    _parsed(params.encode())
    assert filter_params(params.encode(), _STRICT) is None


def test_another_spelling_of_a_denied_name_is_another_name() -> None:
    rule = CapabilityFilter(deny("sampling"), deny(_ID))
    for declared in (
        f'{{"Sampling": {{}}, "extensions": {{"{_ID.upper()}": {{}}, "io.modelcontextprotocol/ tasks": 1}}}}',
        '{"sampling ": {}, "extensions": ["io.modelcontextprotocol\\u2215tasks"]}',
        '{"extensions": ["io.modelcontextprotocol/ta\\u00adsks"]}',
    ):
        assert filter_params(_with_capabilities(declared), rule) is None


# ---- the postcondition. The seam is the private `_splice`. ----

_RIGHT_SPLICE = capabilities._splice


def _left_standing(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return text  # cuts nothing


def _moved_outside_meta(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return _RIGHT_SPLICE(text, items, cut).replace('"name" : "a"', '"name": "a"')


def _changed_the_arguments(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return _RIGHT_SPLICE(text, items, cut).replace('"n": 1.50', '"n": 1.5')


def _changed_an_other_param(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return _RIGHT_SPLICE(text, items, cut).replace('"ttl": 1.0', '"ttl": 1')


def _broke_the_json(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return text[: items[0].start] + "{" + text[items[-1].end :]


def _lost_the_meta(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return '{"name": "a"}'


def _meta_no_object(text: str, items: Sequence[Any], cut: Sequence[bool]) -> str:
    return text[: text.index('{"progressToken"')] + "[]" + text[text.index(', "task"') :]


@pytest.mark.parametrize(
    "rule", [CapabilityFilter(deny("sampling"), None), _DENY_TASKS], ids=["a capability", "an extension"]
)
@pytest.mark.parametrize(
    "splice",
    [
        _left_standing,
        _moved_outside_meta,
        _changed_the_arguments,
        _changed_an_other_param,
        _broke_the_json,
        _lost_the_meta,
        _meta_no_object,
    ],
)
def test_a_cut_that_fails_its_postcondition_raises(
    splice: Callable[..., str], rule: CapabilityFilter, monkeypatch: pytest.MonkeyPatch
) -> None:
    params = _with_extensions(f'{{"a/b": 1, "{_ID}": {{}}}}')
    assert filter_params(params, rule) is not None
    monkeypatch.setattr(capabilities, "_splice", splice)
    with pytest.raises(FilterFailed):
        filter_params(params, rule)


# ---- fuzz: any capabilities, any filter ----

whitespace = st.sampled_from(["", " ", "\n", "\t ", "\r\n  "])
_texts = st.text(st.characters(codec="utf-8", exclude_characters="\x00"), max_size=8)
_names = st.sampled_from(["sampling", "roots", "vendor", "extensions", _ID, "a/b", ""]) | _texts
_values = st.recursive(
    st.none() | st.booleans() | st.integers() | _texts,
    lambda children: st.lists(children, max_size=3) | st.dictionaries(_texts, children, max_size=3),
    max_leaves=6,
)
_name_filters = st.none() | st.builds(NameFilter, st.frozensets(_names, max_size=4), st.booleans())
_filters = st.builds(CapabilityFilter, _name_filters, _name_filters)


@st.composite
def declarations(draw: st.DrawFn) -> bytes:
    """Params whose client capabilities hold any members, `extensions` often among them in either form, escaped or
    not, with odd whitespace around every item, beside another top-level member."""
    ws = draw(whitespace)
    escape = draw(st.booleans())

    def text(value: object) -> str:
        encoded = json.dumps(value, ensure_ascii=escape)
        return encoded.replace("/", "\\/") if escape else encoded

    def container(value: object) -> str:
        if isinstance(value, dict):
            return f"{{{ws}{f'{ws},{ws}'.join(f'{text(k)}{ws}:{ws}{text(v)}' for k, v in value.items())}{ws}}}"
        assert isinstance(value, list)
        return f"[{ws}{f'{ws},{ws}'.join(text(item) for item in value)}{ws}]"

    declared: dict[str, object] = draw(st.dictionaries(_names.filter(lambda n: n != "extensions"), _values, max_size=3))
    members = [f"{text(name)}:{ws}{text(value)}" for name, value in declared.items()]
    if draw(st.booleans()):
        extensions = draw(st.dictionaries(_names, _values, max_size=4) | st.lists(_names | _values, max_size=4))
        members.append(f"{text('extensions')}{ws}:{container(extensions)}")
    inner = f"{{{ws}{f',{ws}'.join(draw(st.permutations(members)))}{ws}}}"
    meta = f'{{"progressToken":{ws}1,{text(_CAPS)}:{ws}{inner}}}'
    top = [f'"name":{ws}"t"', f'"arguments":{ws}{text(draw(_values.filter(lambda v: isinstance(v, dict))))}']
    top += [f'"_meta":{ws}{meta}', f'"requestState"{ws}:{text(draw(_values))}']
    return ("{" + ws + f",{ws}".join(draw(st.permutations(top))) + ws + "}").encode()


def _keeps(rule: NameFilter | None, name: object) -> bool:
    """The rule of the configuration page, written out: an `allow` list keeps only what it names, a `deny` list
    everything but that, no list everything; what is not a string has no name."""
    if rule is None:
        return True
    named = isinstance(name, str) and name in rule.names
    return named if rule.allow else not named


@given(params=declarations(), rule=_filters)
def test_every_output_is_the_call_less_exactly_what_the_filter_does_not_keep(
    params: bytes, rule: CapabilityFilter
) -> None:
    assume(len(params) <= MAX_PARAMS_BYTES)
    received = json.loads(params)
    declared = received["_meta"][_CAPS]
    expected = {name: value for name, value in declared.items() if _keeps(rule.capabilities, name)}
    ids: list[object] = []
    if isinstance(extensions := expected.get("extensions"), dict):
        ids = [name for name in extensions if not _keeps(rule.extensions, name)]
        expected["extensions"] = {name: value for name, value in extensions.items() if _keeps(rule.extensions, name)}
    elif isinstance(extensions, list):
        ids = [item for item in extensions if not _keeps(rule.extensions, item)]
        expected["extensions"] = [item for item in extensions if _keeps(rule.extensions, item)]
    gone = [name for name in declared if not _keeps(rule.capabilities, name)]
    filtered = filter_params(params, rule)
    if not gone and not ids:
        assert filtered is None
        return
    assert filtered is not None
    assert json.loads(filtered.params) == {**received, "_meta": {**received["_meta"], _CAPS: expected}}
    assert list(filtered.cut.capabilities) == gone
    assert {item for item in ids if isinstance(item, str)} <= set(filtered.cut.extensions)
    assert bool(filtered.cut.extensions) is bool(ids)
    assert _parsed(filtered.params).identity == _parsed(params).identity
    assert filter_params(filtered.params, rule) is None
