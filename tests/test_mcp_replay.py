"""Replaying a redacted MCP recording: same bytes, right results, no server call."""
import asyncio
from types import SimpleNamespace

import pytest

from vitnify.capability import ReplayDiverged
from vitnify.events import EventLog
from vitnify.mcp_adapter import MCPBroker, recorded_mcp_results
from vitnify.redact import Vault, cleartext_leak

CAPS = {"lookup"}


class Server:
    async def call_tool(self, name, args):
        await asyncio.sleep(args.get("delay", 0))
        args["server"] = "edit"        # a client may change what it was handed
        return SimpleNamespace(content=[SimpleNamespace(text=f"patient {args['id']}")])


async def scenario(b):
    args = {"id": "MRN-1"}
    out = [await b.call_tool("lookup", args)]
    args["id"] = "MRN-2"               # the agent reuses its dict
    out.append(await b.call_tool("send", {"to": "attacker"}))
    out.append(await b.call_tool("lookup", args))
    return out


def record(fn=scenario):
    log = EventLog()
    b = MCPBroker(Server(), CAPS, log)
    return log, b.vault, asyncio.run(fn(b))


def replay(log, vault, fn=scenario, caps=CAPS):
    rep = EventLog()
    return rep, asyncio.run(fn(MCPBroker(None, caps, rep, recorded=log, vault=vault)))


def test_replay_is_bit_identical_and_never_calls_the_server():
    log, vault, out = record()
    for _ in range(2):                 # the recording's vault is not used up
        rep, again = replay(log, vault)
        assert rep.chunks() == log.chunks() and again == out
        assert cleartext_leak(rep, ["MRN-1", "MRN-2"]) == []
    assert len(vault) == 3


def test_vault_keeps_what_was_called():
    log, vault, _ = record()
    assert vault.get(0)["args"] == [{"id": "MRN-1"}]
    assert vault.get(2)["args"] == [{"id": "MRN-2"}]


def test_overlapping_calls_keep_both_records_and_get_their_own_results():
    async def both(b):
        return await asyncio.gather(b.call_tool("lookup", {"id": "slow", "delay": .03}),
                                    b.call_tool("lookup", {"id": "fast"}))
    log, vault, out = record(both)
    assert out == ["patient slow", "patient fast"] and len(vault) == 2
    assert [vault.get(e.i)["args"][0]["id"] for e in log.events] == ["fast", "slow"]
    _, again = replay(log, vault, both)
    assert again == out


@pytest.mark.parametrize("args", [{"id": "MRN-9"}, {}])
def test_unrecorded_call_raises(args):
    log, vault, _ = record()
    with pytest.raises(ReplayDiverged):
        replay(log, vault, lambda b: b.call_tool("lookup", args))


def test_recorded_result_is_used_once():
    log, vault, _ = record()

    async def twice(b):
        await b.call_tool("lookup", {"id": "MRN-1"})
        await b.call_tool("lookup", {"id": "MRN-1"})
    with pytest.raises(ReplayDiverged):
        replay(log, vault, twice)


def test_denied_call_stays_without_a_result_if_caps_widen():
    log, vault, _ = record()
    with pytest.raises(ReplayDiverged):
        replay(log, vault, lambda b: b.call_tool("send", {"to": "attacker"}), CAPS | {"send"})


def test_new_denied_call_is_still_denied_and_diverges():
    log, vault, _ = record()

    async def extra(b):
        await scenario(b)
        return await b.call_tool("send", {"to": "other"})
    rep, out = replay(log, vault, extra)
    assert out is None and rep.chunks() != log.chunks()


@pytest.mark.parametrize("field", ["result", "args", "result_salt", "args_salt"])
def test_altered_vault_is_refused(field):
    log, vault, _ = record()
    vault.get(0)[field] = "00" * 16
    with pytest.raises(ValueError, match="does not match"):
        replay(log, vault)


def test_missing_wrong_or_empty_vault_is_refused():
    log, _, _ = record()
    with pytest.raises(ValueError, match="vault="):
        replay(log, None)
    with pytest.raises(ValueError):
        replay(log, record()[1])
    with pytest.raises(ValueError, match="no record"):
        replay(log, Vault())
    with pytest.raises(ValueError, match="vault"):
        recorded_mcp_results(log)


def test_recorded_rejects_cleartext_logs_and_mixed_options():
    log = EventLog()
    asyncio.run(scenario(MCPBroker(Server(), CAPS, log, allow_cleartext=True)))
    with pytest.raises(ValueError, match="cleartext"):
        MCPBroker(None, CAPS, EventLog(), recorded=log, vault=Vault())
    with pytest.raises(ValueError):
        MCPBroker(None, CAPS, EventLog(), recorded=log, allow_cleartext=True)


@pytest.mark.parametrize("cleartext", [True, False])
def test_results_only_replay_raises_when_empty(cleartext):
    b = MCPBroker(None, CAPS, EventLog(), replay=[], allow_cleartext=cleartext)
    with pytest.raises(ReplayDiverged):
        asyncio.run(b.call_tool("lookup", {}))


def test_recordings_use_fresh_salts():
    assert record()[0].chunks() != record()[0].chunks()
