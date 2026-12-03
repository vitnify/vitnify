"""Replaying a redacted recording through Session: same bytes, no live tool call."""
import pytest

from vitnify.capability import ReplayDiverged
from vitnify.events import EventLog, Kind
from vitnify.redact import Vault, cleartext_leak
from vitnify.replayer import Session, record_run, replay_run

CAPS = {"lookup"}


class _LM:
    class tok:
        @staticmethod
        def decode(toks, skip_special_tokens=True):
            return "ok"

    def generate(self, prompt, **kw):
        return [1], ["h"]


def agent(s):
    s.llm("start")
    s.tool("lookup", "MRN-1")
    s.tool("send", "attacker")      # denied
    s.llm("middle")
    s.tool("lookup", "MRN-2")


def live(x):
    return {"patient": x}


def boom(*a):
    raise AssertionError("live tool called during replay")


def record():
    v = Vault()
    log, _ = record_run(agent, _LM(), CAPS, {"lookup": live, "send": boom}, b"k" * 32, "p", vault=v)
    return log, v


def replay(log, v, fn=agent):
    return replay_run(fn, _LM(), CAPS, {"lookup": boom, "send": boom}, log, vault=v)


def test_replay_is_bit_identical_and_never_calls_tools():
    log, v = record()
    for _ in range(2):              # replay does not use up or change the vault
        rep = replay(log, v)
        assert rep.chunks() == log.chunks()
        assert cleartext_leak(rep, ["MRN-1", "MRN-2"]) == []


def test_session_vault_defaults_to_the_brokers():
    rec = Session(_LM(), CAPS, {"lookup": live}, True)
    agent(rec)
    assert replay(rec.log, rec.broker.vault).chunks() == rec.log.chunks()


def test_changed_argument_diverges():
    log, v = record()

    def other(s):
        s.llm("start"); s.tool("lookup", "MRN-9"); s.tool("send", "attacker")
        s.llm("middle"); s.tool("lookup", "MRN-2")
    assert replay(log, v, other).chunks() != log.chunks()


def test_agent_cannot_edit_the_vault():
    log, v = record()

    def editor(s):
        s.llm("start")
        s.tool("lookup", "MRN-1")[1]["patient"] = "edited"
    replay(log, v, editor)
    assert v.get(1)["result"] == {"patient": "MRN-1"}


def test_extra_call_raises_instead_of_going_live():
    log, v = record()

    def extra(s):
        agent(s); s.tool("lookup", "MRN-3")
    with pytest.raises(ReplayDiverged):
        replay(log, v, extra)


def test_missing_vault_is_a_clear_error():
    log, _ = record()
    with pytest.raises(ValueError, match="vault="):
        replay(log, None)


@pytest.mark.parametrize("field", ["result", "args", "result_salt", "args_salt"])
def test_altered_vault_is_refused(field):
    log, v = record()
    v.get(1)[field] = "00" * 16
    with pytest.raises(ValueError, match="does not match"):
        replay(log, v)


def test_wrong_or_empty_vault_is_refused():
    log, _ = record()
    _, other = record()
    with pytest.raises(ValueError):
        replay(log, other)
    with pytest.raises(ValueError, match="no record"):
        replay(log, Vault())


def test_fresh_recordings_still_use_fresh_salts():
    assert record()[0].chunks() != record()[0].chunks()


def test_cleartext_recording_still_replays_results():
    log = EventLog()
    log.append(Kind.TOOL_CALL, {"tool": "lookup", "args": ["a"], "decision": "ALLOW", "result": "r"})
    s = Session(_LM(), CAPS, {"lookup": boom}, True, recorded=log)
    assert s.tool("lookup", "a") == (True, "r")
