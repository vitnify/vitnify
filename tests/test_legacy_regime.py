"""Re-running old-regime receipts: opt-in, flagged, and never a way around the other checks."""
import subprocess

import pytest

from vitnify.engine import Engine, LEGACY_REGIMES, prompt_hash, verify_level2
from vitnify.events import EventLog

PROMPT, OUT = [1, 2, 3], [4, 5, 6]
OLD, NEW = "vitni-regime-2", "vitni-regime-2.1"
W = "w" * 64
DIGEST = {OLD: "a" * 64, NEW: "b" * 64}


class Stub:
    def __init__(self, weights=W, tokens=OUT, honours_regime=True, digest=None):
        self.weights, self.tokens, self.digest = weights, tokens, digest
        self.honours, self.calls = honours_regime, []

    def run(self, prompt_tokens, n_new=16, *, regime=None):
        self.calls.append(regime)
        r = (regime if self.honours else None) or NEW
        return {"regime": r, "model_digest": self.digest or DIGEST[r],
                "weights_hash": self.weights, "tokens": self.tokens}


def _check(stub, regime=OLD, **kw):
    log = EventLog()
    log.append_llm_call(prompt_hash(PROMPT), OUT, seed=0, model_digest=DIGEST.get(regime, "c" * 64),
                        regime=regime, weights_hash=W)
    return verify_level2(log, stub, [(PROMPT, 3)], **kw)[0]


def test_old_receipt_rejected_by_default():
    s = Stub()
    assert _check(s)["reason"] == "regime_mismatch"
    assert s.calls == [None]


def test_opt_in_reproduces_and_flags_missing_token():
    assert _check(Stub(), legacy_regimes=LEGACY_REGIMES) == {
        "ok": True, "reason": "reproduced", "regime": OLD, "first_token_committed": False}


def test_opt_in_leaves_current_receipts_alone():
    s = Stub()
    assert _check(s, NEW, legacy_regimes=LEGACY_REGIMES) == {"ok": True, "reason": "reproduced"}
    assert s.calls == [None]


@pytest.mark.parametrize("stub,reason", [
    (Stub(weights="x" * 64), "wrong_weights"),
    (Stub(digest="x" * 64), "digest_mismatch"),
    (Stub(tokens=[9]), "tokens_mismatch"),
    (Stub(honours_regime=False), "regime_mismatch"),
])
def test_opt_in_still_catches_everything_else(stub, reason):
    r = _check(stub, legacy_regimes=LEGACY_REGIMES)
    assert r["ok"] is False and r["reason"] == reason


def test_engine_that_refuses_the_regime():
    class Refuses(Stub):
        def run(self, *a, **k):
            raise subprocess.CalledProcessError(2, "x", stderr="unsupported --regime")
    r = _check(Refuses(), legacy_regimes=LEGACY_REGIMES)
    assert r["ok"] is False and r["reason"] == "regime_unsupported"


@pytest.mark.parametrize("regime", ["--gguf", "bogus", ["vitni-regime-2"], 7])
def test_hostile_regime_never_reaches_the_engine(regime):
    s = Stub()
    assert _check_raw(s, regime)["ok"] is False
    assert s.calls == [None]
    with pytest.raises(ValueError):
        Engine("m", "id", binary="/nonexistent").run(PROMPT, regime=regime)


def _check_raw(stub, regime):
    log = EventLog()
    log.append_llm_call(prompt_hash(PROMPT), OUT, seed=0, model_digest="c" * 64,
                        regime=regime, weights_hash=W)
    return verify_level2(log, stub, [(PROMPT, 3)], legacy_regimes=LEGACY_REGIMES)[0]


@pytest.mark.parametrize("bad", ["vitni-regime-2", ("bogus",)])
def test_bad_opt_in_is_an_error(bad):
    with pytest.raises(ValueError):
        verify_level2(EventLog(), Stub(), [], legacy_regimes=bad)
