"""Agent-orchestration record/replay -- the genuinely-new core (no vendor ships it).
An agent is any function of a Session exposing .llm() and .tool(). Record mode runs
under production batch load and commits (tokens + logit-hashes) and tool I/O to the
event log. Replay mode re-drives the SAME agent alone: LLM calls are recomputed
deterministically, tool calls are re-injected from the log. If inference is
batch-invariant, the replay event log is byte-identical -> the record-time certificate
verifies against it. If not, the logit-hashes diverge and the certificate fails.
"""
from __future__ import annotations
from .events import EventLog, Kind, h as hash_text
from .capability import Broker, recorded_tool_results
from .redact import recorded_replay
from .certificate import issue_certificate

class Session:
    def __init__(self, lm, caps, tools, invariant, recorded: EventLog | None = None, prod_load=0,
                 provider: dict | None = None, vault=None):
        self.lm = lm
        self.invariant = invariant
        self.recorded = recorded
        self.prod_load = prod_load
        # Hosted-provider identity to bind on every llm_call (see receipt-spec: for a
        # hosted model, recording provider/model_version/system_fingerprint/response_id
        # is what makes provider drift distinguishable from tampering). None for a
        # local, recomputable model.
        self.provider = provider
        self.log = EventLog()
        # Recording: `vault` (or a fresh one) receives the tool cleartext -> self.broker.vault.
        # Replaying: `vault` is the RECORDING's vault, only read; the replay writes its own.
        if recorded is None:
            self.broker = Broker(caps, tools, self.log, vault=vault)
        elif any(e.kind == Kind.TOOL_CALL.value and "args_commit" in e.payload for e in recorded.events):
            if vault is None:
                raise ValueError("this recording's tool results are redacted: pass vault=, the "
                                 "recording session's `broker.vault`, to replay it")
            results, salts = recorded_replay(recorded, vault)
            self.broker = Broker(caps, tools, self.log, replay=results, replay_salts=salts)
        else:
            self.broker = Broker(caps, tools, self.log, replay=recorded_tool_results(recorded))

    def llm(self, prompt: str, n_new=8, provider: dict | None = None):
        load = 0 if self.recorded is not None else self.prod_load   # replay runs alone
        toks, hashes = self.lm.generate(prompt, n_new=n_new, batch_load=load, invariant=self.invariant)
        text = self.lm.tok.decode(toks, skip_special_tokens=True)
        payload = {"prompt_hash": hash_text(prompt), "tokens": toks,
                   "logit_hashes": hashes, "text": text}
        prov = {**(self.provider or {}), **(provider or {})}   # per-call overrides session default
        if prov:
            payload["provider"] = prov
        self.log.append(Kind.LLM_CALL, payload)
        return text

    def tool(self, name: str, *args):
        return self.broker.call(name, *args)

def record_run(agent_fn, lm, caps, tools, key, prog_hash, prod_load=8, invariant=True, priv=None,
               provider: dict | None = None, vault=None):
    """Pass your own ``Vault`` as ``vault`` to keep the tool cleartext a replay needs."""
    s = Session(lm, caps, tools, invariant, recorded=None, prod_load=prod_load, provider=provider, vault=vault)
    agent_fn(s)
    cert, _ = issue_certificate(prog_hash, caps, s.log, priv=priv, key=(None if priv else key))
    return s.log, cert

def replay_run(agent_fn, lm, caps, tools, recorded: EventLog, invariant=True, vault=None):
    s = Session(lm, caps, tools, invariant, recorded=recorded, prod_load=0, vault=vault)
    agent_fn(s)
    return s.log
