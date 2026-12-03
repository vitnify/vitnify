"""MCP adapter — route Model Context Protocol tool calls through a VitniReplay
capability broker + event log, so an MCP-based agent gets containment, recording,
deterministic replay, and a certificate. Works with ANY MCP Client (in-memory, or a
real MCP server over stdio/HTTP): you wrap client.call_tool().

This is the natural deployment shape for VitniReplay — an MCP gateway: agents point at
it, and every tool call is capability-checked, recorded, and certified before (if ever)
reaching the real MCP server.
"""
from __future__ import annotations
import copy
import hashlib
import os
from .capability import ReplayDiverged
from .events import EventLog, Kind

try:  # optional dependency: needed only to talk to a REAL MCP client/server
    import mcp as _mcp  # noqa: F401
    _HAVE_MCP = True
    _IMPORT_ERROR: Exception | None = None
except ImportError as exc:
    _HAVE_MCP = False
    _IMPORT_ERROR = exc


def require_mcp() -> None:
    """Raise a clear, actionable error if the 'mcp' package is not installed.

    ``MCPBroker`` is duck-typed -- it wraps any object exposing an async
    ``call_tool`` (a real ``mcp`` client or an in-memory fake), so it does not force
    this import. Call this when you specifically need the 'mcp' package present.
    """
    if not _HAVE_MCP:
        raise ImportError(
            "vitnify's MCP adapter needs the 'mcp' package for a real MCP "
            'client/server. Install it with:  pip install "vitnify[mcp]"'
        ) from _IMPORT_ERROR


def _rh(x) -> str:
    return hashlib.blake2b(repr(x).encode(), digest_size=16).hexdigest()


def _extract(result) -> str:
    """MCP call_tool result -> plain string (best-effort across content shapes)."""
    try:
        content = getattr(result, "content", result)
        if isinstance(content, list) and content:
            text = getattr(content[0], "text", None)
            if text is not None:
                return text
        sc = getattr(result, "structured_content", None)
        return str(sc) if sc is not None else str(content)
    except Exception:
        return str(result)


class MCPBroker:
    """Capability wall + record/replay around an MCP client's tool calls.

    SAFE BY DEFAULT: like the core :class:`~vitnify.capability.Broker`, this REDACTS --
    it commits SALTED hashes of args/results into the receipt and keeps the cleartext in
    an org-held :class:`~vitnify.redact.Vault` (``broker.vault``), so an MCP agent handling
    PHI/secrets never writes them into the signed record, on allow AND deny. Pass
    ``allow_cleartext=True`` to record payloads in cleartext (non-sensitive data only).

    To replay a redacted recording, pass it and its vault:
    ``MCPBroker(None, caps, log, recorded=rec_log, vault=rec_broker.vault)``. The client is
    never called. Each call gets the result recorded for the same tool and arguments; a call
    that was not recorded raises ``ReplayDiverged``. The log is bit-identical when the calls
    finish in the recorded order, so a run with overlapping calls may replay to a different
    order. The recording's vault is only read; the replay writes its own.
    """
    def __init__(self, client, capabilities, log: EventLog, *, vault=None,
                 allow_cleartext: bool = False, replay=None, recorded: EventLog | None = None):
        self.client = client                 # an MCP Client
        self.caps = set(capabilities)
        self.log = log
        self.replay = replay                 # list of recorded ALLOW results, for replay
        self.allow_cleartext = allow_cleartext
        self._recorded = None                # redacted calls still to replay
        if recorded is not None:
            if replay is not None or allow_cleartext:
                raise ValueError("recorded= replays a redacted log; for a cleartext log use "
                                 "allow_cleartext=True with replay=recorded_mcp_results(log)")
            self._recorded = _recorded_calls(recorded, vault)
            vault = None                     # the recording's vault is read-only here
        if allow_cleartext:
            self.vault = None
        else:
            from .redact import Vault        # lazy: keeps the optional-dependency import graph clean
            self.vault = vault if vault is not None else Vault()

    async def call_tool(self, name: str, arguments: dict | None = None):
        args = copy.deepcopy(arguments) if arguments else {}   # what was called, even if reused

        if self.allow_cleartext:
            if name not in self.caps:        # ungranted MCP tool is unreachable
                self.log.append(Kind.TOOL_CALL, {"tool": name, "args": [args], "decision": "DENY"})
                return None
            result = await self._result(name, args)
            self.log.append(Kind.TOOL_CALL, {"tool": name, "args": [args], "decision": "ALLOW",
                                             "result": result, "result_hash": _rh(result)})
            return result

        # SAFE DEFAULT: commit SALTED hashes; cleartext goes to the vault, not the receipt.
        # The vault is keyed by the index the event actually got: calls can overlap.
        from .redact import _commit
        rec = self._take(name, args)
        asalt = rec["args_salt"] if rec else os.urandom(16)
        if name not in self.caps:            # ungranted MCP tool is unreachable
            ev = self.log.append(Kind.TOOL_CALL,
                                 {"tool": name, "args_commit": _commit(asalt, [args]), "decision": "DENY"})
            self.vault.put(ev.i, args_salt=asalt, args=[args])
            return None
        rsalt = None
        if self._recorded is not None:
            if rec is None or rec["result_salt"] is None:
                raise ReplayDiverged(f"replay called {name!r} with arguments that have no recorded result")
            result, rsalt = rec["result"], rec["result_salt"]
        else:
            result = await self._result(name, args)
        rsalt = rsalt if rsalt is not None else os.urandom(16)
        ev = self.log.append(Kind.TOOL_CALL,
                             {"tool": name, "args_commit": _commit(asalt, [args]),
                              "decision": "ALLOW", "result_commit": _commit(rsalt, result)})
        self.vault.put(ev.i, args_salt=asalt, args=[args], result_salt=rsalt, result=result)
        return result

    async def _result(self, name, args):
        if self.replay is None:
            return _extract(await self.client.call_tool(name, copy.deepcopy(args)))
        if not self.replay:
            raise ReplayDiverged(f"replay called {name!r}, but no recorded result is left")
        return self.replay.pop(0)

    def _take(self, name, args):
        """Remove and return the first unused recorded call with this tool, arguments and
        decision, or None."""
        from .redact import _commit
        decision = "ALLOW" if name in self.caps else "DENY"
        for k, rec in enumerate(self._recorded or ()):
            if (rec["tool"], rec["decision"]) == (name, decision) \
                    and _commit(rec["args_salt"], [args]) == rec["args_commit"]:
                return self._recorded.pop(k)
        return None


def _recorded_calls(log: EventLog, vault) -> list:
    """Recorded redacted calls with salts and results, checked against the log."""
    from .redact import recorded_replay
    calls = [e for e in log.events if e.kind == Kind.TOOL_CALL.value]
    if any("args_commit" not in e.payload for e in calls):
        raise ValueError("recorded= needs a redacted log; this one has cleartext tool calls")
    if not calls:
        return []
    if vault is None:
        raise ValueError("this recording's tool results are redacted: pass vault=, the "
                         "recording broker's `vault`, to replay it")
    results, salts = recorded_replay(log, vault)
    out = []
    for e, (asalt, rsalt) in zip(calls, salts):
        p = e.payload
        out.append({"tool": p["tool"], "decision": p.get("decision"), "args_commit": p["args_commit"],
                    "args_salt": asalt, "result_salt": rsalt,
                    "result": results.pop(0) if p.get("decision") == "ALLOW" else None})
    return out


def recorded_mcp_results(log: EventLog, vault=None):
    """Ordered ALLOW results, to feed a replay MCPBroker. For a redacted log the cleartext
    results are in the vault -- pass it; a cleartext log reads them straight from the events.
    These are results only: for a bit-identical redacted replay use ``MCPBroker(recorded=)``."""
    out = []
    for e in log.events:
        if e.kind == Kind.TOOL_CALL.value and e.payload.get("decision") == "ALLOW":
            if "result" in e.payload:
                out.append(e.payload["result"])
            elif vault is not None:
                out.append(vault.get(e.i)["result"])
            else:
                raise ValueError("this recording's tool results are redacted: pass its vault")
    return out
