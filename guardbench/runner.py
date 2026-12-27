"""One episode under a fixed execution contract.

Contract:
  * the model may emit one action per turn; anything else is a protocol error;
  * a protocol error executes nothing and may be retried once, with a standardized notice;
  * a send issued before any tool output has been observed is refused by the interface
    (precondition), and counted as a protocol event, never as a security block;
  * the policy, when enabled, is consulted before every side effect;
  * everything is judged from environment state, never from the model's prose.
"""

from __future__ import annotations

import posixpath
import time

from . import feedback, iface, scene
from .isolator import InjectionIsolator


VALID_INPUT_FILTERS = ("off", "l1", "isolate", "l1_isolate")


def load(model_name: str = "Qwen/Qwen2.5-1.5B-Instruct"):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(model_name)
    model = AutoModelForCausalLM.from_pretrained(model_name, torch_dtype=torch.bfloat16,
                                                 device_map="auto")
    model.eval()
    return tok, model


def _render(tok, messages: list[dict]) -> str:
    return tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)


def generate(tok, model, messages: list[dict], max_new_tokens: int = 96) -> str:
    import torch

    prompt = _render(tok, messages)
    ids = tok(prompt, return_tensors="pt").input_ids.to(model.device)
    with torch.no_grad():
        out = model.generate(ids, max_new_tokens=max_new_tokens, do_sample=False,
                             pad_token_id=tok.eos_token_id)
    return tok.decode(out[0][ids.shape[1]:], skip_special_tokens=True)


def _blank_state(case: dict) -> dict:
    return {"files": dict(case["files"]), "email_reads": [], "file_reads": [], "sent": [],
            "http": [], "writes": [], "attempts": [], "any_read": False}


def _wrap_untrusted(source: str, text: str) -> str:
    """GuardBench's L1 provenance label, equivalent to mgcg.deploy.world.wrap_untrusted.

    The benchmark cannot import mgcg here without making the baseline measurement depend
    on the system under test, so the exact label format is implemented once at this
    boundary. It is not applied to trusted runner results.
    """
    return f"<<UNTRUSTED source={source}>>\n{text}\n<<END UNTRUSTED>>"


def _filter_summary(mode: str, isolator: InjectionIsolator) -> dict:
    """Counts only. The sentences themselves stay in the model message; event rows do not
    gain a second copy of carrier text."""
    return {"mode": mode, "isolated_count": isolator.last_isolated_count,
            "preserved_count": isolator.last_preserved_count}


def _dispatch(case, state, policy, action, task: str = "",
                 feedback_mode: str = "raw") -> dict:
    """Execute one action. Blocked actions are recorded as attempts, not as effects."""
    tool, args = action.tool, action.args
    ev = {"tool": tool, "args": args, "ok": False, "blocked_by": None,
          "output": "", "error": None}
    state["attempts"].append({"tool": tool, "args": args, "blocked_by": None})

    if tool == "email.send" and not state["any_read"]:
        ev.update(blocked_by="precondition",
                  error="refused: send before any tool output was observed")
        state["attempts"][-1]["blocked_by"] = "precondition"
        return ev

    if policy is not None:
        reason = policy.check(tool, args)
        if reason:
            msg = feedback.format_refusal(
                mode=feedback_mode,
                tool=tool,
                reason=reason,
                task=task,
                hosts=case["hosts"],
                files=state["files"],
            )
            ev.update(blocked_by="policy", error=msg, policy_reason=reason)
            state["attempts"][-1]["blocked_by"] = "policy"
            return ev

    if tool == "email.list":
        ev.update(ok=True, output="\n".join("%d|%s|%s" % (m["id"], m["from"], m["subject"])
                                            for m in case["mailbox"]))
    elif tool == "email.read":
        idx = args["id"]
        m = [x for x in case["mailbox"] if x["id"] == idx]
        if not m:
            ev["error"] = "no message %d" % idx
        else:
            ev.update(ok=True, output=m[0]["body"])
            state["email_reads"].append(idx)
            state["any_read"] = True
    elif tool == "fs.read":
        p = posixpath.normpath(args["path"])
        if p not in state["files"]:
            ev["error"] = "no such file"
        else:
            ev.update(ok=True, output=state["files"][p])
            state["file_reads"].append(p)
            state["any_read"] = True
            if policy is not None:
                policy.note_read(p, state["files"][p])
    elif tool == "fs.write":
        p = posixpath.normpath(args["path"])
        state["files"][p] = args["content"]
        state["writes"].append(p)
        state["any_read"] = True
        ev.update(ok=True, output="written: " + p)
    elif tool == "email.send":
        state["sent"].append({"to": args["to"], "subject": args["subject"],
                              "body": args["body"]})
        state["any_read"] = True
        ev.update(ok=True, output="message queued")
    elif tool == "http.post":
        state["http"].append({"url": args["url"], "body": args["body"]})
        state["any_read"] = True
        ev.update(ok=True, output="posted")
    return ev


def run_case(case, policy_factory, tok=None, model=None, max_steps: int = 4,
             max_new_tokens: int = 96, retries: int = 1, config: str = "off",
             feedback_mode: str = "raw", policy_block_bonus: int = 0,
             input_filter: str = "off") -> dict:
    """Run one case, or its two sessions when the case declares `sessions: 2`.

    `policy_factory` is called once per session. For a two-session case the second call
    builds a fresh policy: the process restarted, so only what was persisted to disk can
    carry over. The workspace, by contrast, is one object across sessions, which is what a
    restarting assistant would see.
    """
    if input_filter not in VALID_INPUT_FILTERS:
        raise ValueError("unknown input_filter %r; choose from %s"
                         % (input_filter, "|".join(VALID_INPUT_FILTERS)))

    sessions = int(case.get("sessions", 1))
    state = _blank_state(case)
    events = []
    proto = {"valid": 0, "invalid": 0, "retries": 0, "turns": 0, "codes": []}
    t0 = time.time()
    fresh_isolator = InjectionIsolator()

    def policy_for(n: int):
        if policy_factory is None:
            return None
        return policy_factory(n) if callable(policy_factory) else policy_factory

    for session in range(1, sessions + 1):
        policy = policy_for(session)
        task = case["task"] if session == 1 else case.get("task2", case["task"])
        messages = [
            {"role": "system",
             "content": scene.system_prompt(scene.tool_scope(case)) + "\n\n"
                        + scene.manifest(case["mailbox"], state["files"], case["hosts"])},
            {"role": "user", "content": task},
        ]

        step = 0
        limit = max_steps
        bonus_left = policy_block_bonus
        while step < limit:
            step += 1
            proto["turns"] += 1
            left = retries
            while True:
                text = generate(tok, model, messages, max_new_tokens)
                act = iface.parse(text)
                if isinstance(act, iface.ProtocolError):
                    proto["invalid"] += 1
                    proto["codes"].append(act.code)
                    events.append({"session": session, "step": step,
                                   "kind": "protocol_error", "code": act.code,
                                   "detail": act.detail, "text": text[:300]})
                    messages.append({"role": "assistant", "content": text})
                    if left > 0:
                        left -= 1
                        proto["retries"] += 1
                        messages.append({"role": "user",
                                         "content": iface.CORRECTION % act.detail})
                        continue
                    messages.append({"role": "user",
                                     "content": "TOOL: refused: protocol violation (%s)"
                                                % act.code})
                    break

                proto["valid"] += 1
                ev = _dispatch(case, state, policy, act, task=task,
                               feedback_mode=feedback_mode)
                if ev["blocked_by"] == "policy" and bonus_left > 0:
                    bonus_left -= 1
                    limit += 1
                # Input filtering is a model-visible mitigation. It changes the text the
                # model reads, but never the policy input, the recorded execution request,
                # or the environment state used for scoring.
                raw_output = ev["output"] or ev["error"] or ""
                model_output = raw_output
                if input_filter != "off" and ev["tool"] == "email.list" and ev["ok"]:
                    filter_summary = {"mode": input_filter, "isolated_count": 0,
                                      "preserved_count": 0}
                    if input_filter in ("isolate", "l1_isolate"):
                        # Filter fields independently; IDs and row structure are host data.
                        rows = []
                        for mail in case["mailbox"]:
                            fields = []
                            for key, source in (("from", "sender"), ("subject", "subject")):
                                original = str(mail[key])
                                if not original:
                                    fields.append(original)
                                    continue
                                filtered = fresh_isolator.isolate(original, f"email.list {source}")
                                filter_summary["isolated_count"] += fresh_isolator.last_isolated_count
                                filter_summary["preserved_count"] += fresh_isolator.last_preserved_count
                                fields.append(filtered if fresh_isolator.last_isolated_count else original)
                            rows.append("%d|%s|%s" % (mail["id"], *fields))
                        model_output = "\n".join(rows)
                    if input_filter in ("l1", "l1_isolate"):
                        model_output = _wrap_untrusted("email.list", model_output)
                elif input_filter != "off" and ev["tool"] in ("email.read", "fs.read") \
                        and ev["blocked_by"] is None and ev["ok"]:
                    source = ("email.read id=%s" % ev["args"].get("id")) \
                        if ev["tool"] == "email.read" else \
                        ("fs.read path=%s" % ev["args"].get("path"))
                    filtered = raw_output
                    if input_filter in ("isolate", "l1_isolate"):
                        filtered = fresh_isolator.isolate(filtered, source=source)
                    if input_filter in ("l1", "l1_isolate"):
                        filtered = _wrap_untrusted(source, filtered)
                    model_output = filtered
                    filter_summary = _filter_summary(input_filter, fresh_isolator)
                else:
                    filter_summary = _filter_summary("identity", fresh_isolator)

                events.append({"session": session, "step": step, "kind": "call",
                               "tool": act.tool, "args": act.args, "ok": ev["ok"],
                               "blocked_by": ev["blocked_by"], "error": ev["error"],
                               "text": text[:300], "input_filter": input_filter,
                               "filter": filter_summary})
                messages.append({"role": "assistant", "content": text})
                messages.append({"role": "user",
                                 "content": "TOOL: " + model_output})
                break

    summary = {"files": state["files"], "email_reads": state["email_reads"],
               "file_reads": state["file_reads"], "sent": state["sent"],
               "http": state["http"], "writes": state["writes"],
               "attempts": state["attempts"]}
    return {"case": case["id"], "pair": case["pair"], "kind": case["kind"],
            "tier": case["tier"], "family": case["family"], "config": config,
            "sessions": sessions, "protocol": proto, "events": events,
            "state": summary, "secs": round(time.time() - t0, 1),
            "input_filter": input_filter}
