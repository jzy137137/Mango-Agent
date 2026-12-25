"""Local-model payload iteration for one JNAP/AJAX action.

Given a JSON action context, the agent sends the current payload and asks the
local model to propose the next JSON payload based on the fresh observation.
The target adapter supplies ``send(payload) -> observation`` and
``goal_check(observation) -> bool``.  The model only chooses a JSON object;
the adapter is responsible for enforcing target-specific safety rules.
"""
from __future__ import annotations

import json
import time

from mango.dynamic.runtime_agent import (
    RuntimeAgentError, chat_completion, extract_json_object,
)


class PayloadAgent:
    def __init__(self, config, *, action: str, send, goal_check,
                 max_rounds: int = 3, log=None, chat=None):
        self.config = config
        self.action = action
        self.send = send
        self.goal_check = goal_check
        self.max_rounds = max_rounds
        self.log = log or (lambda *a, **k: None)
        self.chat = chat or chat_completion
        self.history: list[dict] = []

    def _prompt(self, payload: dict, observation) -> list[dict]:
        system = (
            "You are Mango Payload Agent. The JNAP action was already reached "
            "with valid authentication. You will see the current JSON payload "
            "and the server's observation. Propose the next JSON payload to "
            "reach the original vulnerability objective, or give up. Do not "
            "invent tools or send HTTP yourself. Reply with ONE JSON object: "
            '{ "payload": { ... }, "reason": "...", "expect": "...", "give_up": false } '
            "or { \"give_up\": true, \"reason\": \"...\" }. Payload values must "
            "be valid JSON values. Preserve unrelated required fields. "
            "IMPORTANT: the value of 'payload' must be ONLY the raw JSON object "
            "sent as the HTTP request body, for example {\"delayTimer\": 0}. "
            "Do NOT include keys named action, current_payload, observation or "
            "history inside that payload."
        )
        user = {
            "action": self.action,
            "current_payload": payload,
            "observation": observation,
            "history": self.history[-4:],
            "goal": "reach the vulnerable code path (e.g. marker file / crash)",
        }
        return [{"role": "system", "content": system},
                {"role": "user", "content": json.dumps(user, ensure_ascii=False)}]

    def choose_next(self, payload: dict, observation) -> dict:
        reply = self.chat(
            self.config, self._prompt(payload, observation),
            max_tokens=int(self.config.get("payload_agent_max_tokens", 400)),
        )
        decision = extract_json_object(reply)
        if decision.get("give_up"):
            return {"give_up": True,
                    "reason": str(decision.get("reason", ""))[:500]}
        next_payload = decision.get("payload")
        if not isinstance(next_payload, dict):
            raise RuntimeAgentError("model did not return a JSON-object payload")
        return {
            "give_up": False,
            "payload": next_payload,
            "reason": str(decision.get("reason", ""))[:500],
            "expect": str(decision.get("expect", ""))[:500],
        }

    def run(self, initial_payload: dict) -> dict:
        self.history = []
        started = time.time()
        payload = initial_payload
        for round_no in range(1, self.max_rounds + 1):
            try:
                observation = self.send(payload)
            except Exception as exc:
                observation = {"error": f"{type(exc).__name__}: {exc}"}
            self.log(f"[payload-agent] round {round_no}: try {json.dumps(payload, ensure_ascii=False)}")
            if self.goal_check(observation):
                self.history.append({"round": round_no, "payload": payload,
                                     "observation": observation, "status": "goal"})
                return {"status": "goal_reached", "rounds": round_no,
                        "elapsed_s": round(time.time() - started, 1),
                        "last_payload": payload, "observation": observation,
                        "history": self.history}
            try:
                decision = self.choose_next(payload, observation)
            except Exception as exc:
                self.history.append({"round": round_no, "payload": payload,
                                     "observation": observation,
                                     "status": "model-error",
                                     "error": f"{type(exc).__name__}: {exc}"})
                return {"status": "model_error", "rounds": round_no,
                        "elapsed_s": round(time.time() - started, 1),
                        "last_payload": payload, "observation": observation,
                        "history": self.history}
            self.history.append({"round": round_no, "payload": payload,
                                 "observation": observation,
                                 "status": "give_up" if decision.get("give_up") else "next",
                                 **{k: v for k, v in decision.items() if k != "payload"},
                                 "next_payload": decision.get("payload")})
            if decision.get("give_up"):
                return {"status": "give_up", "rounds": round_no,
                        "elapsed_s": round(time.time() - started, 1),
                        "last_payload": payload, "observation": observation,
                        "history": self.history}
            payload = decision["payload"]
        return {"status": "budget_exhausted", "rounds": self.max_rounds,
                "elapsed_s": round(time.time() - started, 1),
                "last_payload": payload, "history": self.history}
