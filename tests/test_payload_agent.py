import unittest

from mango.dynamic.payload_agent import PayloadAgent


class TestPayloadAgent(unittest.TestCase):
    def test_model_iterates_from_error_to_goal(self):
        seen = []

        def send(payload):
            seen.append(payload)
            if payload.get("delayTimer") == 0:
                return {"result": "OK", "marker": True}
            return {"result": "_ErrorInvalidInput",
                    "error": "Invalid string member value"}

        def chat(config, messages, max_tokens=None):
            return '{"payload":{"delayTimer":0},"reason":"schema wants integer"}'

        agent = PayloadAgent({}, action="nodes/setup/StopBlinkingNodeLed",
                             send=send, goal_check=lambda o: o.get("marker"),
                             max_rounds=3, chat=chat)
        result = agent.run({"delayTimer": ";id>/tmp/led_pwn;#"})
        self.assertEqual(result["status"], "goal_reached")
        self.assertEqual(result["rounds"], 2)
        self.assertEqual(seen[0]["delayTimer"], ";id>/tmp/led_pwn;#")
        self.assertEqual(seen[1], {"delayTimer": 0})
        self.assertEqual(result["history"][0]["status"], "next")

    def test_give_up(self):
        agent = PayloadAgent(
            {}, action="x", send=lambda p: {"result": "invalid"},
            goal_check=lambda o: False, max_rounds=3,
            chat=lambda *a, **k: '{"give_up":true,"reason":"schema blocks strings"}')
        result = agent.run({"a": 1})
        self.assertEqual(result["status"], "give_up")
        self.assertEqual(result["rounds"], 1)

    def test_invalid_payload_is_model_error(self):
        agent = PayloadAgent(
            {}, action="x", send=lambda p: {"result": "invalid"},
            goal_check=lambda o: False, max_rounds=3,
            chat=lambda *a, **k: '{"payload":"not-an-object"}')
        result = agent.run({"a": 1})
        self.assertEqual(result["status"], "model_error")
        self.assertIn("JSON-object payload", result["history"][0]["error"])


if __name__ == "__main__":
    unittest.main()
