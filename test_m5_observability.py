import json
import unittest
from unittest.mock import patch

import agent
from agent_layer import metrics, prompt_compact


class PromptCompactionTest(unittest.TestCase):
    def test_compact_plugins_filters_and_truncates_but_keeps_names(self):
        full = [{
            'name': 'toolsearch',
            'tools': [
                {'name': 'plugin.toolsearch.search', 'description': 'x' * 1000,
                 'parameters': {'type': 'object', 'properties': {'query': {'type': 'string'}}}},
                {'name': 'plugin.toolsearch.fetch', 'description': 'fetch', 'parameters': {}},
            ],
        }, {'name': 'empty', 'tools': [{'name': 'other', 'description': 'no'}]}]
        compact = prompt_compact.compact_plugins(
            full, allowlist=['plugin.toolsearch.search'], desc_chars=50)
        self.assertEqual(len(compact), 1)
        self.assertEqual(compact[0]['plugin'], 'toolsearch')
        self.assertEqual([t['name'] for t in compact[0]['tools']], ['plugin.toolsearch.search'])
        self.assertEqual(len(compact[0]['tools'][0]['description']), 50)
        self.assertIn('parameters', compact[0]['tools'][0])
        self.assertLess(prompt_compact.compact_plugin_chars(full, allowlist=['plugin.toolsearch.search'],
                                                            desc_chars=50),
                        len(json.dumps(full, ensure_ascii=False)))

    def test_evidence_item_cap_can_only_lower(self):
        self.assertEqual(prompt_compact.evidence_item_cap({}), 9000)
        self.assertEqual(prompt_compact.evidence_item_cap({'evidence_item_cap_chars': 2000}), 2000)
        self.assertEqual(prompt_compact.evidence_item_cap({'evidence_item_cap_chars': 99999}), 9000)
        self.assertEqual(prompt_compact.evidence_item_cap({'evidence_item_cap_chars': 'bad'}), 9000)


class FinishNormalizationTest(unittest.TestCase):
    def test_missing_empty_findings_on_insufficient_is_defaulted(self):
        state = {'analysis_kind': 'autonomous', 'evidence': [], 'round': 4,
                 'stability_guard': False}
        decision = {'action': 'finish', 'status': 'insufficient_evidence', 'summary': 'none',
                    'evidence': [], 'missing_evidence': [], 'next_steps': []}
        agent.validate_finish(decision, state)
        self.assertEqual(decision['findings'], [])
        self.assertEqual(len(state['finish_normalizations']), 1)

    def test_supported_without_findings_still_rejected(self):
        state = {'analysis_kind': 'autonomous', 'evidence': [], 'round': 1,
                 'stability_guard': False}
        with self.assertRaises(ValueError):
            agent.validate_finish({'action': 'finish', 'status': 'supported', 'summary': 'x',
                                   'evidence': [], 'missing_evidence': [], 'next_steps': []},
                                  state)


class UsageObservabilityTest(unittest.TestCase):
    def test_model_request_captures_usage_and_metrics_summarize(self):
        config = {'llm_base_url': 'http://127.0.0.1:9/v1', 'llm_model': 'synthetic',
                  'timeout_seconds': 1}
        reply = {'choices': [{'finish_reason': 'stop',
                              'message': {'content': '{"action":"finish"}'}}],
                 'usage': {'prompt_tokens': 120, 'completion_tokens': 30, 'total_tokens': 150}}
        with patch.object(agent, 'http_json', return_value=reply):
            raw = agent.model_request(config, [{'role': 'user', 'content': 'x'}])
        self.assertEqual(raw, '{"action":"finish"}')
        self.assertEqual(agent.LAST_MODEL_USAGE['total_tokens'], 150)
        state = {'evidence': [], 'mode': 'api'}
        agent.record_model_usage(state, 1, 'initial')
        agent.LAST_MODEL_USAGE = None
        agent.record_model_usage(state, 1, 'repair')
        self.assertEqual(state['model_usage'][0]['total_tokens'], 150)
        self.assertTrue(state['model_usage'][1]['usage_missing'])
        agent.record_prompt_metrics(state, 1, 'system', 'user',
                                    {'observations': [1], 'omitted_evidence_ids': []})
        summary = metrics.summarize(state)
        self.assertEqual(summary['model_usage']['calls'], 2)
        self.assertEqual(summary['model_usage']['calls_with_usage'], 1)
        self.assertEqual(summary['model_usage']['total_tokens'], 150)
        self.assertEqual(summary['prompt']['total_chars_total'], 10)
        self.assertEqual(summary['online']['online_searches'], 0)
        self.assertEqual(summary['finish_normalizations'], 0)

    def test_usage_missing_when_reply_has_no_usage(self):
        reply = {'choices': [{'finish_reason': 'stop', 'message': {'content': '{}'}}]}
        with patch.object(agent, 'http_json', return_value=reply):
            agent.model_request({'llm_base_url': 'http://127.0.0.1:9/v1', 'llm_model': 'm',
                                 'timeout_seconds': 1}, [{'role': 'user', 'content': 'x'}])
        self.assertIsNone(agent.LAST_MODEL_USAGE)


if __name__ == '__main__':
    unittest.main()
