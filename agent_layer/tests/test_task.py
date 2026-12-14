"""Synthetic checks for the agent-task/1 object."""
import unittest

from agent_layer import task


class TestTask(unittest.TestCase):
    def test_build_normalizes_scope_and_limits(self):
        value = task.build(goal='检查命令注入', focus='cmdi',
                           workflow='autonomous_static_analysis',
                           binary='fw.elf', address='0x451a8',
                           scope_addresses=['0x1000', '0x1000', '0X2000'],
                           limits={'max_rounds': 6, 'max_tool_calls': 16})
        self.assertEqual(value['schema'], 'agent-task/1')
        self.assertEqual(value['workflow'], 'autonomous_static_analysis')
        self.assertEqual(value['scope_addresses'], ['0x1000', '0X2000'])
        self.assertEqual(value['limits'], {'max_rounds': 6, 'max_tool_calls': 16})
        self.assertEqual(value['constraints'], list(task.DEFAULT_CONSTRAINTS))
        task.validate(value)

    def test_invalid_task_fields_are_rejected(self):
        for kwargs in (
                {'focus': 'unknown'},
                {'workflow': 'unknown'},
                {'goal': 'x' * (task.MAX_GOAL + 1)},
                {'address': 'not-an-address'},
                {'scope_addresses': ['nope']},
                {'limits': {'max_rounds': 0}},
                {'limits': {'max_tool_calls': True}}):
            with self.assertRaises(ValueError):
                task.build(**kwargs)

    def test_validate_rejects_wrong_schema(self):
        value = task.build(workflow='candidate_review')
        value['schema'] = 'agent-task/0'
        with self.assertRaises(ValueError):
            task.validate(value)
        with self.assertRaises(ValueError):
            task.validate(None)

    def test_workflow_returns_none_for_absent_task(self):
        self.assertIsNone(task.workflow(None))
        self.assertEqual(task.workflow({'workflow': 'candidate_review'}), 'candidate_review')


if __name__ == '__main__':
    unittest.main()
