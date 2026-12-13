"""Deterministic support layer for the review/explore agent loop.

The package is intentionally import-light: ``memory`` and ``gate`` are imported
explicitly by ``agent.py`` and by the tests, so importing this package never
pulls in the agent CLI or the IDA/model clients.
"""
