# fwmap reference implementation (experimental only)

This directory is **not** part of ModelLens' own static engine. It contains
code copied or invoked from fwmap for comparison:

- `m3_engine.py`: port of `fwmap/m3flow.py` (MIT), with small IDA-compatibility
  patches (`_assign` declarations, comment stripping).
- `m3_local.py`: wrapper combining `m3_engine` with an API profile.
- `m3_backend.py`: invokes the fwmap Ghidra M3 command.
- `m3_import.py`: converts fwmap `flow.json` into ModelLens schema.
- `taint.txt`: fwmap taint catalog.
- tests prefixed `test_m3_*`.

These files may be used to reproduce or compare FWMAP results, but they must
not be presented as ModelLens' original implementation. The main pipeline does
not import them; `chain_engine` defaults to `hybrid` (may-flow + backward
slicing).
