"""Line tracer injected into the test run (Python 3.12+, sys.monitoring).

Records which lines of the target files execute, to tell "no test reaches this
control" from "tests run it but nothing fails when it is removed". Inert unless
UNGUARD_TARGETS is set. Each line fires once (the callback disables itself).
"""

import atexit
import json
import os
import sys

_targets = os.environ.get("UNGUARD_TARGETS")
_out = os.environ.get("UNGUARD_TRACE_OUT")

if _targets and _out and hasattr(sys, "monitoring"):
    _mon = sys.monitoring
    _wanted = {os.path.realpath(p) for p in _targets.split(os.pathsep) if p}
    _tool = None
    for _candidate in (3, 4):  # ids not reserved for debuggers, coverage or profilers
        try:
            _mon.use_tool_id(_candidate, "unguard")
            _tool = _candidate
            break
        except ValueError:
            continue
    if _tool is not None:
        _hits: dict[str, set[int]] = {}
        _resolved: dict[str, str | None] = {}

        def _on_line(code, line):
            fn = code.co_filename
            real = _resolved.get(fn, False)
            if real is False:
                real = os.path.realpath(fn)
                real = real if real in _wanted else None
                _resolved[fn] = real
            if real is None:
                return _mon.DISABLE
            _hits.setdefault(real, set()).add(line)
            return _mon.DISABLE

        def _dump():
            try:
                with open(f"{_out}.{os.getpid()}", "w") as fh:
                    json.dump({k: sorted(v) for k, v in _hits.items()}, fh)
            except OSError:
                pass

        _mon.register_callback(_tool, _mon.events.LINE, _on_line)
        _mon.set_events(_tool, _mon.events.LINE)
        atexit.register(_dump)
