"""Add one diagnostic-only scope to the frozen continuity supervisor."""
import importlib.util
from pathlib import Path

path = Path(__file__).with_name("run-production-reliability.py")
spec = importlib.util.spec_from_file_location("continuity_supervisor", path)
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)
supervisor.MODES["diagnostic"] = (3, 960, 30, 35, 120, 120)
raise SystemExit(supervisor.main())
