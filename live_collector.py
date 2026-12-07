"""Compatibility entry point for intrusion_monitor.collector."""

import sys
from intrusion_monitor import collector

if __name__ == "__main__":
    collector.main()
else:
    # Keep module-level overrides shared with the packaged implementation.
    sys.modules[__name__] = collector
