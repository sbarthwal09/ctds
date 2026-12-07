"""Compatibility entry point for intrusion_monitor.forwarder."""

import sys
from intrusion_monitor import forwarder

if __name__ == "__main__":
    forwarder.main()
else:
    # Keep module-level overrides shared with the packaged implementation.
    sys.modules[__name__] = forwarder
