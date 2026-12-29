"""The command #294 put in CI: the blame-needs-verified-records property, now one of tools/evidence_invariants.py.

  python3 -I tools/blame_needs_signature.py [args]   same as: python3 -I tools/evidence_invariants.py --only blame-needs-verified-records [args]
"""
import os
import runpy
import sys

sys.argv = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence_invariants.py"), "--only", "blame-needs-verified-records",
            *sys.argv[1:]]
runpy.run_path(sys.argv[0], run_name="__main__")
