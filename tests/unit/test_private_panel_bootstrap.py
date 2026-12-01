"""Expose the private bootstrap portable suite to the existing mandatory CI loop."""
from pathlib import Path
import unittest

SOURCE=Path(__file__).resolve().parents[2]/'operations/private_panel_bootstrap'


def load_tests(loader,tests,pattern):
    # A separate loader keeps the caller's top-level import directory unchanged.
    return unittest.TestLoader().discover(str(SOURCE),pattern='test_private_admin_*.py')


if __name__=='__main__':unittest.main(verbosity=2)
