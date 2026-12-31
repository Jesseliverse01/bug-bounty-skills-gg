"""Pytest compatibility shim for script-style tests in this directory.

test_tools.py is written as a standalone script and takes a `work` directory
argument. Under pytest it is collected as a test function, so provide the
fixture here. The script still runs standalone as before.
"""
import pytest


@pytest.fixture
def work(tmp_path):
    return tmp_path
