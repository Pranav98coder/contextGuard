import os
import shutil
import sys
import tempfile

import pytest

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)
SAMPLE = os.path.join(SRC, "sample_data", "repos", "acme-orders")
PATCHES = os.path.join(SRC, "sample_data", "patches")
os.environ.setdefault("CG_LLM_PROVIDER", "none")  # never call a model in tests
os.environ["CG_AUTH"] = "off"  # most tests use local single-user mode; test_auth.py turns login on


@pytest.fixture()
def data_dir():
    d = tempfile.mkdtemp(prefix="cg_test_")
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture()
def svc(data_dir):
    from contextguard.service import Service
    return Service(data_dir=data_dir)


@pytest.fixture(scope="session")
def full_findings():
    from contextguard.engine import scan_files
    fs, meta = scan_files(SAMPLE)
    return [f.to_dict() for f in fs], meta


def write_repo(tmp_path, files: dict) -> str:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return str(tmp_path)
