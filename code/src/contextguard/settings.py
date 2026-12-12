import os

SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES_DIR = (os.environ.get("CG_SAMPLES_DIR") or os.path.join(SRC_DIR, "sample_data"))
DATA_DIR = (os.environ.get("CG_DATA_DIR") or os.path.join(os.path.dirname(os.path.dirname(SRC_DIR)), ".data"))
POLICY_FILE = (os.environ.get("CG_POLICY_FILE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "policy.yaml"))
FRONTEND_DIST = (os.environ.get("CG_FRONTEND_DIST") or os.path.join(SRC_DIR, "frontend", "dist"))
CONTEXT_BUDGET = int((os.environ.get("CG_CONTEXT_BUDGET_LINES") or "1500"))
MAX_UPLOAD_MB = int((os.environ.get("CG_MAX_UPLOAD_MB") or "50"))
# Repository archives (read-only): every *.zip here is extracted once into <DATA_DIR>/archives/<name>.
REPO_ROOT = os.path.dirname(os.path.dirname(SRC_DIR))
REPO_ARCHIVES_DIR = (os.environ.get("CG_REPO_ARCHIVES_DIR") or os.path.join(REPO_ROOT, "repo-archives"))
# Preferred repository in the UI/API; when it is not loaded the first available repository is used.
DEFAULT_REPO = (os.environ.get("CG_DEFAULT_REPO") or "atlas-order-services")
