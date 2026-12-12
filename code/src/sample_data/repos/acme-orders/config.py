import os

import yaml


class Config:
    DB_PATH = os.environ.get("ACME_DB_PATH", "acme.db")
    UPLOAD_DIR = os.environ.get("ACME_UPLOAD_DIR", "/srv/acme/uploads")
    SECRET_KEY = "acme-flask-secret-9f8e7d6c5b4a"
    DB_PASSWORD = "Sup3rS3cret!2024"


def load_settings(path="settings.yaml"):
    with open(path) as fh:
        return yaml.load(fh, Loader=yaml.Loader)
