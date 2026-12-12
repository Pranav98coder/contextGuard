import os

from config import Config


def resolve_upload(name):
    return os.path.join(Config.UPLOAD_DIR, name)
