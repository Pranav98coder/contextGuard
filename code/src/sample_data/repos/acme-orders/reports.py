import subprocess

EXPORT_DIR = "exports"


def export_orders(fmt):
    out = f"{EXPORT_DIR}/orders.{fmt}"
    subprocess.run(f"acme-export --format {fmt} --out {out}", shell=True, check=False)
    return out
