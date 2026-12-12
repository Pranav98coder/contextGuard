"""ACME Orders API - synthetic sample service.

WARNING: this repository intentionally contains seeded security vulnerabilities
for ContextGuard tests and demos. Do not deploy it.
"""
from flask import Flask, jsonify, request, send_file

import db
import files
import reports
from auth import admin_required, login_required
from config import Config

app = Flask(__name__)
app.config.from_object(Config)


@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/api/orders/<order_id>")
@login_required
def get_order(order_id):
    return jsonify(db.get_order(order_id))


@app.route("/api/orders/search")
@login_required
def search_orders():
    term = request.args.get("q", "")
    return jsonify(db.search_orders(term))


@app.route("/api/admin/users")
@admin_required
def list_users():
    return jsonify(db.list_users())


@app.route("/api/reports/export", methods=["POST"])
@login_required
def export_report():
    fmt = request.args.get("format", "csv")
    return jsonify({"path": reports.export_orders(fmt)})


@app.route("/api/files/download")
@login_required
def download_file():
    name = request.args.get("name", "")
    return send_file(files.resolve_upload(name))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
