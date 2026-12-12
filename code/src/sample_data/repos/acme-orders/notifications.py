# Generated with an AI coding assistant (AI-assisted code).
import requests

WEBHOOK_URL = "https://hooks.example.internal/acme/orders"


def notify_order_shipped(order_id, email):
    payload = {"order": order_id, "email": email}
    return requests.post(WEBHOOK_URL, json=payload, timeout=5, verify=False)
