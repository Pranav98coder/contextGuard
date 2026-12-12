import reports


def test_export_orders_invokes_exporter(monkeypatch):
    calls = []
    monkeypatch.setattr(reports.subprocess, "run", lambda *a, **k: calls.append((a, k)))
    out = reports.export_orders("csv")
    assert out.endswith("orders.csv")
    assert len(calls) == 1
