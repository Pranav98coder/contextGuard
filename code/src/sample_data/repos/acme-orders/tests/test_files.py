import files


def test_resolve_upload_keeps_file_name():
    assert files.resolve_upload("report.pdf").endswith("report.pdf")
