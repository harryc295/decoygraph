from decoys import _tags, sanitize_bucket_name, sanitize_role_name, sanitize_secret_name


def test_sanitize_role_name_strips_invalid_chars():
    assert sanitize_role_name("decoy role!!") == "decoygraph-decoy-role--"


def test_sanitize_role_name_truncates_to_64():
    assert len(sanitize_role_name("a" * 100)) == 64


def test_sanitize_role_name_no_double_prefix():
    assert sanitize_role_name("decoygraph-already-prefixed") == "decoygraph-already-prefixed"


def test_sanitize_bucket_name_lowercase_and_unique_suffix():
    name = sanitize_bucket_name("Decoy Bucket")
    assert name.startswith("decoygraph-decoy-bucket-")
    assert name == name.lower()
    assert len(name) <= 63


def test_sanitize_secret_name_allows_slashes():
    assert sanitize_secret_name("prod/db/creds") == "decoygraph-prod/db/creds"


def test_tags_include_decoy_and_path_id():
    tags = _tags({"path_id": "user/alice->role/x"})
    tag_dict = {t["Key"]: t["Value"] for t in tags}
    assert tag_dict["decoygraph:decoy"] == "true"
    assert tag_dict["decoygraph:path-id"] == "user/alice->role/x"
