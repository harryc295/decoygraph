from lambda_function import _decoy_arn_from_event, _is_decoy_arn


def test_decoy_arn_from_event_role_arn():
    detail = {"requestParameters": {"roleArn": "arn:aws:iam::123:role/decoygraph-foo"}}
    assert _decoy_arn_from_event(detail) == "arn:aws:iam::123:role/decoygraph-foo"


def test_decoy_arn_from_event_bucket_name():
    detail = {"requestParameters": {"bucketName": "decoygraph-bucket-123"}}
    assert _decoy_arn_from_event(detail) == "arn:aws:s3:::decoygraph-bucket-123"


def test_decoy_arn_from_event_no_match():
    assert _decoy_arn_from_event({"requestParameters": {}}) is None


def test_is_decoy_arn_true_for_role_and_bucket_and_secret():
    assert _is_decoy_arn("arn:aws:iam::123:role/decoygraph-foo")
    assert _is_decoy_arn("arn:aws:s3:::decoygraph-bucket-123")
    assert _is_decoy_arn("arn:aws:secretsmanager:us-east-1:123:secret:decoygraph-foo-AbCdEf")


def test_is_decoy_arn_false_for_legit_resource():
    assert not _is_decoy_arn("arn:aws:iam::123:role/prod-deploy-role")
    assert not _is_decoy_arn("arn:aws:s3:::my-real-bucket")
