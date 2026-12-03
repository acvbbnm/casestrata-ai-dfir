"""The first alpha test with a real case (2026-12-01), what was left of the second review: a cloud
record was looked up among the records of the premises by the access key it names, but those were
filed by their accounts only. A key typed on a workstation and used in the cloud an hour later, from
another address and under another name, linked nothing: the one link that needs no guess.
"""
from __future__ import annotations

import pytest

from casestrata.core.analysis import lateral
from query_case import SECOND, T0, Case, reader, rec

KEY = "AKIAIOSFODNN7EXAMPLE"
ARN = "arn:aws:iam::123456789012:user/backup"


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def premises(case, text: str):
    case.stream([rec("p1", host="ws01", at=T0, lane="process",
                     columns={"event_code": "4688", "event_type": "process_start", "actor_account": "CORP\rick",
                              "command_line": text})])


def cloud(case, actor: str, *, address: str = "198.51.100.7", after: int = 3600):
    case.stream([rec("t1", host="123456789012", at=T0 + after * SECOND, artifact="cloudtrail", channel="us-east-1",
                     lane="cloud", columns={"event_code": "ListBuckets", "actor_account": actor, "src_ip": address})],
                artifact="cloudtrail")


def test_an_access_key_typed_on_the_premises_and_used_in_the_cloud_is_a_link(case):
    premises(case, f"aws configure set aws_access_key_id {KEY}")
    cloud(case, f"{ARN} ({KEY})")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    (pivot,) = [p for p in found.items if p.bridge == "shared_identity"]
    assert pivot.value == KEY.lower() and pivot.corroborated_identity and pivot.confidence == "high"
    assert pivot.basis == f"shared_identity+credential:{KEY.lower()}"
    assert (pivot.onprem.host, pivot.cloud.host) == ("ws01", "123456789012")


def test_a_role_both_sides_name_is_a_link_too(case):
    premises(case, f"aws sts assume-role --role-arn {ARN}")
    cloud(case, ARN)
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    assert [(p.bridge, p.value, p.corroborated_identity) for p in found.items] == [("shared_identity", ARN.lower(), True)]


def test_another_key_links_nothing(case):
    premises(case, "aws configure set aws_access_key_id AKIAI44QH8DHBEXAMPLE")
    cloud(case, f"{ARN} ({KEY})")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    assert found.items == ()


def test_a_key_a_person_marked_as_normal_links_nothing(case):
    premises(case, f"aws configure set aws_access_key_id {KEY}")
    cloud(case, f"{ARN} ({KEY})")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn, allowlist=[KEY])
    assert found.items == ()
