"""Phase F15: sources the baseline table did not have. Cloud logs (GCP audit, Google Workspace, Okta, GuardDuty,
NSG and VPC flows, S3 and ELB access), perimeter devices (FortiGate, PAN-OS, Cisco ASA, Check Point, Squid,
nfdump), mail files and EDR exports (CrowdStrike, SentinelOne, Carbon Black, Elastic Defend). The inputs are
the vendors' documented examples, written again here."""
import hashlib

import orjson
import pytest

from casestrata.core import normalize
from casestrata.core.parsers import registry
from casestrata.core.parsers import cloud_f15 as cf
from casestrata.core.parsers import mail
from casestrata.core.parsers import perimeter_logs as pl
from test_core_browsers import parse
from test_core_windows import records

NORM = normalize.default()


def typed(fields, artifact):
    got = NORM.apply(fields, artifact)
    return got, NORM.evidence_of(got.event_type)


def chosen(data: bytes, lineage: str) -> str:
    return registry.choose(data[:4096], lineage.rsplit("/", 1)[-1], lineage=lineage).parser.name


def rows(parser, data, lineage="root:x/log"):
    return records(parse(parser, data, lineage))


def entry(method, resource, status=None):
    proto = {"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "methodName": method, "serviceName": "iam.googleapis.com",
             "resourceName": resource, "authenticationInfo": {"principalEmail": "eve@evil.example"},
             "requestMetadata": {"callerIp": "203.0.113.9", "callerSuppliedUserAgent": "gcloud"}}
    if status is not None:
        proto["status"] = {"code": status}
    return {"protoPayload": proto, "insertId": "x1", "resource": {"type": "project", "labels": {"project_id": "prod-1"}},
            "timestamp": "2022-10-22T10:11:12.345Z", "severity": "NOTICE",
            "logName": "projects/prod-1/logs/cloudaudit.googleapis.com%2Factivity"}


def test_gcp_audit_logs():
    data = orjson.dumps([entry("SetIamPolicy", "projects/prod-1"), entry("storage.objects.get", "projects/_/buckets/b/objects/x", 7)])
    assert chosen(data, "root:x/gcp.json") == "gcp_audit"
    iam, read = rows(cf.GcpAuditParser(), data)
    got, kind = typed(iam.fields, "gcp_audit")
    assert (got.event_type, kind, got.columns["actor_account"], got.columns["src_ip"], got.host, got.channel) == \
        ("iam_policy_changed", "account", "eve@evil.example", "203.0.113.9", "prod-1", "activity")
    got, kind = typed(read.fields, "gcp_audit")
    assert (got.event_type, kind, got.columns["outcome"]) == ("cloud_object_read", "access", "failure")


def test_google_workspace_okta_and_guardduty():
    activity = {"kind": "admin#reports#activity", "id": {"time": "2022-10-22T10:11:12.000Z", "applicationName": "login"},
                "actor": {"email": "bob@corp.example"}, "ipAddress": "203.0.113.9",
                "events": [{"type": "login", "name": "login_failure", "parameters": [{"name": "login_type", "value": "google_password"}]}]}
    data = orjson.dumps({"kind": "admin#reports#activities", "items": [activity]})
    assert chosen(data, "root:x/login.json") == "gworkspace"
    (one,) = rows(cf.WorkspaceParser(), data)
    got, kind = typed(one.fields, "gworkspace")
    assert (got.event_type, kind, got.columns["outcome"], got.columns["src_ip"]) == ("logon", "logon", "failure", "203.0.113.9")
    okta = {"uuid": "u1", "published": "2022-10-22T10:11:12.345Z", "eventType": "user.session.start",
            "actor": {"alternateId": "bob@corp.example", "type": "User"}, "client": {"ipAddress": "203.0.113.9",
                                                                                   "userAgent": {"rawUserAgent": "curl/8"}},
            "outcome": {"result": "SUCCESS"}, "displayMessage": "User login to Okta", "target": []}
    data = orjson.dumps(okta) + b"\n"
    assert chosen(data, "root:x/okta.json") == "okta"
    got, kind = typed(rows(cf.OktaParser(), data)[0].fields, "okta")
    assert (got.event_type, kind, got.columns["outcome"], got.columns["actor_account"]) == ("logon", "logon", "success",
                                                                                           "bob@corp.example")
    finding = {"detail-type": "GuardDuty Finding", "source": "aws.guardduty", "detail": {
        "accountId": "111122223333", "type": "UnauthorizedAccess:EC2/SSHBruteForce", "severity": 5, "title": "SSH brute force",
        "createdAt": "2022-10-22T10:11:12Z", "updatedAt": "2022-10-22T10:20:00Z",
        "resource": {"resourceType": "Instance", "instanceDetails": {"instanceId": "i-1"}},
        "service": {"action": {"networkConnectionAction": {"remoteIpDetails": {"ipAddressV4": "203.0.113.9"}}}}}}
    data = orjson.dumps(finding)
    assert chosen(data, "root:x/finding.json") == "guardduty"
    got, kind = typed(rows(cf.GuardDutyParser(), data)[0].fields, "guardduty")
    assert (got.event_type, kind, got.attrs["rule_name"], got.columns["src_ip"], got.attrs["object_name"]) == \
        ("security_alert", "detection", "UnauthorizedAccess:EC2/SSHBruteForce", "203.0.113.9", "i-1")


def test_flow_logs_of_azure_and_aws():
    nsg = {"records": [{"time": "2022-10-22T10:11:12Z", "systemId": "s", "category": "NetworkSecurityGroupFlowEvent",
                        "resourceId": "/SUBSCRIPTIONS/X/NSG", "properties": {"Version": 2, "flows": [{"rule": "DefaultRule_DenyAllInBound",
                        "flows": [{"mac": "000D3AF87856", "flowTuples": ["1666433472,203.0.113.9,10.0.0.4,51514,3389,T,I,D,B,,,,",
                                                                         "1666433473,10.0.0.4,13.67.143.118,44931,443,T,O,A,E,1,66,1,66"]}]}]}}]}
    data = orjson.dumps(nsg)
    assert chosen(data, "root:x/PT1H.json") == "azure_nsg_flow"
    denied, allowed = rows(cf.NsgFlowParser(), data)
    got, kind = typed(denied.fields, "azure_nsg_flow")
    assert (got.event_type, kind, got.columns["outcome"], got.columns["dst_port"], got.times[0].raw) == \
        ("network_flow", "network", "failure", 3389, "1666433472")
    assert typed(allowed.fields, "azure_nsg_flow")[0].attrs["bytes_out"] == 66
    vpc = b"2 123456789010 eni-1235b8ca123456789 203.0.113.9 172.31.16.139 51514 22 6 20 4249 1418530010 1418530070 REJECT OK\n"
    assert chosen(vpc, "root:x/vpc.log") == "vpc_flow"
    got, kind = typed(rows(cf.VpcFlowParser(), vpc)[0].fields, "vpc_flow")
    assert (got.event_type, got.columns["outcome"], got.attrs["protocol"], got.host) == ("network_flow", "failure", "tcp",
                                                                                        "123456789010")
    custom = b"version vpc-id srcaddr dstaddr srcport dstport protocol action start\n5 vpc-1 10.0.0.5 203.0.113.9 51514 443 6 ACCEPT 1418530010\n"
    got, _ = typed(rows(cf.VpcFlowParser(), custom)[0].fields, "vpc_flow")
    assert (got.columns["dst_ip"], got.columns["outcome"]) == ("203.0.113.9", "success")


def test_s3_and_load_balancer_access_logs():
    s3 = (b'79a59df900b949e5 awsexamplebucket1 [06/Feb/2019:00:00:38 +0000] 192.0.2.3 arn:aws:iam::111122223333:user/eve '
          b'3E57427F3EXAMPLE REST.GET.OBJECT dump.sql "GET /awsexamplebucket1/dump.sql HTTP/1.1" 200 - 113 113 7 - "-" '
          b'"aws-cli/2.0" - s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234= SigV4 '
          b'ECDHE-RSA-AES128-GCM-SHA256 AuthHeader awsexamplebucket1.s3.us-west-1.amazonaws.com TLSv1.2\n')
    assert chosen(s3, "root:x/2019-02-06-00-00-38-5A51") == "s3_access"
    got, kind = typed(rows(cf.S3AccessParser(), s3)[0].fields, "s3_access")
    assert (got.event_type, kind, got.attrs["object_name"], got.columns["src_ip"], got.times[0].raw) == \
        ("cloud_object_read", "access", "dump.sql", "192.0.2.3", "2019-02-06T00:00:38+00:00")
    alb = (b'https 2022-10-22T10:11:12.345678Z app/my-lb/50dc6c495c0c9188 203.0.113.9:51514 10.0.0.5:80 0.000 0.001 0.000 200 200 '
           b'34 366 "GET https://www.example.com:443/shell.php HTTP/1.1" "curl/8.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 '
           b'arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/my-targets/73e2d6bc24d8a067 "Root=1-58337262" '
           b'"www.example.com" "arn:aws:acm:x" 0 2022-10-22T10:11:12.344000Z "forward" "-" "-"\n')
    assert chosen(alb, "root:x/alb.log") == "elb_access"
    got, kind = typed(rows(cf.ElbAccessParser(), alb)[0].fields, "elb_access")
    assert (got.event_type, kind, got.columns["src_ip"], got.attrs["url"], got.columns["domain"]) == \
        ("web_request", "network", "203.0.113.9", "https://www.example.com:443/shell.php", "www.example.com")


# --- perimeter --------------------------------------------------------------------------------------------

def test_fortigate_traffic_and_vpn():
    data = (b'date=2022-10-22 time=10:11:12 devname="FG100E" devid="FG100E4Q0000" logid="0000000013" type="traffic" '
            b'subtype="forward" level="notice" vd="root" srcip=10.0.0.5 srcport=51514 srcintf="port1" dstip=203.0.113.9 '
            b'dstport=443 dstintf="wan1" policyid=1 proto=6 action="accept" service="HTTPS"\n'
            b'date=2022-10-22 time=10:12:00 devname="FG100E" devid="FG100E4Q0000" logid="0101039426" type="event" subtype="vpn" '
            b'level="alert" vd="root" action="ssl-login-fail" tunneltype="ssl-web" remip=203.0.113.9 user="admin" '
            b'reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"\n')
    assert chosen(data, "root:x/forti.log") == "fortigate"
    traffic, vpn = rows(pl.FortiGateParser(), data)
    got, kind = typed(traffic.fields, "fortigate")
    assert (got.event_type, kind, got.host, got.columns["outcome"], got.columns["dst_port"]) == \
        ("network_connect", "network", "fg100e", "success", 443)
    got, kind = typed(vpn.fields, "fortigate")
    assert (got.event_type, kind, got.columns["target_account"], got.columns["outcome"], got.columns["src_ip"]) == \
        ("vpn_session", "logon", "admin", "failure", "203.0.113.9")


def test_palo_alto_traffic_and_globalprotect():
    traffic = (b"<14>Oct 22 10:11:12 PA-FW 1,2022/10/22 10:11:12,001801000000,TRAFFIC,end,2560,2022/10/22 10:11:12,10.0.0.5,"
               b"203.0.113.9,0.0.0.0,0.0.0.0,Allow-Web,corp\\bob,,web-browsing,vsys1,trust,untrust,ethernet1/1,ethernet1/2,"
               b"Log-Fwd,2022/10/22 10:11:12,12345,1,51514,443,0,0,0x400000,tcp,allow,1234\n")
    assert chosen(traffic, "root:x/pan.log") == "panos"
    got, kind = typed(rows(pl.PanOsParser(), traffic)[0].fields, "panos")
    assert (got.event_type, kind, got.columns["src_ip"], got.columns["dst_port"], got.attrs["rule_name"]) == \
        ("network_connect", "network", "10.0.0.5", 443, "Allow-Web")
    gp = (b"1,2022/10/22 10:11:12,001801000000,GLOBALPROTECT,0,2560,2022/10/22 10:11:12,vsys1,gateway-auth,login,LDAP,"
          b"ssl-vpn,corp\\bob,KR,LAPTOP-1,203.0.113.9,,10.10.0.5,,host1,,5.2.8,Windows,10,1,,,,success,,0,user-logon,,GP-Portal\n")
    got, kind = typed(rows(pl.PanOsParser(), gp)[0].fields, "panos")
    assert (got.event_type, kind, got.columns["target_account"], got.columns["src_ip"], got.attrs["workstation"]) == \
        ("vpn_session", "logon", "corp\\bob", "203.0.113.9", "laptop-1")


@pytest.mark.parametrize("message, event_type, kind, check", [
    ("%ASA-6-302013: Built inbound TCP connection 123 for outside:203.0.113.9/51514 (203.0.113.9/51514) to inside:10.0.0.5/443 "
     "(10.0.0.5/443)", "network_connect", "network", {"src_ip": "203.0.113.9", "dst_port": 443, "outcome": "success"}),
    ('%ASA-4-106023: Deny tcp src outside:203.0.113.9/51514 dst inside:10.0.0.5/22 by access-group "outside_in" [0x0, 0x0]',
     "network_connect", "network", {"outcome": "failure", "dst_port": 22}),
    ("%ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.0.0.2 : user = admin : user IP = 203.0.113.9",
     "logon", "logon", {"actor_account": "admin", "outcome": "failure", "src_ip": "203.0.113.9"}),
    ("%ASA-5-111008: User 'admin' executed the 'configure terminal' command.", "privileged_command", "execution",
     {"command_line": "configure terminal"}),
])
def test_cisco_asa_messages(message, event_type, kind, check):
    line = f"Oct 22 2022 10:11:12 asa01 : {message}\n".encode()
    assert chosen(line, "root:x/asa.log") == "cisco_asa"
    (one,) = rows(pl.CiscoAsaParser(), line)
    got, got_kind = typed(one.fields, "cisco_asa")
    assert (got.event_type, got_kind, got.times[0].raw) == (event_type, kind, "2022-10-22T10:11:12")
    assert {k: got.columns.get(k, got.attrs.get(k)) for k in check} == check


def test_check_point_squid_and_nfdump():
    cp = (b'<134>1 2022-10-22T10:11:12Z gw01 CheckPoint 1234 - [Fields@1.3.6.1.4.1.2620 time="1666433472" product="VPN-1 & '
          b'FireWall-1" action="Drop" ifdir="inbound" origin="10.0.0.1" src="203.0.113.9" s_port="51514" dst="10.0.0.5" '
          b'service="22" proto="6" rule_name="Cleanup rule"]\n')
    assert chosen(cp, "root:x/cp.log") == "checkpoint"
    got, kind = typed(rows(pl.CheckPointParser(), cp)[0].fields, "checkpoint")
    assert (got.event_type, kind, got.columns["outcome"], got.attrs["rule_name"], got.times[0].raw) == \
        ("network_connect", "network", "failure", "Cleanup rule", "1666433472")
    squid = b"1666433472.123    120 10.0.0.5 TCP_MISS/200 1234 GET http://evil.example/x.sh bob HIER_DIRECT/203.0.113.9 text/plain\n"
    assert chosen(squid, "root:x/[root]/var/log/squid/access.log") == "squid"
    got, kind = typed(rows(pl.SquidParser(), squid)[0].fields, "squid")
    assert (got.event_type, kind, got.columns["domain"], got.columns["actor_account"]) == ("web_request", "network",
                                                                                          "evil.example", "bob")
    nf = (b"ts,te,td,sa,da,sp,dp,pr,flg,fwd,stos,ipkt,ibyt,opkt,obyt,in,out,sas,das,smk,dmk,dtos,dir,nh,nhb,svln,dvln,ismc,odmc,idmc,"
          b"osmc,mpls1,mpls2,mpls3,mpls4,mpls5,mpls6,mpls7,mpls8,mpls9,mpls10,cl,sl,al,ra,eng,exid,tr\n"
          b"2022-10-22 10:11:12,2022-10-22 10:11:20,8.000,10.0.0.5,203.0.113.9,51514,443,TCP,.AP.SF,0,0,10,5000,0,0,0,0,0,0,0,0,0,0,"
          b"0.0.0.0,0.0.0.0,0,0,00:00:00:00:00:00,00:00:00:00:00:00,00:00:00:00:00:00,00:00:00:00:00:00,0-0-0,0-0-0,0-0-0,0-0-0,"
          b"0-0-0,0-0-0,0-0-0,0-0-0,0-0-0,0-0-0,0.000,0.000,0.000,0.0.0.0,0/0,1,1970-01-01 00:00:00.000\n")
    assert chosen(nf, "root:x/flows.csv") == "nfdump_csv"
    got, kind = typed(rows(pl.NfdumpCsvParser(), nf)[0].fields, "netflow")
    assert (got.event_type, kind, got.columns["dst_ip"], got.attrs["bytes_out"]) == ("network_flow", "network", "203.0.113.9", 5000)


# --- mail ---------------------------------------------------------------------------------------------------

EML = (b"Received: from mx.corp.example (mx.corp.example [10.0.0.25]) by mail.corp.example; Sat, 22 Oct 2022 10:11:13 +0900\r\n"
       b"Received: from evil.example (evil.example [203.0.113.9]) by mx.corp.example; Sat, 22 Oct 2022 10:11:12 +0900\r\n"
       b"From: Billing <billing@evil.example>\r\nTo: bob@corp.example\r\nSubject: Invoice 2022-10\r\n"
       b"Date: Sat, 22 Oct 2022 10:11:12 +0900\r\nMessage-ID: <abc@evil.example>\r\nMIME-Version: 1.0\r\n"
       b"Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nSee the attachment.\r\n"
       b"--b1\r\nContent-Type: application/vnd.ms-excel\r\nContent-Disposition: attachment; filename=\"invoice.xlsm\"\r\n"
       b"Content-Transfer-Encoding: base64\r\n\r\nUEsDBA==\r\n--b1--\r\n")


def test_a_message_and_its_attachment():
    assert chosen(EML, "root:x/mail/invoice.eml") == "mail_eml"
    message, attachment = rows(mail.EmlParser(), EML, "root:x/mail/invoice.eml")
    got, kind = typed(message.fields, "mail")
    assert (got.event_type, kind, got.columns["src_ip"], got.attrs["subject"], got.attrs["description"], got.times[0].raw) == \
        ("mail_message", "network", "203.0.113.9", "Invoice 2022-10", "invoice.xlsm", "2022-10-22T10:11:12+09:00")
    got, kind = typed(attachment.fields, "mail")
    assert (got.event_type, kind, got.attrs["object_name"], got.attrs["file_size"]) == ("mail_attachment", "presence",
                                                                                       "invoice.xlsm", 4)
    assert got.columns["file_hash"] == hashlib.sha256(b"PK\x03\x04").hexdigest()      # UEsDBA== decoded


def test_a_mailbox_is_its_messages():
    box = b"From billing@evil.example Sat Oct 22 01:11:12 2022\n" + EML.replace(b"\r\n", b"\n") + \
        b"\nFrom alice@corp.example Sat Oct 22 02:00:00 2022\nFrom: alice@corp.example\nTo: bob@corp.example\nSubject: hi\n" \
        b"Date: Sat, 22 Oct 2022 11:00:00 +0900\nMessage-ID: <x@corp.example>\n\n>From the start\n"
    assert chosen(box, "root:x/[root]/var/mail/bob") == "mail_mbox"
    found = rows(mail.MboxParser(), box)
    assert [r.fields["kind"] for r in found] == ["message", "attachment", "message"]
    assert found[2].fields["subject"] == "hi"


# --- EDR exports ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("record, profile, artifact, event_type, kind", [
    ({"event_simpleName": "ProcessRollup2", "aid": "a1b2", "ComputerName": "WS01", "timestamp": "1666433472123",
      "ImageFileName": "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami",
      "RawProcessId": "4242", "SHA256HashData": "aa" * 32, "UserName": "bob"},
     "export:crowdstrike_fdr", "crowdstrike", "process_start", "execution"),
    ({"event_simpleName": "NetworkConnectIP4", "aid": "a1b2", "timestamp": "1666433472123", "LocalAddressIP4": "10.0.0.5",
      "LocalPort": "51514", "RemoteAddressIP4": "203.0.113.9", "RemotePort": "443", "Protocol": "6"},
     "export:crowdstrike_fdr", "crowdstrike", "network_connect", "network"),
    ({"event.type": "Process Creation", "event.time": "2022-10-22T10:11:12.345Z", "endpoint.name": "WS01",
      "src.process.name": "explorer.exe", "tgt.process.name": "powershell.exe", "tgt.process.cmdline": "powershell -enc AA==",
      "tgt.process.pid": 4242, "tgt.process.user": "CORP\\bob"},
     "export:sentinelone_dv", "sentinelone", "process_start", "execution"),
    ({"type": "ingress.event.netconn", "computer_name": "WS01", "timestamp": 1666433472.5, "sensor_id": 7, "local_ip": "10.0.0.5",
      "local_port": 51514, "remote_ip": "203.0.113.9", "remote_port": 443, "direction": "outbound", "domain": "evil.example"},
     "export:carbonblack_edr", "carbonblack", "network_connect", "network"),
    ({"@timestamp": "2022-10-22T10:11:12.345Z", "event": {"action": "start", "category": ["process"]},
      "host": {"hostname": "ws01"}, "data_stream": {"dataset": "endpoint.events.process"},
      "process": {"name": "rundll32.exe", "executable": "C:\\Windows\\System32\\rundll32.exe", "pid": 4242,
                  "command_line": "rundll32 x.dll,Run", "parent": {"name": "winword.exe", "pid": 100}}, "user": {"name": "bob"}},
     "export:elastic_endpoint", "elastic_endpoint", "process_start", "execution"),
])
def test_edr_exports(record, profile, artifact, event_type, kind):
    data = orjson.dumps(record) + b"\n"
    parser = registry.choose(data[:4096], "events.json", lineage="root:x/events.json").parser
    assert parser.name == profile
    (one,) = rows(parser, data, "root:x/events.json")
    got, got_kind = typed(one.fields, artifact)
    assert (got.event_type, got_kind) == (event_type, kind)
    assert got.host in ("ws01", "a1b2")
