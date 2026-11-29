"""Lines of Linux, cloud and network logs, written after the public descriptions of their formats,
for the B7 tests and goldens."""
import json

SYSLOG_CRON = b"Nov 21 09:00:01 web-01 CRON[2201]: (root) CMD (run-parts /etc/cron.hourly)\n"
SYSLOG_ISO = b"2026-11-21T09:00:01.123456+09:00 web-01 systemd[1]: Started Session 4 of user alice.\n"
SSH_ACCEPTED = (b"Nov 21 09:00:05 web-01 sshd[101]: Accepted publickey for alice from 203.0.113.7 port 51023 ssh2: "
                b"ED25519 SHA256:abc\n")
SSH_FAILED = b"Nov 21 09:00:01 web-01 sshd[101]: Failed password for invalid user admin from 203.0.113.7 port 51022 ssh2\n"
SSH_INVALID = b"Nov 21 09:00:00 web-01 sshd[100]: Invalid user admin from 203.0.113.7 port 51021\n"
SUDO = b"Nov 21 09:01:00 web-01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow\n"
USERADD = b"Nov 21 09:02:00 web-01 useradd[3001]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor\n"

AUDIT_CWD = b'type=CWD msg=audit(1795251602.000:457): cwd="/root"\n'
AUDIT_LOGIN = (b"type=USER_LOGIN msg=audit(1795251601.123:456): pid=101 uid=0 auid=1000 ses=3 msg='op=login "
               b"acct=\"alice\" exe=\"/usr/sbin/sshd\" hostname=? addr=203.0.113.7 terminal=ssh res=success'\n")
AUDIT_AUTH_FAIL = (b"type=USER_AUTH msg=audit(1795251600.500:455): pid=100 uid=0 auid=4294967295 ses=4294967295 "
                   b"msg='op=PAM:authentication grantors=? acct=\"admin\" exe=\"/usr/sbin/sshd\" hostname=203.0.113.7 "
                   b"addr=203.0.113.7 terminal=ssh res=failed'\n")
AUDIT_CMD = (b"type=USER_CMD msg=audit(1795251660.000:470): pid=3000 uid=1000 auid=1000 ses=3 msg='cwd=\"/home/alice\" "
             b"cmd=636174202F6574632F736861646F77 exe=\"/usr/bin/sudo\" terminal=pts/0 res=success'\n")
AUDIT_SYSCALL = (b'type=SYSCALL msg=audit(1795251602.000:457): arch=c000003e syscall=59 success=yes exit=0 ppid=100 '
                 b'pid=200 auid=1000 uid=0 comm="bash" exe="/usr/bin/bash" key=(null)\n')
AUDIT_PROCTITLE = b"type=PROCTITLE msg=audit(1795251602.000:457): proctitle=2F62696E2F62617368002D63006964\n"
AUDIT_ADD_USER = (b"type=ADD_USER msg=audit(1795251720.000:480): pid=3001 uid=0 auid=1000 ses=3 msg='op=add-user "
                  b"id=1001 exe=\"/usr/sbin/useradd\" hostname=web-01 addr=? terminal=pts/0 res=success'\n")
AUDIT_CONNECT = (b'type=SYSCALL msg=audit(1795251603.000:458): arch=c000003e syscall=42 success=yes exit=0 ppid=100 '
                 b'pid=201 auid=1000 uid=0 comm="nc" exe="/usr/bin/nc" key=(null)\n')
AUDIT_EXECVE = b'type=EXECVE msg=audit(1795251602.000:457): argc=3 a0="bash" a1="-c" a2=6964\n'
AUDIT_DEL_USER = (b"type=DEL_USER msg=audit(1795251730.000:481): pid=3002 uid=0 auid=1000 ses=3 msg='op=delete-user "
                  b"acct=\"backdoor\" exe=\"/usr/sbin/userdel\" hostname=web-01 addr=? terminal=pts/0 res=success'\n")
AUDIT_CONFIG_CHANGE = (b"type=CONFIG_CHANGE msg=audit(1795251690.000:990): auid=0 ses=1 op=remove_rule "
                       b"key=\"exec\" list=4 res=1\n")
AUDIT_DAEMON_END =b"node=web-01 type=DAEMON_END msg=audit(1795251700.000:999): op=terminate auid=0 pid=1 res=success\n"


def _line(value: dict) -> bytes:
    return json.dumps(value).encode() + b"\n"


JOURNAL_SYSTEMD = _line({"__REALTIME_TIMESTAMP": "1795251601123456", "_HOSTNAME": "web-01", "_TRANSPORT": "journal",
                         "SYSLOG_IDENTIFIER": "systemd", "_PID": "1", "MESSAGE": "Started Session 4 of user alice."})
JOURNAL_SSH = _line({"__REALTIME_TIMESTAMP": "1795251605000001", "_HOSTNAME": "web-01", "_TRANSPORT": "syslog",
                     "SYSLOG_IDENTIFIER": "sshd", "_PID": "101",
                     "MESSAGE": "Accepted password for bob from 198.51.100.2 port 2222 ssh2"})
JOURNAL_SUDO = _line({"__REALTIME_TIMESTAMP": "1795251660000000", "_HOSTNAME": "web-01", "_TRANSPORT": "syslog",
                      "SYSLOG_IDENTIFIER": "sudo", "_PID": "3000",
                      "MESSAGE": "   bob : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id"})

ZEEK_HEADER = (b"#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\t%s\n"
               b"#open\t2026-11-21-09-00-00\n#fields\t%s\n#types\t%s\n")
ZEEK_CONN = ZEEK_HEADER % (b"conn", b"\t".join([b"ts", b"uid", b"id.orig_h", b"id.orig_p", b"id.resp_h", b"id.resp_p",
                                                b"proto", b"service", b"orig_bytes", b"resp_bytes", b"conn_state"]),
                           b"time\tstring\taddr\tport\taddr\tport\tenum\tstring\tcount\tcount\tstring") + \
    b"1795251601.123456\tCx1\t10.0.0.5\t49152\t198.51.100.9\t443\ttcp\tssl\t1200\t-\tSF\n#close\t2026-11-21-10-00-00\n"
ZEEK_HTTP = ZEEK_HEADER % (b"http", b"\t".join([b"ts", b"uid", b"id.orig_h", b"id.orig_p", b"id.resp_h", b"id.resp_p",
                                                b"method", b"host", b"uri", b"user_agent", b"status_code"]),
                           b"time\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring\tstring\tcount") + \
    b"1795251601.5\tCx3\t10.0.0.5\t49153\t198.51.100.10\t80\tGET\tevil.example\t/a.ps1\tcurl/8.0\t200\n"
ZEEK_DNS = _line({"ts": 1795251601.5, "uid": "Cx2", "id.orig_h": "10.0.0.5", "id.orig_p": 5353, "id.resp_h": "10.0.0.1",
                  "id.resp_p": 53, "proto": "udp", "query": "evil.example", "qtype_name": "A"})
ZEEK_SSL = _line({"ts": 1795251602.25, "uid": "Cx4", "id.orig_h": "10.0.0.5", "id.orig_p": 49154,
                  "id.resp_h": "198.51.100.9", "id.resp_p": 443, "version": "TLSv13", "server_name": "c2.example"})
ZEEK_FILES = _line({"ts": 1795251603.0, "fuid": "F1", "uid": "Cx3", "source": "HTTP", "mime_type": "text/plain",
                    "_path": "files"})

EVE = {"timestamp": "2026-11-21T09:00:01.123456+0000", "flow_id": 1234567, "in_iface": "eth0", "src_ip": "10.0.0.5",
       "src_port": 49152, "dest_ip": "198.51.100.9", "dest_port": 443, "proto": "TCP"}
EVE_FLOW = _line({**EVE, "event_type": "flow", "flow": {"pkts_toserver": 10, "bytes_toserver": 1200}})
EVE_ALERT = _line({**EVE, "event_type": "alert", "alert": {"action": "allowed", "signature_id": 2000001,
                                                           "signature": "ET MALWARE Test", "category": "A", "severity": 1}})
EVE_DNS = _line({**EVE, "dest_port": 53, "proto": "UDP", "event_type": "dns",
                 "dns": {"type": "query", "rrname": "evil.example", "rrtype": "A"}})
EVE_DNS3 = _line({**EVE, "dest_port": 53, "proto": "UDP", "event_type": "dns",
                  "dns": {"version": 3, "type": "request", "queries": [{"rrname": "c2.example", "rrtype": "A"}]}})
EVE_HTTP = _line({**EVE, "dest_port": 80, "event_type": "http",
                  "http": {"hostname": "evil.example", "url": "/a.ps1", "http_method": "GET",
                           "http_user_agent": "curl/8.0", "status": 200}})
EVE_TLS = _line({**EVE, "event_type": "tls", "tls": {"sni": "c2.example", "version": "TLS 1.3"}})

IDENTITY = {"type": "IAMUser", "principalId": "AIDAEXAMPLE", "arn": "arn:aws:iam::123456789012:user/alice",
            "accountId": "123456789012", "userName": "alice"}


def _trail(*events: dict) -> bytes:
    base = {"eventVersion": "1.08", "awsRegion": "us-east-1", "recipientAccountId": "123456789012",
            "userIdentity": IDENTITY, "sourceIPAddress": "203.0.113.7", "userAgent": "aws-cli/2.15"}
    return json.dumps({"Records": [{**base, **e} for e in events]}).encode()


CT_DESCRIBE = _trail({"eventTime": "2026-11-21T09:00:00Z", "eventSource": "ec2.amazonaws.com",
                      "eventName": "DescribeInstances", "sourceIPAddress": "ec2.amazonaws.com"})
CT_LOGIN_FAIL = _trail({"eventTime": "2026-11-21T09:00:01Z", "eventSource": "signin.amazonaws.com",
                        "eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Failure"},
                        "errorMessage": "Failed authentication"})
CT_ACCESS_KEY = _trail({"eventTime": "2026-11-21T09:03:00Z", "eventSource": "iam.amazonaws.com",
                        "eventName": "CreateAccessKey", "requestParameters": {"userName": "backdoor"}})
CT_STOP = _trail({"eventTime": "2026-11-21T09:05:00Z", "eventSource": "cloudtrail.amazonaws.com",
                  "eventName": "StopLogging", "requestParameters": {"name": "main"}})
