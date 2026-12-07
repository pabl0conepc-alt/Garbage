"""Testes do lote D01 (grupo D — forense de hosts e sistemas).

Fixtures sintéticas em memória, sem rede e sem acesso a disco.
"""

import json
import plistlib
import unittest
from datetime import datetime, timezone

from garbage_intel.errors import ValidationError
from garbage_intel.modules import (
    mobile_backup_cand_d1 as mobile,
    unix_artifacts_cand_d1 as unix,
    windows_artifacts_cand_d1 as win,
)

# ---------------------------------------------------------------------------
# Fixtures Unix


RSYSLOG = """<134>1 2026-12-06T10:00:00Z host1 sshd 1234 ID47 [exampleSDID@32473 iut="3"] Accepted publickey for pablo
Dec  6 10:01:00 host1 sshd[1234]: Failed password for root from 192.0.2.10 port 22
<13>Dec  6 10:02:00 host1 cron[99]: (root) CMD (run-parts /etc/cron.hourly)
linha sem formato nenhum
"""

SYSLOG_NG = """Dec  6 10:00:00 host1 NetworkManager[100]: <info>  [123] device (eth0): state change
Dec  6 10:01:00 host1 kernel: [    0.000000] Linux version 6.6.0
"""

JOURNAL = """__CURSOR=s=abc;123
__REALTIME_TIMESTAMP=1765010400000000
MESSAGE=Accepted publickey for pablo
PRIORITY=6
_SYSTEMD_UNIT=sshd.service
_HOSTNAME=host1

__CURSOR=s=abc;124
__REALTIME_TIMESTAMP=1765010460000000
MESSAGE=Failed password for root
PRIORITY=4
_SYSTEMD_UNIT=sshd.service
"""

AUDIT_RULES = """-w /etc/passwd -p wa -k passwd_changes
-a always,exit -F arch=b64 -S openat -F exit=-EACCES -k access
-a never,task -F auid=1000
"""

AUDITD_CONF = """# auditd.conf
log_file = /var/log/audit/audit.log
max_log_file = 8
num_logs = 5
max_log_file_action = ROTATE
space_left_action = SYSLOG
admin_space_left_action = HALT
"""

FAILLOG = """Username   Failures Max. Failures Latest failure
root            0            0
pablo           3            0   Wed Dec  3 10:00:00 -0300 2026 on tty1
"""

LOGIN_DEFS = """# login.defs
PASS_MAX_DAYS   90
PASS_MIN_DAYS   0
PASS_WARN_AGE   7
PASS_MIN_LEN    8
UID_MIN         1000
ENCRYPT_METHOD SHA512
"""

PAM_TALLY = """Login           Failures Latest failure     From
root                0
pablo               5    12/03/26 10:00:00  192.168.1.5
"""

PAM_FAILLOCK = """pablo:
When                Type  Source          Valid
2026-12-03 10:00:00 RHOST 192.168.1.5     V
2026-12-03 10:05:00 RHOST 192.168.1.5     V
"""

SSSD = """(2026-12-06 10:00:00): [sssd[be[example.com]]] [be_get_account_info] (0x0010): User pablo not found
(2026-12-06 10:01:00): [sssd[nss]] [nss_getpwnam] (0x0040): Requesting info
"""

KRB = """Dec  6 10:00:00 host1 krb5kdc[123](info): AS_REQ (4 etypes {18 17 16 23}) 192.168.1.10: ISSUE: authtime 1765010400
Dec  6 10:01:00 host1 krb5kdc[123](info): TGS_REQ (4 etypes) 192.168.1.10: ISSUE: authtime 1765010460
Dec  6 10:02:00 host1 krb5kdc[123](info): PREAUTH_FAILED: pablo@EXAMPLE.COM for krbtgt/EXAMPLE.COM@EXAMPLE.COM, Pre-authentication failed
"""

SAMBA = """[2026/12/06 10:00:00.123456,  2] smbd[123]: user pablo connected to share docs
[2026/12/06 10:01:00.654321,  1] smbd[123]: auth failed for user root
"""

EXPORTS = """/srv/nfs 192.168.1.0/24(rw,sync,no_subtree_check) 192.168.1.5(ro)
/srv/backup *(ro,sync)
# comentario
"""

CUPS = """printer1 pablo 42 Dec  6 10:00:00 2026 1 2 - 192.168.1.5 doc.pdf
localhost - - [06/Dec/2026:10:00:00 -0300] "POST /printers/printer1 HTTP/1.1" 200 1234 "-" "CUPS/2.4"
"""

BLUETOOTH = """Dec  6 10:00:00 host1 bluetoothd[200]: src/gatt-database.c: Discovery started
Dec  6 10:01:00 host1 bluetoothd[200]: Pairing with AA:BB:CC:DD:EE:FF succeeded
"""

NETWORKMANAGER = """Dec  6 10:00:00 host1 NetworkManager[100]: <info>  [1] device (wlan0): Activation: starting connection 'Casa'
Dec  6 10:01:00 host1 NetworkManager[100]: <info>  [1] device (wlan0): state change: activated -> connected
"""

PASSWD = """root:x:0:0:root:/root:/bin/bash
pablo:x:1000:1000:Pablo:/home/pablo:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
"""
SHADOW = """root:$6$hash:20000:0:99999:7:::
pablo:!:20010:0:90:7:30::
daemon:*:19000:0:99999:7:::
"""
GROUP = """root:x:0:
wheel:x:10:pablo
users:x:100:pablo
"""

NSSWITCH = """# nsswitch.conf
passwd:         files systemd
group:          files systemd
hosts:          files dns myhostname
"""

BASH_HISTORY = """#1765010400
ls -la
#1765010460
sudo systemctl restart sshd
uname -a
"""

ZSH_HISTORY = """: 1765010400:0;ls -la
: 1765010460:5;sudo pacman -Syu
echo hello
"""

FISH_HISTORY = """- cmd: ls -la
  when: 1765010400
  paths:
    - /home/pablo
- cmd: git status
  when: 1765010460
"""

PYTHON_HISTORY = """import os
print("hello")

def f():
    return 42
"""

MYSQL_HISTORY = """SELECT * FROM users;
UPDATE users SET active=1
WHERE id=2;
SHOW TABLES;
"""

PSQL_HISTORY = """SELECT * FROM contas;
\\d contas
INSERT INTO contas (nome) VALUES ('teste');
"""

VIMINFO = """# Registers:
"0  LINE 0
\ttexto do registro
# File marks:
'0  12  0  /home/pablo/notas.txt
# Search history:
# Search:
#   /pablo
/segredo
# Command line history:
#   :wq
:wq
# Jump list:
-  1  0  /home/pablo/notas.txt
"""

SWAP_LISTING = """/home/pablo/.notas.txt.swp
/home/pablo/.outro.txt.swo
/tmp/.temp.swn
/home/pablo/normal.txt
"""

TMUX = """$ ls -la
total 12
drwxr-xr-x 2 pablo users 4096 Dec  6 10:00 .
"""

SCREEN_LOG = """Welcome to screen
$ echo oi
oi
"""

SCROLLBACK = "\x1b[1;32m$ ls\x1b[0m\narquivo.txt\n"

VSCODE_STORAGE = json.dumps({
    "ItemTable": {
        "folders": {"value": json.dumps([{"path": "/home/pablo/projeto"}])},
        "workbench.panel.output": {"value": json.dumps({"visible": True})},
    }
})

VSCODE_HISTORY = json.dumps({
    "entries": [
        {"resource": "/home/pablo/a.txt", "timestamp": 1765010400, "source": "edit"},
        {"resource": "/home/pablo/b.txt", "timestamp": 1765010460, "source": "edit"},
    ]
})

# ---------------------------------------------------------------------------
# Fixtures Windows


def evtx_event(event_id, channel="Security", computer="HOST1",
               time_created="2026-12-06T10:00:00Z", **data):
    return {
        "Event": {
            "System": {
                "EventID": event_id,
                "Channel": channel,
                "Computer": computer,
                "TimeCreated": {"SystemTime": time_created},
            },
            "EventData": data,
        }
    }


EVTX_SECURITY = json.dumps([
    evtx_event(4624, TargetUserName="pablo", TargetDomainName="DOM",
               LogonType="2", TargetLogonId="0x1234", IpAddress="-",
               WorkstationName="HOST1", ProcessName="C:\\Windows\\explorer.exe",
               AuthenticationPackageName="Negotiate"),
    evtx_event(4624, TargetUserName="svc", TargetDomainName="DOM",
               LogonType="3", IpAddress="192.168.1.5",
               WorkstationName="WS2", AuthenticationPackageName="NTLM"),
    evtx_event(4624, TargetUserName="pablo", TargetDomainName="DOM",
               LogonType="10", IpAddress="203.0.113.7",
               WorkstationName="EXT", AuthenticationPackageName="Negotiate"),
    evtx_event(4625, TargetUserName="root", TargetDomainName="DOM",
               LogonType="2", Status="0xC000006D", SubStatus="0xC000006A",
               IpAddress="192.0.2.10", WorkstationName="WS3",
               AuthenticationPackageName="NTLM"),
    evtx_event(4625, TargetUserName="ghost", TargetDomainName="DOM",
               LogonType="3", Status="0xC000006D", SubStatus="0xC0000064",
               IpAddress="192.0.2.11", WorkstationName="WS4",
               AuthenticationPackageName="NTLM"),
    evtx_event(4672, SubjectUserName="admin", SubjectDomainName="DOM",
               PrivilegeList="SeDebugPrivilege SeBackupPrivilege",
               ProcessName="C:\\Windows\\System32\\cmd.exe"),
    evtx_event(4688, SubjectUserName="pablo", SubjectDomainName="DOM",
               NewProcessName="C:\\Windows\\System32\\cmd.exe",
               NewProcessId="0xabc", CommandLine="cmd.exe /c whoami",
               ParentProcessName="C:\\Windows\\explorer.exe",
               CreatorProcessId="0x123", TokenElevationType="%%1937",
               MandatoryLabel="S-1-16-12288"),
    evtx_event(200, TaskName="\\Backup", TaskPath="\\Backup",
               ActionName="Executar", ResultCode="0"),
    evtx_event(201, TaskName="\\Backup", TaskPath="\\Backup",
               ActionName="Executar", ResultCode="0"),
    evtx_event(7036, param1="Spooler", param2="running"),
    evtx_event(7045, ServiceName="MalwareSvc", ServiceFileName="C:\\evil.exe",
               AccountName="LocalSystem"),
    evtx_event(1116, ThreatName="Trojan:Win32/Test", ThreatID="12345",
               SeverityID="4", ActionName="Quarantine", Path="file:C:\\x.exe",
               User="DOM\\pablo", DetectionID="abc"),
    evtx_event(20, channel="Setup", PackageName="KB123456", Result="Installed"),
    evtx_event(20001, DeviceInstanceId="USB\\VID_1234&PID_5678\\ABC",
               DeviceDescription="USB Flash Drive", ClassGuid="{36fc9e60}",
               DriverName="usbstor.inf"),
    evtx_event(1149, User="pablo", Domain="DOM", Address="203.0.113.7",
               SessionID="2", SessionName="RDP-Tcp#1"),
    evtx_event(21, User="pablo", Domain="DOM", Address="203.0.113.7",
               SessionID="2"),
])

EVTX_CHANNEL = """name: Security
enabled: true
type: Admin
owningPublisher: Microsoft-Windows-Security-Auditing
retention: false
maxSize: 20971520
level: 0
file: %SystemRoot%\\System32\\Winevt\\Logs\\Security.evtx
"""

HOSTS = """# Windows hosts
127.0.0.1       localhost
192.168.1.10    servidor.local # servidor interno
::1             localhost
"""

DNS_CACHE = """    example.com
    ----------------------------------------
    Record Name . . . . . : example.com
    Record Type . . . . . :     1
    Time To Live  . . . . :     300
    Data Length . . . . . :     4
    Section . . . . . . . :     Answer
    A (Host) Record . . . :     93.184.216.34

    test.local
    ----------------------------------------
    Record Name . . . . . : test.local
    Record Type . . . . . :     28
    Time To Live  . . . . :     60
    Section . . . . . . . :     Answer
    AAAA Record . . . . . :     2001:db8::1
"""

ARP = """Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.20          11-22-33-44-55-66     static
"""

NETSTAT = """  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1234
  TCP    192.168.1.10:443       203.0.113.7:51234      ESTABLISHED     5678
  UDP    0.0.0.0:53             *:*                                    999
"""

ROUTE = """IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.10     25
        192.168.1.0    255.255.255.0         On-link      192.168.1.10    281
"""

FIREWALL = """Rule Name:                            Allow RDP
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
Action:                               Allow
Program:                              Any
LocalPort:                            3389
Protocol:                             TCP

Rule Name:                            Block Evil
----------------------------------------------------------------------
Enabled:                              No
Direction:                            Out
Profiles:                             Public
Action:                               Block
"""

NET_SHARE = """Share name   Resource                        Remark
---------------------------------------------------
C$           C:\\                             Default share
docs         D:\\docs                         Documentos
"""

NET_USE = """Status       Local     Remote                    Network
--------------------------------------------------------------------------------
OK           Z:        \\\\servidor\\docs            Microsoft Windows Network
Disconnected Y:        \\\\servidor2\\backup         Microsoft Windows Network
"""

REG_PROXY = """[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings]
"ProxyEnable"=dword:00000001
"ProxyServer"="proxy.exemplo.test:8080"
"ProxyOverride"="*.local;<local>"
"AutoConfigURL"="http://exemplo.test/proxy.pac"
"AutoDetect"=dword:00000000
"""

WINHTTP = """Current WinHTTP proxy settings:

    Proxy Server(s) :  proxy.exemplo.test:8080
    Bypass List     :  *.local
"""

WLAN = """User profiles
-------------

    All User Profile     : CasaWiFi
    All User Profile     : Escritorio

Profile "CasaWiFi" details:
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Security key           : Present
"""

BTH_REG = """[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices\\AABBCCDDEEFF]
"Name"="Fone Bluetooth"
"Class"=dword:00002404
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices\\112233445566]
"Name"="Mouse BT"
"""

PNP = """Instance ID:                USB\\VID_1234&PID_5678\\ABC123
Device Description:         USB Flash Drive
Class Name:                 USB
Status:                     Started

Instance ID:                PCI\\VEN_8086&DEV_1234\\0000
Device Description:         Intel NIC
Class Name:                 Net
Status:                     Started
"""

DRIVERS = """Published Name:     oem0.inf
Driver Package Provider: Intel
Class:              Net
Driver Version:     1.2.3.4
Driver Date:        01/01/2026
Signer Name:        Microsoft Windows Hardware Compatibility Publisher

Published Name:     oem1.inf
Driver Package Provider: EvilCorp
Class:              System
Driver Version:     9.9.9
Driver Date:        02/02/2026
Signer Name:        Not signed
"""

# ---------------------------------------------------------------------------
# Fixtures iOS


def plist_text(data):
    return plistlib.dumps(data).decode("utf-8")


MANIFEST_PLIST = plist_text({
    "IsEncrypted": True,
    "Version": "10.0",
    "UniqueIdentifier": "00008030-1234567890ABCDEF",
    "DeviceName": "iPhone de Pablo",
    "SerialNumber": "F123456789",
    "ProductType": "iPhone15,2",
    "ProductVersion": "17.2",
    "LastBackupDate": datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc),
    "WasPasscodeSet": True,
})

INFO_PLIST = plist_text({
    "DeviceName": "iPhone de Pablo",
    "ProductType": "iPhone15,2",
    "ProductVersion": "17.2",
    "BuildVersion": "21C62",
    "SerialNumber": "F123456789",
    "UniqueIdentifier": "00008030-1234567890ABCDEF",
    "LastBackupDate": datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc),
})

MANIFEST_DB = json.dumps([
    {"fileID": "aa" * 20, "domain": "AppDomain-com.exemplo.app",
     "relativePath": "Library/data.db", "flags": 1},
    {"fileID": "bb" * 20, "domain": "HomeDomain",
     "relativePath": "Library/Preferences/com.apple.springboard.plist", "flags": 1},
    {"fileID": "cc" * 20, "domain": "AppDomain-com.exemplo.app",
     "relativePath": "Documents", "flags": 2},
])

SMS_DB = json.dumps([
    {"ROWID": 1, "guid": "g1", "text": "oi", "handle_id": 1,
     "date": 700000000, "is_from_me": 0, "service": "iMessage",
     "cache_roomnames": None},
    {"ROWID": 2, "guid": "g2", "text": "tudo bem?", "handle_id": 1,
     "date": 700000100, "is_from_me": 1, "service": "SMS",
     "cache_roomnames": None},
])

VOICEMAIL = json.dumps([
    {"ROWID": 1, "sender": "+5511999999999", "date": 700000000,
     "duration": 42, "flags": 1, "trashed": 0},
])

HEALTH = json.dumps([
    {"type": "HKQuantityTypeIdentifierStepCount", "value": 1234,
     "unit": "count", "start_date": 700000000, "end_date": 700000600,
     "source": "iPhone"},
])

KEYCHAIN = json.dumps([
    {"class": "genp", "service": "com.exemplo.app", "account": "pablo",
     "label": "login", "access_group": "TEAMID.com.exemplo",
     "password": "NUNCA DEVE APARECER"},
    {"class": "inet", "service": "exemplo.test", "account": "pablo@exemplo.test",
     "label": None, "access_group": None},
])

PHOTOS = json.dumps([
    {"filename": "IMG_0001.HEIC", "creation_date": 700000000,
     "latitude": -22.8, "longitude": -43.0, "width": 4032, "height": 3024,
     "media_type": "photo", "is_favorite": 1},
    {"filename": "VID_0001.MOV", "creation_date": 700000100,
     "latitude": None, "longitude": None, "width": 1920, "height": 1080,
     "media_type": "video", "is_favorite": 0},
])

APP_CONTAINERS = json.dumps([
    {"domain": "AppDomain-com.exemplo.app", "relativePath": "Library/data.db"},
    {"domain": "AppDomain-com.exemplo.app", "relativePath": "Documents/f.txt"},
    {"domain": "AppDomain-com.outro.app", "relativePath": "Library/x.db"},
    {"domain": "HomeDomain", "relativePath": "Library/prefs.plist"},
])

GROUP_CONTAINERS = json.dumps([
    {"domain": "AppGroup-group.com.exemplo.shared", "relativePath": "Library/data.db"},
    {"domain": "AppGroup-group.com.exemplo.shared", "relativePath": "Documents/y.txt"},
])

PROFILE_PLIST = plist_text({
    "Name": "Perfil MDM",
    "UUID": "11111111-2222-3333-4444-555555555555",
    "TeamName": "Empresa Exemplo",
    "ExpirationDate": datetime(2027, 1, 1, tzinfo=timezone.utc),
    "AppIDName": "App Exemplo",
})

SUPERVISION_PLIST = plist_text({
    "IsSupervised": True,
    "OrganizationName": "Empresa Exemplo",
    "CloudConfiguration": {"OrganizationName": "Empresa Exemplo",
                           "MDMServer": "https://mdm.exemplo.test"},
})

SCREEN_TIME = json.dumps([
    {"app": "Safari", "bundle_id": "com.apple.mobilesafari",
     "total_time_seconds": 3600, "pickups": 12, "date": "2026-12-06"},
    {"app": "Mensagens", "bundle_id": "com.apple.MobileSMS",
     "total_time_seconds": 600, "pickups": 30, "date": "2026-12-06"},
])


class TestUnixArtifacts(unittest.TestCase):
    def test_rsyslog(self):
        result = unix.parse_rsyslog_export(RSYSLOG)
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["unparsed_count"], 1)
        rfc = result["entries"][0]
        self.assertEqual(rfc["facility"], "local0")
        self.assertEqual(rfc["severity"], "info")
        bsd = result["entries"][1]
        self.assertEqual(bsd["program"], "sshd")
        self.assertEqual(bsd["pid"], 1234)

    def test_rsyslog_empty(self):
        with self.assertRaises(ValidationError):
            unix.parse_rsyslog_export("")
        with self.assertRaises(ValidationError):
            unix.parse_rsyslog_export(123)

    def test_syslog_ng(self):
        result = unix.parse_syslog_ng_export(SYSLOG_NG)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["by_program"]["NetworkManager"], 1)
        self.assertEqual(result["by_program"]["kernel"], 1)

    def test_journal_remote(self):
        result = unix.parse_journal_remote(JOURNAL)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["message"], "Accepted publickey for pablo")
        self.assertEqual(result["entries"][0]["severity"], "info")
        self.assertEqual(result["entries"][1]["severity"], "warning")
        self.assertEqual(result["by_unit"]["sshd.service"], 2)

    def test_audit_rules(self):
        result = unix.parse_audit_rules(AUDIT_RULES)
        self.assertEqual(result["rule_count"], 3)
        self.assertEqual(result["rules"][0]["kind"], "watch")
        self.assertEqual(result["rules"][0]["path"], "/etc/passwd")
        self.assertEqual(result["rules"][0]["key"], "passwd_changes")
        self.assertEqual(result["rules"][1]["syscalls"], ["openat"])
        self.assertEqual(result["rules"][1]["fields"]["arch"], "b64")

    def test_auditd_config(self):
        result = unix.parse_auditd_config(AUDITD_CONF)
        self.assertEqual(result["settings"]["max_log_file"], 8)
        self.assertEqual(result["rotation"]["max_log_file_action"], "ROTATE")
        self.assertEqual(result["space"]["space_left_action"], "SYSLOG")

    def test_faillog(self):
        result = unix.parse_faillog_records(FAILLOG)
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(result["accounts_with_failures"], 1)
        self.assertEqual(result["total_failures"], 3)
        self.assertIn("Dec  3", result["records"][1]["latest_failure"])

    def test_login_defs(self):
        result = unix.parse_login_defs(LOGIN_DEFS)
        self.assertEqual(result["password_policy"]["PASS_MAX_DAYS"], 90)
        self.assertEqual(result["settings"]["ENCRYPT_METHOD"], "SHA512")

    def test_pam_tally(self):
        result = unix.parse_pam_tally(PAM_TALLY)
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(result["records"][1]["failures"], 5)
        self.assertEqual(result["records"][1]["source"], "192.168.1.5")

    def test_pam_faillock(self):
        result = unix.parse_pam_tally(PAM_FAILLOCK)
        self.assertEqual(result["record_count"], 1)
        self.assertEqual(result["records"][0]["failures"], 2)
        self.assertEqual(result["records"][0]["source"], "192.168.1.5")

    def test_sssd_logs(self):
        result = unix.parse_sssd_logs(SSSD)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["events"][0]["component"], "sssd[be[example.com]]")
        self.assertEqual(result["by_component"]["sssd[nss]"], 1)

    def test_kerberos_logs(self):
        result = unix.parse_kerberos_logs(KRB)
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["by_kind"]["as_req"], 1)
        self.assertEqual(result["by_kind"]["tgs_req"], 1)
        self.assertEqual(result["by_kind"]["preauth_failed"], 1)

    def test_samba_logs(self):
        result = unix.parse_samba_logs(SAMBA)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["events"][0]["level"], 2)
        self.assertEqual(result["events"][0]["source"], "smbd[123]")

    def test_nfs_exports(self):
        result = unix.parse_nfs_exports(EXPORTS)
        self.assertEqual(result["export_count"], 2)
        self.assertEqual(result["exports"][0]["path"], "/srv/nfs")
        self.assertEqual(result["exports"][0]["clients"][0]["host"], "192.168.1.0/24")
        self.assertIn("rw", result["exports"][0]["clients"][0]["options"])
        self.assertEqual(result["exports"][1]["clients"][0]["host"], "*")

    def test_cups_logs(self):
        result = unix.parse_cups_logs(CUPS)
        self.assertEqual(result["job_count"], 1)
        self.assertEqual(result["jobs"][0]["job_id"], 42)
        self.assertEqual(result["access_count"], 1)
        self.assertEqual(result["accesses"][0]["status"], 200)

    def test_bluetooth_logs(self):
        result = unix.parse_bluetooth_logs(BLUETOOTH)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["by_kind"]["pairing"], 1)
        self.assertEqual(result["events"][1]["device_address"], "AA:BB:CC:DD:EE:FF")

    def test_networkmanager_logs(self):
        result = unix.parse_networkmanager_logs(NETWORKMANAGER)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["events"][0]["connection"], "Casa")
        self.assertEqual(result["by_state"]["connected"], 1)

    def test_passwd_shadow(self):
        result = unix.parse_passwd_shadow(PASSWD, SHADOW, GROUP)
        self.assertEqual(result["account_count"], 3)
        self.assertEqual(result["locked_count"], 2)
        self.assertEqual(result["nologin_count"], 1)
        pablo = result["accounts"][1]
        self.assertEqual(pablo["uid"], 1000)
        self.assertEqual(pablo["max_days"], 90)
        self.assertEqual(pablo["groups"], ["wheel", "users"])
        self.assertEqual(result["accounts"][0]["shell"], "/bin/bash")

    def test_passwd_invalid_line(self):
        with self.assertRaises(ValidationError):
            unix.parse_passwd_shadow("linha invalida sem dois pontos")

    def test_nsswitch(self):
        result = unix.parse_nsswitch_config(NSSWITCH)
        self.assertEqual(result["databases"]["hosts"]["sources"], ["files", "dns", "myhostname"])
        self.assertEqual(result["database_count"], 3)

    def test_bash_history(self):
        result = unix.parse_bash_history(BASH_HISTORY)
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["entries"][0]["timestamp"], 1765010400)
        self.assertEqual(result["entries"][1]["command"], "sudo systemctl restart sshd")
        self.assertIsNone(result["entries"][2]["timestamp"])

    def test_zsh_history(self):
        result = unix.parse_zsh_history(ZSH_HISTORY)
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["entries"][0]["timestamp"], 1765010400)
        self.assertEqual(result["entries"][1]["duration_seconds"], 5)
        self.assertIsNone(result["entries"][2]["timestamp"])

    def test_fish_history(self):
        result = unix.parse_fish_history(FISH_HISTORY)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["command"], "ls -la")
        self.assertEqual(result["entries"][0]["timestamp"], 1765010400)
        self.assertEqual(result["entries"][0]["paths"], ["/home/pablo"])

    def test_python_history(self):
        result = unix.parse_python_history(PYTHON_HISTORY)
        self.assertEqual(result["entry_count"], 3)
        self.assertIn("return 42", result["entries"][2]["command"])

    def test_mysql_history(self):
        result = unix.parse_mysql_history(MYSQL_HISTORY)
        self.assertEqual(result["entry_count"], 3)
        self.assertIn("WHERE id=2", result["entries"][1]["statement"])

    def test_psql_history(self):
        result = unix.parse_psql_history(PSQL_HISTORY)
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["entries"][1]["statement"], "\\d contas")

    def test_viminfo(self):
        result = unix.parse_viminfo(VIMINFO)
        self.assertEqual(result["register_count"], 1)
        self.assertEqual(result["file_mark_count"], 1)
        self.assertEqual(result["search_history"], ["segredo"])
        self.assertEqual(result["command_history"], ["wq"])
        self.assertEqual(len(result["jumps"]), 1)

    def test_vim_swap_files(self):
        result = unix.parse_vim_swap_files(SWAP_LISTING)
        self.assertEqual(result["swap_count"], 3)
        self.assertEqual(result["swaps"][0]["original_file"], "notas.txt")
        self.assertEqual(result["swaps"][0]["generation"], 0)
        self.assertEqual(result["swaps"][1]["swap_type"], "swo")

    def test_tmux_history(self):
        result = unix.parse_tmux_history(TMUX)
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["entries"][0]["text"], "$ ls -la")

    def test_screen_logs(self):
        result = unix.parse_screen_logs(SCREEN_LOG)
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["entries"][2]["text"], "oi")

    def test_terminal_scrollback(self):
        result = unix.parse_terminal_scrollback(SCROLLBACK)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["text"], "$ ls")
        self.assertNotIn("\x1b", result["entries"][0]["text"])

    def test_vscode_workspace_storage(self):
        result = unix.parse_vscode_workspace_storage(VSCODE_STORAGE)
        self.assertEqual(result["folders"], ["/home/pablo/projeto"])
        self.assertIn("folders", result["state_keys"])

    def test_vscode_workspace_storage_invalid_json(self):
        with self.assertRaises(ValidationError):
            unix.parse_vscode_workspace_storage("{nao json")

    def test_vscode_local_history(self):
        result = unix.parse_vscode_local_history(VSCODE_HISTORY)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["resource"], "/home/pablo/a.txt")
        self.assertEqual(result["entries"][1]["timestamp"], 1765010460)

    def test_vscode_local_history_text(self):
        result = unix.parse_vscode_local_history("1765010400\t/home/pablo/a.txt\n")
        self.assertEqual(result["entry_count"], 1)
        self.assertEqual(result["entries"][0]["timestamp"], 1765010400)


class TestWindowsArtifacts(unittest.TestCase):
    def test_evtx_channel_config(self):
        result = win.parse_evtx_channel_config(EVTX_CHANNEL)
        self.assertEqual(result["channel_count"], 1)
        channel = result["channels"][0]
        self.assertEqual(channel["name"], "Security")
        self.assertTrue(channel["enabled"])
        self.assertEqual(channel["maxsize"], 20971520)

    def test_security_logon_types(self):
        result = win.parse_security_logon_types(EVTX_SECURITY)
        self.assertEqual(result["logon_count"], 3)
        self.assertEqual(result["by_type"]["interativo"], 1)
        self.assertEqual(result["by_type"]["rede"], 1)
        self.assertEqual(result["by_type"]["interativo remoto (RDP)"], 1)
        self.assertEqual(result["logons"][2]["source_ip"], "203.0.113.7")

    def test_logon_failure_reasons(self):
        result = win.parse_logon_failure_reasons(EVTX_SECURITY)
        self.assertEqual(result["failure_count"], 2)
        self.assertEqual(result["by_reason"]["senha incorreta"], 1)
        self.assertEqual(result["by_reason"]["usuário inexistente"], 1)
        self.assertEqual(result["failures"][0]["substatus"], "0xC000006A")

    def test_privilege_use_events(self):
        result = win.parse_privilege_use_events(EVTX_SECURITY)
        self.assertEqual(result["event_count"], 1)
        self.assertIn("SeDebugPrivilege", result["events"][0]["privileges"])
        self.assertEqual(result["by_event"]["privilégios especiais"], 1)

    def test_process_creation_events(self):
        result = win.parse_process_creation_events(EVTX_SECURITY)
        self.assertEqual(result["process_count"], 1)
        proc = result["processes"][0]
        self.assertEqual(proc["command_line"], "cmd.exe /c whoami")
        self.assertEqual(proc["parent_process_name"], "C:\\Windows\\explorer.exe")

    def test_scheduled_task_history(self):
        result = win.parse_scheduled_task_history(EVTX_SECURITY)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["by_action"]["ação executada"], 1)
        self.assertEqual(result["by_action"]["ação concluída"], 1)

    def test_service_state_events(self):
        result = win.parse_service_state_events(EVTX_SECURITY)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["by_event"]["serviço instalado"], 1)
        self.assertEqual(result["events"][1]["service_file"], "C:\\evil.exe")

    def test_defender_detections(self):
        result = win.parse_defender_detections(EVTX_SECURITY)
        self.assertEqual(result["detection_count"], 1)
        det = result["detections"][0]
        self.assertEqual(det["threat_name"], "Trojan:Win32/Test")
        self.assertEqual(det["severity"], "grave")
        self.assertEqual(det["action"], "Quarantine")

    def test_windows_update_events(self):
        result = win.parse_windows_update_events(EVTX_SECURITY)
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["events"][0]["package"], "KB123456")

    def test_usb_plug_events(self):
        result = win.parse_usb_plug_events(EVTX_SECURITY)
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["events"][0]["device"], "USB\\VID_1234&PID_5678\\ABC")

    def test_rdp_connection_events(self):
        result = win.parse_rdp_connection_events(EVTX_SECURITY)
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["by_event"]["autenticação RDP"], 1)
        self.assertEqual(result["events"][0]["source_ip"], "203.0.113.7")

    def test_evtx_invalid_input(self):
        with self.assertRaises(ValidationError):
            win.parse_security_logon_types(123)
        with self.assertRaises(ValidationError):
            win.parse_security_logon_types("não é json")

    def test_evtx_jsonl(self):
        one = json.dumps(evtx_event(4624, TargetUserName="a", LogonType="2"))
        result = win.parse_security_logon_types(one)
        self.assertEqual(result["logon_count"], 1)

    def test_hosts_file(self):
        result = win.parse_hosts_file(HOSTS)
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["entries"][1]["ip"], "192.168.1.10")
        self.assertEqual(result["entries"][1]["comment"], "servidor interno")

    def test_dns_cache(self):
        result = win.parse_dns_cache(DNS_CACHE)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["data"], "93.184.216.34")
        self.assertEqual(result["entries"][0]["ttl"], 300)
        self.assertEqual(result["entries"][1]["type"], 28)

    def test_arp_cache(self):
        result = win.parse_arp_cache(ARP)
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["entries"][0]["mac"], "aa-bb-cc-dd-ee-ff")
        self.assertEqual(result["entries"][1]["type"], "static")
        self.assertEqual(result["entries"][0]["interface"], "192.168.1.10")

    def test_netstat_export(self):
        result = win.parse_netstat_export(NETSTAT)
        self.assertEqual(result["connection_count"], 3)
        self.assertEqual(result["listening_count"], 1)
        self.assertEqual(result["connections"][1]["state"], "ESTABLISHED")
        self.assertIsNone(result["connections"][2]["state"])

    def test_route_table(self):
        result = win.parse_route_table(ROUTE)
        self.assertEqual(result["route_count"], 2)
        self.assertEqual(result["default_gateway"], "192.168.1.1")

    def test_firewall_rules(self):
        result = win.parse_firewall_rules(FIREWALL)
        self.assertEqual(result["rule_count"], 2)
        self.assertEqual(result["rules"][0]["action"], "Allow")
        self.assertEqual(result["rules"][0]["profiles"], ["Domain", "Private", "Public"])
        self.assertFalse(result["rules"][1]["enabled"])

    def test_smb_shares(self):
        result = win.parse_smb_shares(NET_SHARE)
        self.assertEqual(result["share_count"], 2)
        self.assertEqual(result["shares"][1]["resource"], "D:\\docs")

    def test_mapped_drives(self):
        result = win.parse_mapped_drives(NET_USE)
        self.assertEqual(result["drive_count"], 2)
        self.assertEqual(result["drives"][0]["letter"], "Z:")
        self.assertEqual(result["drives"][0]["remote"], "\\\\servidor\\docs")
        self.assertEqual(result["drives"][1]["status"], "Disconnected")

    def test_proxy_pac(self):
        result = win.parse_proxy_pac(REG_PROXY)
        self.assertTrue(result["proxy_enabled"])
        self.assertEqual(result["proxy_server"], "proxy.exemplo.test:8080")
        self.assertEqual(result["auto_config_url"], "http://exemplo.test/proxy.pac")

    def test_winhttp_proxy(self):
        result = win.parse_winhttp_proxy(WINHTTP)
        self.assertEqual(result["proxy_server"], "proxy.exemplo.test:8080")
        self.assertEqual(result["bypass_list"], ["*.local"])
        self.assertFalse(result["direct_access"])

    def test_wifi_known_networks(self):
        result = win.parse_wifi_known_networks(WLAN)
        self.assertEqual(result["network_count"], 2)
        self.assertEqual(result["networks"][0]["ssid"], "CasaWiFi")
        self.assertEqual(result["networks"][0]["authentication"], "WPA2-Personal")
        self.assertEqual(result["networks"][0]["cipher"], "CCMP")

    def test_bluetooth_paired_devices(self):
        result = win.parse_bluetooth_paired_devices(BTH_REG)
        self.assertEqual(result["device_count"], 2)
        self.assertEqual(result["devices"][0]["address"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(result["devices"][0]["name"], "Fone Bluetooth")

    def test_pnp_device_inventory(self):
        result = win.parse_pnp_device_inventory(PNP)
        self.assertEqual(result["device_count"], 2)
        self.assertEqual(result["devices"][0]["class"], "USB")
        self.assertEqual(result["devices"][1]["description"], "Intel NIC")

    def test_driver_inventory(self):
        result = win.parse_driver_inventory(DRIVERS)
        self.assertEqual(result["driver_count"], 2)
        self.assertEqual(result["drivers"][0]["version"], "1.2.3.4")
        self.assertEqual(result["drivers"][0]["provider"], "Intel")

    def test_driver_signing_status(self):
        result = win.parse_driver_signing_status(DRIVERS)
        self.assertEqual(result["driver_count"], 2)
        self.assertEqual(result["by_status"]["whql"], 1)
        self.assertEqual(result["by_status"]["não assinado"], 1)

    def test_empty_text_rejected(self):
        with self.assertRaises(ValidationError):
            win.parse_hosts_file("   ")


class TestMobileBackup(unittest.TestCase):
    def test_ios_manifest_plist(self):
        result = mobile.parse_ios_manifest_plist(MANIFEST_PLIST)
        self.assertTrue(result["is_encrypted"])
        self.assertEqual(result["product_version"], "17.2")
        self.assertEqual(result["device_name"], "iPhone de Pablo")

    def test_ios_manifest_plist_dict(self):
        result = mobile.parse_ios_manifest_plist({"IsEncrypted": False, "Version": "9.0"})
        self.assertFalse(result["is_encrypted"])

    def test_ios_manifest_plist_invalid(self):
        with self.assertRaises(ValidationError):
            mobile.parse_ios_manifest_plist("não é plist")

    def test_ios_info_plist(self):
        result = mobile.parse_ios_info_plist(INFO_PLIST)
        self.assertEqual(result["product_type"], "iPhone15,2")
        self.assertEqual(result["build_version"], "21C62")
        self.assertEqual(result["serial_number"], "F123456789")

    def test_ios_manifest_db(self):
        result = mobile.parse_ios_manifest_db(MANIFEST_DB)
        self.assertEqual(result["file_count"], 3)
        self.assertEqual(result["by_domain_kind"]["app"], 2)
        self.assertEqual(result["files"][0]["app"], "com.exemplo.app")
        self.assertEqual(result["files"][2]["type"], "diretório")

    def test_ios_sms_db(self):
        result = mobile.parse_ios_sms_db(SMS_DB)
        self.assertEqual(result["message_count"], 2)
        self.assertEqual(result["by_service"]["iMessage"], 1)
        self.assertEqual(result["from_me_count"], 1)
        self.assertEqual(result["messages"][0]["date"], "2023-03-08T20:26:40Z")

    def test_ios_voicemail(self):
        result = mobile.parse_ios_voicemail(VOICEMAIL)
        self.assertEqual(result["voicemail_count"], 1)
        self.assertEqual(result["voicemails"][0]["duration_seconds"], 42)
        self.assertEqual(result["voicemails"][0]["sender"], "+5511999999999")

    def test_ios_health_db(self):
        result = mobile.parse_ios_health_db(HEALTH)
        self.assertEqual(result["sample_count"], 1)
        self.assertEqual(result["by_type"]["HKQuantityTypeIdentifierStepCount"], 1)
        self.assertEqual(result["samples"][0]["value"], 1234)

    def test_ios_keychain_dump(self):
        result = mobile.parse_ios_keychain_dump(KEYCHAIN)
        self.assertEqual(result["item_count"], 2)
        self.assertEqual(result["by_class"]["genp"], 1)
        self.assertEqual(result["items"][0]["service"], "com.exemplo.app")
        dumped = json.dumps(result)
        self.assertNotIn("NUNCA DEVE APARECER", dumped)

    def test_ios_photos_metadata(self):
        result = mobile.parse_ios_photos_metadata(PHOTOS)
        self.assertEqual(result["photo_count"], 2)
        self.assertEqual(result["with_location_count"], 1)
        self.assertEqual(result["by_media_type"]["video"], 1)

    def test_ios_app_containers(self):
        result = mobile.parse_ios_app_containers(APP_CONTAINERS)
        self.assertEqual(result["container_count"], 2)
        self.assertEqual(result["containers"][0]["bundle_id"], "com.exemplo.app")
        self.assertEqual(result["containers"][0]["path_count"], 2)

    def test_ios_group_containers(self):
        result = mobile.parse_ios_group_containers(GROUP_CONTAINERS)
        self.assertEqual(result["container_count"], 1)
        self.assertEqual(result["containers"][0]["group_id"], "group.com.exemplo.shared")

    def test_ios_provisioning_profiles(self):
        result = mobile.parse_ios_provisioning_profiles(PROFILE_PLIST)
        self.assertEqual(result["profile_count"], 1)
        self.assertEqual(result["profiles"][0]["name"], "Perfil MDM")
        self.assertEqual(result["profiles"][0]["team_name"], "Empresa Exemplo")

    def test_ios_supervision(self):
        result = mobile.parse_ios_supervision(SUPERVISION_PLIST)
        self.assertTrue(result["is_supervised"])
        self.assertEqual(result["organization_name"], "Empresa Exemplo")
        self.assertEqual(result["mdm_server"], "https://mdm.exemplo.test")

    def test_ios_screen_time(self):
        result = mobile.parse_ios_screen_time(SCREEN_TIME)
        self.assertEqual(result["app_count"], 2)
        self.assertEqual(result["total_seconds"], 4200)
        self.assertEqual(result["usage"][0]["app"], "Safari")
        self.assertEqual(result["pickups"], 42)

    def test_ios_rows_invalid_type(self):
        with self.assertRaises(ValidationError):
            mobile.parse_ios_sms_db(12345)


if __name__ == "__main__":
    unittest.main()
