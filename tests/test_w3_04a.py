"""Synthetic in-memory tests for garbage_intel.unix_artifacts (G-0154..G-0175).

No command, log file, device or network socket is touched. Every fixture is
built as plain text so the parsers are checked independently of the host.
"""

import base64
import hashlib
import io
import unittest
from pathlib import Path

from garbage_intel import unix_artifacts as ua


def fingerprint(blob):
    raw = base64.b64decode(blob, validate=True)
    return {
        "md5": ":".join(f"{byte:02x}" for byte in hashlib.md5(raw).digest()),
        "sha256": base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("="),
    }


def rsa_blob(marker):
    return base64.b64encode(b"ssh-rsa-unique-" + marker.encode()).decode()


class AuthLogTests(unittest.TestCase):
    def test_auth_profiles_and_custom_patterns(self):
        text = (
            "Nov 14 22:13:20 host sshd[123]: Failed password for invalid user admin "
            "from 192.0.2.5 port 22 ssh2\n"
            "2023-11-14T22:14:00Z host sudo: ops : TTY=pts/0 ; PWD=/srv ; USER=root ; "
            "COMMAND=/usr/bin/id\n"
            "Nov 14 22:15:00 host unrelated[1]: background tick\n"
            "Nov 14 22:16:00 host sshd[124]: Custom marker token=xyz\n"
        )
        result = ua.parse_auth_log(
            text, profile="debian",
            patterns={"custom": [r"Custom marker token=(?P<token>\w+)"]},
        )
        self.assertEqual(result["notes"], [])
        self.assertEqual(result["profile"], "debian")
        self.assertEqual(len(result["events"]), 3)
        first, second, custom = result["events"]
        self.assertEqual(first["category"], "ssh")
        self.assertEqual(first["outcome"], "failed")
        self.assertEqual(first["fields"]["account"], "admin")
        self.assertEqual(first["fields"]["address"], "192.0.2.5")
        self.assertIsNone(first["iso"])  # RFC 3164 has no year
        self.assertEqual(second["iso"], "2023-11-14T22:14:00Z")
        self.assertEqual(second["category"], "sudo")
        self.assertEqual(second["fields"]["command"], "/usr/bin/id")
        self.assertEqual(custom["category"], "custom")
        self.assertEqual(custom["fields"]["token"], "xyz")

    def test_invalid_profile_and_bad_pattern_are_reported(self):
        with self.assertRaises(ValueError):
            ua.parse_auth_log("x", profile="plan9")
        result = ua.parse_auth_log(
            "Nov 14 22:13:20 h sshd[1]: Accepted password for ops from 192.0.2.1 port 22 ssh2",
            patterns={"custom": ["(["]},
        )
        self.assertTrue(any("invalid pattern" in note for note in result["notes"]))
        self.assertEqual(result["events"][0]["outcome"], "accepted")


class AuditTests(unittest.TestCase):
    def test_audit_records_keep_serial_type_and_quoted_fields(self):
        text = (
            'node=node-a type=SYSCALL msg=audit(1700000000.123:456): '
            'arch=x86_64 success=yes exe="/usr/bin/sudo" a0="bash -c id"\n'
            'USER_AUTH msg=audit(1700000000.124:456): user=ops\n'
            "this is not an audit line\n"
        )
        result = ua.parse_audit_log(text)
        self.assertEqual(len(result["records"]), 2)
        self.assertEqual(result["records"][0]["type"], "SYSCALL")
        self.assertEqual(result["records"][0]["serial"], 456)
        self.assertEqual(result["records"][0]["timestamp"], "2023-11-14T22:13:20.123Z")
        self.assertEqual(result["records"][0]["node"], "node-a")
        self.assertEqual(result["records"][0]["fields"]["exe"], "/usr/bin/sudo")
        self.assertEqual(result["records"][0]["fields"]["a0"], "bash -c id")
        self.assertEqual(result["records"][1]["type"], "USER_AUTH")
        self.assertEqual(result["records"][1]["serial_raw"], "456")
        self.assertTrue(any("not an audit record" in note for note in result["notes"]))

    def test_group_by_serial_from_text_and_records(self):
        text = (
            "SYSCALL msg=audit(1700000000.100:11): a=1\n"
            "PATH msg=audit(1700000000.101:11): b=2\n"
            "SYSCALL msg=audit(1700000000.200:12): c=3\n"
        )
        grouped = ua.group_audit_by_serial(text)
        self.assertEqual(grouped["count"], 2)
        self.assertEqual(grouped["groups"][0]["serial"], 11)
        self.assertEqual(grouped["groups"][0]["types"], ["SYSCALL", "PATH"])
        self.assertEqual(len(grouped["groups"][0]["events"]), 2)
        self.assertEqual(grouped["groups"][0]["first_timestamp"], "2023-11-14T22:13:20.100Z")
        self.assertEqual(grouped["groups"][0]["last_timestamp"], "2023-11-14T22:13:20.101Z")
        again = ua.group_audit_by_serial({"records": ua.parse_audit_log(text)["records"]})
        self.assertEqual(again["count"], 2)
        self.assertEqual(ua.group_audit_by_serial([{}])["count"], 0)
        self.assertEqual(ua.group_audit_by_serial([{}], include_unassigned=True)["count"], 1)


class SudoAndSshTests(unittest.TestCase):
    def test_sudo_commands_and_sessions(self):
        text = (
            "Nov 14 22:13:20 h sudo[10]: ops : TTY=pts/0 ; PWD=/srv ; USER=root ; "
            "COMMAND=/usr/bin/systemctl status ssh\n"
            "Nov 14 22:14:20 h sudo: pam_unix(sudo:session): session opened for user root by (uid=0)\n"
            "Nov 14 22:15:20 h sudo[12]: ops : command not allowed ; TTY=pts/0 ; "
            "PWD=/srv ; USER=root ; COMMAND=/bin/sh\n"
        )
        events = ua.parse_sudo_log(text)["events"]
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0]["account"], "ops")
        self.assertEqual(events[0]["target"], "root")
        self.assertEqual(events[0]["command"], "/usr/bin/systemctl status ssh")
        self.assertEqual(events[0]["outcome"], "executed")
        self.assertEqual(events[1]["kind"], "session")
        self.assertEqual(events[2]["outcome"], "denied")

    def test_ssh_events_grouped_by_method(self):
        text = (
            "Nov 14 22:13:20 h sshd[1]: Failed password for invalid user admin from 192.0.2.5 port 22 ssh2\n"
            "Nov 14 22:13:21 h sshd[1]: Accepted publickey for ops from 192.0.2.6 port 22 ssh2: RSA SHA256:abc\n"
            "Nov 14 22:13:22 h sshd[1]: Accepted publickey for ops from 192.0.2.7 port 22 ssh2: RSA SHA256:def\n"
            "Nov 14 22:13:23 h sshd[1]: Invalid user probe from 192.0.2.8 port 22\n"
            "Nov 14 22:13:24 h sshd[1]: Disconnected from 192.0.2.5 port 22\n"
        )
        result = ua.parse_ssh_auth_log(text)
        self.assertEqual(len(result["events"]), 5)
        self.assertEqual(result["events"][0]["outcome"], "failed")
        self.assertEqual(result["events"][0]["method"], "password")
        self.assertEqual(result["events"][1]["method"], "publickey")
        self.assertEqual(result["events"][3]["method"], "none")
        self.assertEqual(result["events"][3]["outcome"], "invalid_user")
        self.assertEqual(result["methods"], ["password", "publickey", "none", "unknown"])
        group = result["by_method"]["publickey"]
        self.assertEqual(group["total"], 2)
        self.assertEqual(group["accepted"], 2)
        self.assertEqual(group["addresses"], ["192.0.2.6", "192.0.2.7"])
        self.assertEqual(ua.group_ssh_by_method(result)["by_method"]["password"]["failed"], 1)

    def test_sshd_effective_config_review(self):
        text = (
            "# collected with sshd -T\n"
            "port 2222\n"
            "passwordauthentication yes\n"
            "permitrootlogin no\n"
            "permitemptypasswords no\n"
            "x11forwarding no\n"
            "Match User deploy\n"
            "passwordauthentication no\n"
        )
        result = ua.analyze_sshd_config(text)
        self.assertEqual(result["settings"]["port"], "2222")
        self.assertEqual(result["settings"]["passwordauthentication"], "no")
        self.assertTrue(result["match_block"])
        self.assertTrue(any("Match block" in note for note in result["notes"]))
        states = {item["keyword"]: item["state"] for item in result["findings"]}
        self.assertEqual(states["passwordauthentication"], "matches")
        self.assertEqual(states["permitrootlogin"], "matches")
        empty = ua.analyze_sshd_config("port 22\n", baseline=None)
        self.assertEqual(empty["findings"], [])


class SshKeyTests(unittest.TestCase):
    def test_authorized_keys_fingerprints_and_private_key_refusal(self):
        blob = rsa_blob("one")
        expected = fingerprint(blob)
        line = f'command="echo hi" ssh-rsa {blob} deploy@host'
        result = ua.parse_authorized_keys(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + line + "\n"
            + f"ssh-ed25519 {rsa_blob('two')} other\n"
            + "not a key line\n"
        )
        self.assertEqual(len(result["keys"]), 2)
        self.assertEqual(result["keys"][0]["options"], ["command=echo hi"])
        self.assertEqual(result["keys"][0]["fingerprint"]["sha256"], expected["sha256"])
        self.assertEqual(result["keys"][0]["fingerprint"]["md5"], expected["md5"])
        self.assertEqual(result["keys"][0]["comment"], "deploy@host")
        self.assertTrue(any("private key marker" in note for note in result["notes"]))
        self.assertTrue(any("no public key blob" in note for note in result["notes"]))

    def test_summarize_authorized_keys_deduplicates(self):
        blob = rsa_blob("one")
        sources = {
            "copy-a": f"ssh-rsa {blob} first\nssh-rsa {rsa_blob('two')} second\n",
            "copy-b": f"ssh-rsa {blob} first\n",
        }
        result = ua.summarize_authorized_keys(sources)
        self.assertEqual(result["total_keys"], 3)
        self.assertEqual(result["unique_keys"], 2)
        self.assertEqual(len(result["keys"][0]["occurrences"]), 2)
        self.assertEqual(
            {item["source"] for item in result["keys"][0]["occurrences"]},
            {"copy-a", "copy-b"},
        )

    def test_known_hosts_parse_and_compare(self):
        old = rsa_blob("old")
        new = rsa_blob("new")
        stable = rsa_blob("stable")
        baseline = (
            f"[router.example]:2222 ssh-rsa {old}\n"
            f"host-b ssh-ed25519 {stable}\n"
            f"|1|salt|hash ssh-rsa {stable}\n"
        )
        current = (
            f"[router.example]:2222 ssh-rsa {new}\n"
            f"host-b ssh-ed25519 {stable}\n"
            f"host-c ssh-rsa {stable}\n"
        )
        parsed = ua.parse_known_hosts(baseline, source="before")
        self.assertEqual(parsed["entries"][0]["hosts"], ["router.example:2222"])
        self.assertEqual(parsed["entries"][0]["fingerprint"]["sha256"], fingerprint(old)["sha256"])
        self.assertTrue(parsed["entries"][2]["hashed"])
        compared = ua.compare_known_hosts({"before": baseline, "after": current})
        self.assertEqual(compared["baseline"], "before")
        by_host = {item["host"]: item for item in compared["hosts"]}
        self.assertEqual(by_host["router.example:2222"]["changed"][0]["copy"], "after")
        self.assertEqual(by_host["router.example:2222"]["changed"][0]["before"], fingerprint(old)["sha256"])
        self.assertEqual(by_host["router.example:2222"]["changed"][0]["after"], fingerprint(new)["sha256"])
        self.assertEqual(by_host["host-b"]["unchanged"], 1)
        self.assertEqual(by_host["host-c"]["only_in"], ["after"])
        self.assertTrue(any("opaque" in note for note in compared["notes"]))
        with self.assertRaises(ValueError):
            ua.compare_known_hosts({"only": baseline})


class PackageLogTests(unittest.TestCase):
    def test_dpkg_log(self):
        text = (
            "2023-11-14 22:13:20 status installed curl:amd64 7.88.1\n"
            "2023-11-14 22:14:20 install openssl:amd64 <none> 3.0.11\n"
            "garbage\n"
        )
        result = ua.parse_dpkg_log(text)
        self.assertEqual(len(result["operations"]), 2)
        first = result["operations"][0]
        self.assertEqual(first["action"], "installed")
        self.assertEqual(first["package"], "curl:amd64")
        self.assertEqual(first["version_hint"], "7.88.1")
        self.assertEqual(first["iso"], "2023-11-14T22:13:20Z")
        self.assertTrue(any("not a dpkg" in note for note in result["notes"]))

    def test_apt_history(self):
        text = (
            "Start-Date: 2023-11-14  22:13:20\n"
            "Commandline: apt install curl\n"
            "Requested-By: admin (1000)\n"
            "Install: curl:amd64 (7.88.1)\n"
            "Upgrade: openssl:amd64 (3.0.10, 3.0.11)\n"
            "End-Date: 2023-11-14  22:14:20\n"
        )
        result = ua.parse_apt_log(text)
        self.assertEqual(result["flavor"], "apt-history")
        self.assertEqual(len(result["operations"]), 2)
        install, upgrade = result["operations"]
        self.assertEqual(install["action"], "install")
        self.assertEqual(install["name"], "curl")
        self.assertEqual(install["version_hint"], "7.88.1")
        self.assertEqual(install["commandline"], "apt install curl")
        self.assertEqual(upgrade["action"], "upgrade")
        self.assertEqual(upgrade["version_hint"], "3.0.10, 3.0.11")

    def test_unattended_upgrades(self):
        text = (
            "2023-11-14 22:13:20,123 INFO Starting unattended upgrades script\n"
            "2023-11-14 22:13:21,000 INFO Packages that will be upgraded: curl openssl\n"
            "2023-11-14 22:13:22,000 INFO Setting up curl (7.88.1)\n"
        )
        result = ua.parse_unattended_upgrades(text)
        self.assertEqual([op["action"] for op in result["operations"]], ["upgrade", "upgrade", "configure"])
        self.assertEqual(result["operations"][0]["iso"], "2023-11-14T22:13:21Z")
        self.assertEqual(ua.parse_apt_log(text)["flavor"], "unattended")
        with self.assertRaises(ValueError):
            ua.parse_apt_log("x", flavor="unknown")

    def test_dnf_and_rpm_logs(self):
        dnf = (
            "Nov 14 22:13:20 host dnf[123]: Installed: curl-7.88.1-1.el9.x86_64\n"
            "2023-11-14T22:14:20Z host dnf[123]: Updated: openssl-3.0.11-2.el9.x86_64\n"
            "Nov 14 22:15:20 host dnf[123]: Transaction check succeeded.\n"
        )
        result = ua.parse_dnf_log(dnf)
        self.assertEqual(len(result["operations"]), 2)
        self.assertEqual(result["operations"][0]["name"], "curl")
        self.assertEqual(result["operations"][0]["version"], "7.88.1")
        self.assertEqual(result["operations"][0]["release"], "1.el9")
        self.assertEqual(result["operations"][0]["arch"], "x86_64")
        self.assertEqual(result["operations"][0]["manager"], "dnf")
        rpm = "Nov 14 22:13:20 host rpm[9]: Installed: vim-9.0-1.x86_64\n"
        self.assertEqual(ua.parse_rpm_log(rpm)["operations"][0]["name"], "vim")
        self.assertEqual(ua.parse_dnf_log(rpm, flavor="rpm")["operations"][0]["action"], "installed")

    def test_pacman_log_and_desc(self):
        text = (
            "[2023-11-14T22:13:20+0000] [PACMAN] Running 'pacman -Syu'\n"
            "[2023-11-14T22:13:21+0000] [ALPM] installed curl (7.88.1-1)\n"
            "[2023-11-14T22:13:22+0000] [ALPM] upgraded openssl (3.0.10-1 -> 3.0.11-1)\n"
            "[2023-11-14T22:13:23+0000] [ALPM] removed nano (7.2-1)\n"
        )
        result = ua.parse_pacman_log(text)
        self.assertEqual([op["action"] for op in result["operations"]],
                         ["command", "installed", "upgraded", "removed"])
        self.assertEqual(result["operations"][2]["previous_version"], "3.0.10-1")
        self.assertEqual(result["operations"][2]["version_hint"], "3.0.11-1")
        desc = (
            "%NAME%\ncurl\n\n%VERSION%\n7.88.1-1\n\n"
            "%DESC%\nURL transfer tool\n\n%FILES%\nusr/bin/curl\nusr/share/man/curl.1\n"
        )
        metadata = ua.parse_pacman_desc(desc)["metadata"]
        self.assertEqual(metadata["NAME"], "curl")
        self.assertEqual(metadata["VERSION"], "7.88.1-1")
        self.assertEqual(len(metadata["FILES"]), 2)

    def test_zypper_apk_and_bsd_package_logs(self):
        zypper = (
            "2023-11-14 22:13:20|install|curl|7.88.1-1.1|x86_64|repo-oss|admin\n"
            "2023-11-14 22:14:20|remove|nano|7.2-1.1|x86_64||admin\n"
        )
        zresult = ua.parse_zypper_log(zypper)
        self.assertEqual([op["action"] for op in zresult["operations"]], ["install", "remove"])
        self.assertEqual(zresult["operations"][0]["repository"], "repo-oss")
        self.assertEqual(zresult["operations"][0]["arch"], "x86_64")
        apk = (
            "2023-11-14 22:13:20 + curl-7.88.1-r0\n"
            "2023-11-14 22:14:20 * openssl-3.0.11-r0\n"
            "2023-11-14 22:15:20 - nano-7.2-r0\n"
        )
        aresult = ua.parse_apk_history(apk)
        self.assertEqual([op["action"] for op in aresult["operations"]],
                         ["install", "upgrade", "remove"])
        self.assertEqual([op["sequence"] for op in aresult["operations"]], [1, 2, 3])
        openbsd = (
            "Nov 14 22:13:20 host pkg_add: curl-7.88.1: ok\n"
            "Nov 14 22:14:20 host pkg_delete: nano-7.2: ok\n"
        )
        oresult = ua.parse_pkg_add_log(openbsd)
        self.assertEqual([op["action"] for op in oresult["operations"]], ["install", "remove"])
        self.assertEqual(oresult["operations"][0]["host"], "host")
        meta = ua.parse_openbsd_pkg_meta(
            "@name curl-7.88.1\n@comment URL transfer tool\n@dir /usr/share/curl\nusr/bin/curl\n"
        )["metadata"]
        self.assertEqual(meta["name"], "curl-7.88.1")
        self.assertEqual(meta["directories"], ["/usr/share/curl"])
        self.assertEqual(meta["files"], ["usr/bin/curl"])
        freebsd = (
            "Nov 14 22:13:20 host pkg: curl-7.88.1 installed\n"
            "Nov 14 22:14:20 host pkg: nano-7.2 deinstalled\n"
        )
        fresult = ua.parse_freebsd_pkg_log(freebsd)
        self.assertEqual([op["action"] for op in fresult["operations"]], ["installed", "deinstalled"])
        info = ua.parse_pkg_info("curl-7.88.1       URL transfer tool\nvim-9.0            Editor\n")
        self.assertEqual([item["name"] for item in info["packages"]], ["curl", "vim"])


class ServiceInventoryTests(unittest.TestCase):
    def test_openrc_inventory(self):
        sources = {
            "/etc/init.d/sshd": '#!/bin/sh\ndescription="OpenSSH daemon"\ncommand=/usr/sbin/sshd\n',
            "/etc/conf.d/sshd": 'SSHD_OPTS="-f /etc/ssh/sshd_config"\nLISTEN=yes\n',
            "/etc/runlevels/default/sshd": "",
            "/etc/runlevels/boot/sshd": "",
            "/etc/init.d/unused": 'description="Unused service"\n',
        }
        result = ua.inventory_openrc(sources)
        by_name = result["by_name"]
        self.assertEqual(by_name["sshd"]["runlevels"], ["default", "boot"])
        self.assertTrue(by_name["sshd"]["enabled"])
        self.assertEqual(by_name["sshd"]["description"], "OpenSSH daemon")
        self.assertEqual(by_name["sshd"]["config"]["SSHD_OPTS"], "-f /etc/ssh/sshd_config")
        self.assertFalse(by_name["unused"]["enabled"])

    def test_systemd_units_and_dependency_graph(self):
        sources = {
            "/etc/systemd/system/web.service": (
                "[Unit]\nDescription=Web app\nAfter=network.target\nRequires=db.service\nWants=missing.service\n"
                "[Service]\nExecStart=/usr/bin/web\n[Install]\nWantedBy=multi-user.target\n"
            ),
            "/etc/systemd/system/db.service": "[Unit]\nAfter=web.service\n[Service]\nExecStart=/usr/bin/db\n",
        }
        inventory = ua.inventory_systemd_units(sources)
        self.assertEqual(len(inventory["units"]), 2)
        web = inventory["by_name"]["web.service"]
        self.assertEqual(web["description"], "Web app")
        self.assertEqual(web["dependencies"]["Requires"], ["db.service"])
        self.assertEqual(web["wanted_by"], ["multi-user.target"])
        self.assertEqual(web["exec_start"], ["/usr/bin/web"])
        graph = ua.systemd_dependency_graph(inventory)
        self.assertEqual(graph["missing"], ["missing.service", "network.target"])
        self.assertTrue(any(cycle == ["web.service", "db.service", "web.service"] for cycle in graph["cycles"]))
        self.assertEqual(len([edge for edge in graph["edges"] if edge["declared_by"] == "web.service"]), 3)
        direct = ua.systemd_dependency_graph({"/etc/systemd/system/web.service": sources["/etc/systemd/system/web.service"]})
        self.assertEqual(direct["nodes"][0], "web.service")
        filtered = ua.systemd_dependency_graph(inventory, kinds=["Requires"])
        self.assertEqual(len(filtered["edges"]), 1)

    def test_calendar_and_timers(self):
        self.assertEqual(ua.describe_calendar("daily")["expanded"], "*-*-* 00:00:00")
        described = ua.describe_calendar("Mon..Fri *-*-* 12:30:00")
        self.assertEqual(described["weekdays"], ["Mon", "Tue", "Wed", "Thu", "Fri"])
        self.assertEqual(described["time"], "12:30:00")
        sources = {
            "/etc/systemd/system/backup.timer": (
                "[Unit]\nDescription=Backup timer\n"
                "[Timer]\nOnCalendar=Mon..Fri *-*-* 12:30:00\nPersistent=true\nUnit=backup.service\n"
                "[Install]\nWantedBy=timers.target\n"
            ),
            "/etc/systemd/system/idle.timer": "[Timer]\nOnBootSec=15min\n",
            "/etc/systemd/system/stale.timer": "[Timer]\nUnit=stale.service\n",
            "/etc/systemd/system/plain.service": "[Service]\nExecStart=/bin/true\n",
        }
        result = ua.parse_systemd_timers(sources)
        self.assertEqual(len(result["timers"]), 3)
        first = result["timers"][0]
        self.assertEqual(first["unit"], "backup.service")
        self.assertEqual(first["schedules"][0]["time"], "12:30:00")
        self.assertEqual(first["persistent"], "true")
        self.assertEqual(result["timers"][1]["unit"], "idle.service")
        self.assertEqual(result["timers"][1]["on_boot_sec"], "15min")
        self.assertTrue(any("no schedule" in note for note in result["notes"]))


class SchedulingTests(unittest.TestCase):
    def test_crontab_scope_macro_and_environment(self):
        system = (
            "SHELL=/bin/sh\n"
            "*/5 * * * * root /usr/local/bin/healthcheck\n"
            "@daily root /usr/local/bin/cleanup\n"
            "bad line\n"
        )
        result = ua.parse_crontab(system, source="/etc/crontab")
        self.assertEqual(result["environment"][0]["name"], "SHELL")
        self.assertEqual(len(result["jobs"]), 2)
        first, second = result["jobs"]
        self.assertEqual(first["scope"], "system")
        self.assertEqual(first["user"], "root")
        self.assertEqual(first["command"], "/usr/local/bin/healthcheck")
        self.assertEqual(first["schedule"], "*/5 * * * *")
        self.assertEqual(second["schedule"], "0 0 * * *")
        self.assertEqual(second["user"], "root")
        self.assertTrue(any("too few" in note for note in result["notes"]))
        user = ua.parse_crontab("0 3 * * * /home/ops/backup.sh", source="/var/spool/cron/ops")
        self.assertEqual(user["jobs"][0]["scope"], "user")
        self.assertIsNone(user["jobs"][0]["user"])

    def test_anacron_and_source_inventory(self):
        text = (
            "SHELL=/bin/sh\n"
            "1 5 rpm-daily run-parts /etc/cron.daily\n"
            "7 10 backup /usr/local/bin/backup\n"
        )
        result = ua.parse_anacron(text, source="/etc/anacrontab")
        self.assertEqual(len(result["jobs"]), 2)
        self.assertEqual(result["jobs"][0]["delay_minutes"], 5)
        self.assertEqual(result["jobs"][1]["identifier"], "backup")
        combined = ua.inventory_cron_sources({
            "/etc/anacrontab": text,
            "/etc/cron.d/health": "*/5 * * * * root /usr/local/bin/healthcheck\n",
        })
        self.assertEqual(len(combined["jobs"]), 3)
        self.assertEqual({job["scope"] for job in combined["jobs"]}, {"system"})

    def test_at_queue_and_log(self):
        queue = (
            "12 Tue Nov 14 22:13:20 2023 a ops\n"
            "13 Wed Feb 30 22:13:20 2023 b ops\n"
            "noise\n"
        )
        result = ua.parse_at_queue(queue)
        self.assertEqual(len(result["jobs"]), 2)
        self.assertEqual(result["jobs"][0]["job_id"], 12)
        self.assertEqual(result["jobs"][0]["scheduled"], "2023-11-14T22:13:20Z")
        self.assertEqual(result["jobs"][0]["raw_schedule"], "Tue Nov 14 22:13:20 2023")
        self.assertIsNone(result["jobs"][1]["scheduled"])
        self.assertTrue(any("not an atq" in note for note in result["notes"]))
        log = "Nov 14 22:14:20 host atd[9]: job 12 completed\nNov 14 22:15:20 host atd[9]: job 12 failed\n"
        events = ua.parse_at_log(log)["events"]
        self.assertEqual([event["state"] for event in events], ["completed", "failed"])
        self.assertEqual(events[0]["job_id"], 12)


class LogrotateTests(unittest.TestCase):
    def test_parse_config_globals_includes_and_scripts(self):
        text = (
            "compress\n"
            "rotate 14\n"
            "include /etc/logrotate.d/extra\n"
            "/var/log/*.log {\n"
            "  daily\n"
            "  rotate 7\n"
            "  missingok\n"
            "  sharedscripts\n"
            "  postrotate\n"
            "    /bin/true { nested }\n"
            "  endscript\n"
            "}\n"
            "/var/log/auth.log {\n  weekly\n}\n"
        )
        result = ua.parse_logrotate_config(text, source="/etc/logrotate.conf")
        self.assertEqual(result["includes"], ["/etc/logrotate.d/extra"])
        self.assertEqual(result["globals"], {"compress": True, "rotate": "14"})
        self.assertEqual(len(result["rules"]), 2)
        first = result["rules"][0]
        self.assertEqual(first["patterns"], ["/var/log/*.log"])
        self.assertEqual(first["directives"]["daily"], True)
        self.assertEqual(first["effective_directives"]["rotate"], "7")
        self.assertEqual(first["effective_directives"]["compress"], True)
        self.assertNotIn("nested", str(first["directives"]))
        self.assertEqual(result["rules"][1]["directives"], {"weekly": True})

    def test_associate_rotated_and_compressed_files(self):
        configs = {
            "/etc/logrotate.conf": "/var/log/*.log {\n  rotate 7\n  compress\n}\n",
            "/etc/logrotate.d/other": "/var/log/*.log {\n  weekly\n}\n",
            "/etc/logrotate.d/auth": "/var/log/auth.log {\n  daily\n}\n",
        }
        paths = [
            "/var/log/auth.log", "/var/log/auth.log.1", "/var/log/auth.log.2.gz",
            "/var/log/app.log-20231114", "/var/log/kernel.txt",
        ]
        result = ua.associate_logrotate_rules(configs, paths)
        by_path = {item["path"]: item for item in result["associations"]}
        self.assertEqual(by_path["/var/log/auth.log.2.gz"]["normalized"], "/var/log/auth.log")
        self.assertEqual(len(by_path["/var/log/auth.log"]["rules"]), 3)
        self.assertTrue(by_path["/var/log/auth.log"]["ambiguous"])
        self.assertEqual(by_path["/var/log/app.log-20231114"]["normalized"],
                         "/var/log/app.log-20231114")
        self.assertEqual(by_path["/var/log/kernel.txt"]["rules"], [])
        self.assertEqual(result["unmatched"], ["/var/log/app.log-20231114", "/var/log/kernel.txt"])
        self.assertEqual(len(result["duplicate_rules"]), 1)


class LimitsTests(unittest.TestCase):
    def test_text_inputs_refuse_paths_and_streams(self):
        for parser in (
            ua.parse_auth_log, ua.parse_audit_log, ua.parse_sudo_log,
            ua.parse_ssh_auth_log, ua.parse_dpkg_log, ua.parse_apt_history,
            ua.parse_pacman_log, ua.parse_zypper_log, ua.parse_apk_history,
            ua.parse_logrotate_config,
        ):
            with self.subTest(parser=parser.__name__):
                with self.assertRaises(TypeError):
                    parser(Path("/etc/passwd"))
        with self.assertRaises(TypeError):
            ua.parse_auth_log(io.StringIO("text"))

    def test_limits_and_no_file_access(self):
        import builtins

        original_open = builtins.open

        def forbidden(*args, **kwargs):
            raise AssertionError("unix_artifacts must not open files")

        builtins.open = forbidden
        try:
            notes = []
            text = "\n".join("Nov 14 22:13:20 h sshd[1]: noise" for _ in range(12))
            ua.parse_auth_log(text, max_events=3)
            lines = ua._lines(text, notes, max_lines=5)
            self.assertEqual(len(lines), 5)
            self.assertTrue(any("truncated" in note for note in notes))
            limited = ua._sources({f"f{i}": "" for i in range(ua.MAX_SOURCES + 1)}, notes)
            self.assertEqual(len(limited), ua.MAX_SOURCES)
            self.assertTrue(any("truncated sources" in note for note in notes))
        finally:
            builtins.open = original_open
        self.assertEqual(len(ua.parse_auth_log(text, max_events=3)["events"]), 3)


if __name__ == "__main__":
    unittest.main()
