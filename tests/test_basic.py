import base64
import contextlib
import io
import ipaddress
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import saomiao as s


class TestMacHelpers(unittest.TestCase):
    def test_normalize_mac_formats(self):
        self.assertEqual(s.normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(s.normalize_mac("aabb.ccdd.eeff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(s.normalize_mac("aabbccddeeff"), "AA:BB:CC:DD:EE:FF")

    def test_normalize_mac_rejects_bad_values(self):
        self.assertIsNone(s.normalize_mac("FF:FF:FF:FF:FF:FF"))
        self.assertIsNone(s.normalize_mac("not-a-mac"))
        self.assertIsNone(s.normalize_mac(""))

    def test_mac_is_random(self):
        self.assertTrue(s.mac_is_random("02:00:00:00:00:01"))
        self.assertFalse(s.mac_is_random("00:11:22:33:44:55"))


class TestAttackSelection(unittest.TestCase):
    def test_parse_selection(self):
        self.assertEqual(s.parse_attack_selection("1,3-5", 6), [1, 3, 4, 5])
        self.assertEqual(s.parse_attack_selection("all", 3), [1, 2, 3])
        self.assertEqual(s.parse_attack_selection("1 3", 3), [1, 3])
        self.assertEqual(s.parse_attack_selection("5-3", 5), [3, 4, 5])
        self.assertEqual(s.parse_attack_selection("0", 3), [])
        self.assertEqual(s.parse_attack_selection("", 3), [])

    def test_parse_selection_rejects_bad_values(self):
        with self.assertRaises(ValueError):
            s.parse_attack_selection("0-2", 3)
        with self.assertRaises(ValueError):
            s.parse_attack_selection("abc", 3)

    def test_build_attack_targets(self):
        rows = [
            ["10.0.0.5", "品牌A", "设备A", "依据", "AA:BB:CC:DD:EE:01"],
            ["10.0.0.6", "品牌B", "设备B", "依据", "AA:BB:CC:DD:EE:02"],
        ]
        ports = {"10.0.0.5": {22, 6379, 9999}, "10.0.0.6": {80}}
        candidates = s.build_attack_targets(rows, ports, set())
        self.assertEqual([c["ip"] for c in candidates], ["10.0.0.5", "10.0.0.6"])
        self.assertEqual(candidates[0]["ports"], [22, 6379])
        self.assertEqual(candidates[0]["risk"], "高")
        self.assertEqual(candidates[1]["ports"], [80])
        self.assertEqual(candidates[1]["risk"], "中")

    def test_build_attack_targets_skips_all_port_hosts(self):
        rows = [["10.0.0.5", "品牌", "设备", "依据", "AA:BB:CC:DD:EE:01"]]
        candidates = s.build_attack_targets(rows, {"10.0.0.5": {22, 80}}, {"10.0.0.5"})
        self.assertEqual(candidates, [])

    def test_attack_maps_are_consistent(self):
        self.assertEqual(set(s.ATTACK_PORTS), set(s.ATTACK_HANDLERS))
        self.assertIn(6379, s.ATTACK_PORTS)
        self.assertIn(5555, s.ATTACK_HANDLERS)


class TestScanScope(unittest.TestCase):
    def test_socket_import_present(self):
        # 回归：默认 SendARP/端口指纹/抓包路径都依赖 socket，源码必须导入该模块
        self.assertTrue(hasattr(s, "socket"))
        self.assertTrue(hasattr(s.socket, "socket"))

    def test_onlink_coverage(self):
        target = ipaddress.ip_network("10.0.0.0/24")
        inside, total, ratio = s._onlink_coverage(target, [target])
        self.assertEqual((inside, total), (256, 256))
        self.assertEqual(ratio, 1.0)

        inside, total, ratio = s._onlink_coverage(
            target, [ipaddress.ip_network("10.0.0.0/25"), ipaddress.ip_network("10.0.0.0/25")])
        self.assertEqual((inside, total), (128, 256))
        self.assertAlmostEqual(ratio, 0.5)

        inside, total, ratio = s._onlink_coverage(
            ipaddress.ip_network("10.0.0.0/23"), [ipaddress.ip_network("10.0.0.0/24")])
        self.assertEqual((inside, total), (256, 512))
        self.assertAlmostEqual(ratio, 0.5)

        inside, total, ratio = s._onlink_coverage(
            target, [ipaddress.ip_network("192.168.1.0/24")])
        self.assertEqual(inside, 0)
        self.assertEqual(ratio, 0.0)

    def test_scan_confirmation_yes_flag(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertTrue(s.confirm_scan_scope({"yes": True}, ["test:10.0.0.0/24"], 254))
        self.assertIn("--yes", buf.getvalue())

    def test_scan_confirmation_noninteractive_requires_yes(self):
        buf = io.StringIO()
        with patch.object(s.sys.stdin, "isatty", return_value=False), \
                contextlib.redirect_stdout(buf):
            self.assertFalse(s.confirm_scan_scope({}, ["test:10.0.0.0/24"], 254))
        self.assertIn("--yes", buf.getvalue())

    def test_scan_confirmation_interactive_accept(self):
        with patch.object(s.sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", return_value="yes"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(s.confirm_scan_scope({}, ["test:10.0.0.0/24"], 254))

    def test_scan_confirmation_interactive_cancel(self):
        with patch.object(s.sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", return_value="no"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(s.confirm_scan_scope({}, ["test:10.0.0.0/24"], 254))

    def test_manual_offlink_subnet_is_blocked_by_default(self):
        fake = s.IfInfo("Ethernet adapter Test", "test NIC", "10.0.0.1", "255.255.255.0",
                        ipaddress.ip_network("10.0.0.0/24"), "10.0.0.254",
                        "AA:BB:CC:DD:EE:FF", False)
        base_cfg = {
            "subnet": "10.0.1.0/24", "include_virtual": False, "max_hosts": 1024,
            "exclude": "", "exclude_self": True,
        }
        with patch.object(s, "list_local_interfaces", return_value=[fake]), \
                patch.object(s, "local_ipv4_set", return_value=set()):
            with contextlib.redirect_stdout(io.StringIO()):
                targets, _, _ = s.resolve_targets({**base_cfg, "allow_offlink": False})
            self.assertEqual(targets, [])
            with contextlib.redirect_stdout(io.StringIO()):
                targets, _, _ = s.resolve_targets({**base_cfg, "allow_offlink": True})
            self.assertEqual(len(targets), 254)


class TestAdminPrompt(unittest.TestCase):
    CFG = {"wireshark": True, "admin_prompt": True}

    def test_admin_user_skips_prompt(self):
        with patch.object(s, "IS_WINDOWS", True), \
                patch.object(s, "is_windows_admin", return_value=True), \
                patch.object(s, "_message_box") as box:
            self.assertTrue(s.ensure_admin_for_wireshark(self.CFG))
            box.assert_not_called()

    def test_non_admin_yes_requests_relaunch(self):
        with patch.object(s, "IS_WINDOWS", True), \
                patch.object(s, "is_windows_admin", return_value=False), \
                patch.object(s, "_is_interactive_console", return_value=True), \
                patch.object(s, "_message_box", return_value=6) as box, \
                patch.object(s, "_relaunch_as_admin", return_value=True) as relaunch, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(s.ensure_admin_for_wireshark(self.CFG))
            box.assert_called_once()
            self.assertIn("管理员", box.call_args.args[0])
            self.assertIn("Npcap", box.call_args.args[0])
            relaunch.assert_called_once()

    def test_non_admin_no_continues(self):
        with patch.object(s, "IS_WINDOWS", True), \
                patch.object(s, "is_windows_admin", return_value=False), \
                patch.object(s, "_is_interactive_console", return_value=True), \
                patch.object(s, "_message_box", return_value=7), \
                patch.object(s, "_relaunch_as_admin") as relaunch, \
                contextlib.redirect_stdout(io.StringIO()) as buf:
            self.assertTrue(s.ensure_admin_for_wireshark(self.CFG))
            relaunch.assert_not_called()
            self.assertIn("继续以普通权限运行", buf.getvalue())

    def test_non_admin_yes_relaunch_failure_exits(self):
        with patch.object(s, "IS_WINDOWS", True), \
                patch.object(s, "is_windows_admin", return_value=False), \
                patch.object(s, "_is_interactive_console", return_value=True), \
                patch.object(s, "_message_box", side_effect=[6, 1]) as box, \
                patch.object(s, "_relaunch_as_admin", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(s.ensure_admin_for_wireshark(self.CFG))
            self.assertEqual(box.call_count, 2)

    def test_non_interactive_skips_dialog(self):
        with patch.object(s, "IS_WINDOWS", True), \
                patch.object(s, "is_windows_admin", return_value=False), \
                patch.object(s, "_is_interactive_console", return_value=False), \
                patch.object(s, "_message_box") as box, \
                contextlib.redirect_stdout(io.StringIO()) as buf:
            self.assertTrue(s.ensure_admin_for_wireshark(self.CFG))
            box.assert_not_called()
            self.assertIn("非交互模式", buf.getvalue())

    def test_prompt_disabled_by_flags_or_config(self):
        for cfg in ({"wireshark": False, "admin_prompt": True},
                    {"wireshark": True, "admin_prompt": False}):
            with patch.object(s, "IS_WINDOWS", True), \
                    patch.object(s, "is_windows_admin", return_value=False), \
                    patch.object(s, "_message_box") as box:
                self.assertTrue(s.ensure_admin_for_wireshark(cfg))
                box.assert_not_called()


class TestNmapParsing(unittest.TestCase):
    def test_nmap_positive(self):
        self.assertTrue(s._nmap_positive("| smb-vuln-ms17-010:\n|   VULNERABLE"))
        self.assertFalse(s._nmap_positive("| smb-vuln-ms17-010:\n|   NOT VULNERABLE"))
        self.assertTrue(s._nmap_positive("| ssh-brute:\n|   root:123456 - Valid credentials"))
        self.assertTrue(s._nmap_positive("| http-default-accounts:\n|   admin:admin - Valid"))

    def test_nmap_evidence(self):
        out = (
            "PORT     STATE SERVICE\n"
            "445/tcp  open  microsoft-ds\n"
            "| smb-vuln-ms17-010:\n"
            "|   VULNERABLE\n"
            "|_  State: VULNERABLE\n"
        )
        text = s._nmap_evidence(out)
        self.assertIn("VULNERABLE", text)
        self.assertNotIn("445/tcp", text)

    def test_interface_short_name(self):
        self.assertEqual(s._iface_short_name("Ethernet adapter 以太网"), "以太网")
        self.assertEqual(s._iface_short_name("无线局域网适配器 WLAN"), "WLAN")
        self.assertEqual(s._iface_short_name("Ethernet adapter Ethernet"), "Ethernet")

    def test_format_evidence_row(self):
        auth = base64.b64encode(b"admin:admin").decode("ascii")
        row = {
            "frame.number": "10", "ip.src": "192.168.1.2", "ip.dst": "192.168.1.10",
            "_ws.col.Protocol": "HTTP", "http.authbasic": auth,
        }
        text = s._format_evidence_row(row)
        self.assertIn("admin:admin", text)
        self.assertIn("HTTP Basic", text)

        ftp_row = {
            "frame.number": "11", "ip.src": "192.168.1.2", "ip.dst": "192.168.1.10",
            "_ws.col.Protocol": "FTP", "ftp.request.command": "PASS",
            "ftp.request.arg": "secret-password",
        }
        self.assertIn("FTP PASS secret-password", s._format_evidence_row(ftp_row))


class TestCli(unittest.TestCase):
    def test_parse_args_attack_and_wireshark_flags(self):
        cfg = s.parse_args(["--attack", "all", "--no-wireshark", "--no-wireshark-gui"])
        self.assertEqual(cfg["attack_targets"], "all")
        self.assertFalse(cfg["wireshark"])
        self.assertFalse(cfg["wireshark_gui"])
        self.assertEqual(cfg["engine"], s.CONFIG["engine"])
        self.assertIn("", cfg["attack_passwords"])

    def test_parse_args_defaults(self):
        cfg = s.parse_args([])
        self.assertTrue(cfg["wireshark"])
        self.assertIsNone(cfg["wireshark_gui"])
        self.assertEqual(cfg["wireshark_interface"], "")
        self.assertFalse(cfg["yes"])
        self.assertFalse(cfg["allow_offlink"])
        self.assertTrue(cfg["admin_prompt"])
        self.assertEqual(cfg["fp_host_workers"], s.CONFIG["fp_host_workers"])
        self.assertEqual(cfg["fp_port_workers"], s.CONFIG["fp_port_workers"])

    def test_parse_args_scope_and_concurrency_flags(self):
        cfg = s.parse_args(["--yes", "--allow-offlink",
                            "--fp-host-workers", "3", "--fp-port-workers", "2"])
        self.assertTrue(cfg["yes"])
        self.assertTrue(cfg["allow_offlink"])
        self.assertEqual(cfg["fp_host_workers"], 3)
        self.assertEqual(cfg["fp_port_workers"], 2)

    def test_parse_args_no_admin_prompt(self):
        cfg = s.parse_args(["--no-admin-prompt"])
        self.assertFalse(cfg["admin_prompt"])


if __name__ == "__main__":
    unittest.main()
