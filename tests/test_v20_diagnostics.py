"""Unit & safe live host tests for v2.0 Network/Power Diagnostics and Stutter Monitor."""

from __future__ import annotations

import ast
import sys
import time
import unittest
from pathlib import Path

from core.network_power_scanner import (
    DualPingWorker,
    NetworkPowerReport,
    PingSample,
    classify_adapter_media,
    compute_ping_stats,
    diagnose_ping_quality,
    extract_adapter_power_flags,
    generate_demo_network_power,
    generate_demo_ping_sample,
    map_pcie_aspm_index,
    map_usb_suspend_index,
    parse_link_speed_mbps,
    parse_powercfg_active_scheme,
    parse_powercfg_setting_indices,
    parse_powercfg_sleep_states,
    ping_ipv4_once,
)
from core.stutter_monitor import (
    BlackBoxRecorder,
    BlackBoxSample,
    BlackBoxSnapshot,
    GamingStabilityInfo,
    ModuleDiagnosis,
    StutterSample,
    StutterTelemetryReader,
    analyze_crash_module,
    generate_demo_black_box,
    generate_demo_gaming_stability,
    generate_demo_stutter_sample,
    get_top_process_spike,
    infer_ram_channel_mode,
    parse_mpo_overlay_test_mode,
    query_timer_resolution,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestNetworkPowerParsers(unittest.TestCase):
    def test_parse_link_speed_mbps(self) -> None:
        self.assertEqual(parse_link_speed_mbps("1 Gbps"), 1000.0)
        self.assertEqual(parse_link_speed_mbps("2.5 Gbps"), 2500.0)
        self.assertEqual(parse_link_speed_mbps("866.7 Mbps"), 866.7)
        self.assertEqual(parse_link_speed_mbps(1_000_000_000), 1000.0)
        self.assertEqual(parse_link_speed_mbps(100), 100.0)
        self.assertIsNone(parse_link_speed_mbps(""))
        self.assertIsNone(parse_link_speed_mbps(0))
        self.assertIsNone(parse_link_speed_mbps(None))

    def test_classify_adapter_media(self) -> None:
        self.assertEqual(classify_adapter_media("Wi-Fi", "Intel(R) Wi-Fi 6E AX211"), "wifi")
        self.assertEqual(classify_adapter_media("Ethernet", "Realtek PCIe GbE Family Controller"), "ethernet")
        self.assertEqual(classify_adapter_media("Loopback", "Software Loopback Interface"), "other")

    def test_extract_adapter_power_flags(self) -> None:
        props = [
            {
                "DisplayName": "Energy-Efficient Ethernet",
                "RegistryKeyword": "*EEE",
                "DisplayValue": "Enabled",
                "RegistryValue": "1",
            },
            {
                "DisplayName": "Power Saving Mode",
                "RegistryKeyword": "PowerSavingMode",
                "DisplayValue": "Devre dışı",
                "RegistryValue": "0",
            },
            {
                "DisplayName": "Flow Control",
                "RegistryKeyword": "*FlowControl",
                "DisplayValue": "Rx & Tx Enabled",
                "RegistryValue": "3",
            },
        ]
        eee, ps, matched = extract_adapter_power_flags(props)
        self.assertEqual(eee, "enabled")
        self.assertEqual(ps, "disabled")
        self.assertEqual(len(matched), 2)

    def test_parse_powercfg_active_scheme(self) -> None:
        raw_tr = "Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (Yüksek performans)"
        guid, name = parse_powercfg_active_scheme(raw_tr)
        self.assertEqual(guid, "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c")
        self.assertEqual(name, "Yüksek performans")

    def test_parse_powercfg_sleep_states_s3_ignores_unavailable_s0(self) -> None:
        raw = """
The following sleep states are available on this system:
    Standby (S3)
    Hibernate
    Hybrid Sleep
    Fast Startup

The following sleep states are not available on this system:
    Standby (S1)
        The system firmware does not support this standby state.
    Standby (S0 Low Power Idle)
        The system firmware does not support this standby state.
"""
        mode, states = parse_powercfg_sleep_states(raw)
        self.assertEqual(mode, "s3_classic")
        self.assertIn("S3", states)
        self.assertNotIn("S0", states)
        self.assertIn("Fast Startup", states)

    def test_parse_powercfg_sleep_states_s0_modern_standby(self) -> None:
        raw = """
Bu sistemde aşağıdaki uyku durumları kullanılabilir:
    Bekleme (S0 Düşük Güç Boşta)
    Hazırda Beklet
    Hızlı Başlatma

Bu sistemde aşağıdaki uyku durumları kullanılamıyor:
    Bekleme (S3)
"""
        mode, states = parse_powercfg_sleep_states(raw)
        self.assertEqual(mode, "s0_modern_standby")
        self.assertIn("S0", states)
        self.assertNotIn("S3", states)

    def test_parse_powercfg_setting_indices(self) -> None:
        raw = """
    Power Setting GUID: 48e6b7a6-50f5-4782-a5d4-53bb8f07e226  (USB seçmeli askıya alma ayarı)
      Possible Setting Index: 000
      Possible Setting Friendly Name: Devre dışı
      Possible Setting Index: 001
      Possible Setting Friendly Name: Etkin
    Current AC Power Setting Index: 0x00000000
    Current DC Power Setting Index: 0x00000001
"""
        ac, dc = parse_powercfg_setting_indices(raw)
        self.assertEqual((ac, dc), (0, 1))
        self.assertEqual(map_usb_suspend_index(ac), "disabled")
        self.assertEqual(map_usb_suspend_index(dc), "enabled")
        self.assertEqual(map_pcie_aspm_index(0), "off")
        self.assertEqual(map_pcie_aspm_index(1), "moderate")
        self.assertEqual(map_pcie_aspm_index(2), "max")


class TestDualPingAndStats(unittest.TestCase):
    def test_stable_diagnosis(self) -> None:
        sample = compute_ping_stats(
            gateway_history=[1.0, 1.2, 1.1, 1.3, 1.0],
            internet_history=[18.0, 19.2, 18.8, 20.1, 19.0],
            gateway_ip="192.168.1.1",
            internet_ip="1.1.1.1",
        )
        self.assertEqual(sample.diagnosis, "stable")
        self.assertEqual(sample.gateway_loss_pct, 0.0)
        self.assertEqual(sample.internet_loss_pct, 0.0)
        self.assertIsNotNone(sample.gateway_jitter_ms)
        self.assertEqual(sample.sample_count, 5)

    def test_local_network_issue_diagnosis(self) -> None:
        sample = compute_ping_stats(
            gateway_history=[35.0, None, 48.0, 12.0, 52.0],
            internet_history=[55.0, None, 68.0, 31.0, 72.0],
            gateway_ip="192.168.1.1",
        )
        self.assertEqual(sample.diagnosis, "local_network_issue")
        self.assertEqual(sample.gateway_loss_pct, 20.0)

    def test_isp_issue_diagnosis(self) -> None:
        sample = compute_ping_stats(
            gateway_history=[1.0, 1.1, 1.0, 1.2, 1.0],
            internet_history=[140.0, None, 165.0, 190.0, 155.0],
            gateway_ip="192.168.1.1",
        )
        self.assertEqual(sample.diagnosis, "isp_issue")
        self.assertEqual(sample.gateway_loss_pct, 0.0)
        self.assertEqual(sample.internet_loss_pct, 20.0)

    def test_offline_diagnosis(self) -> None:
        sample = compute_ping_stats(
            gateway_history=[None, None, None, None, None],
            internet_history=[None, None, None, None, None],
            gateway_ip="192.168.1.1",
        )
        self.assertEqual(sample.diagnosis, "offline")

    def test_router_blocking_icmp_not_false_alarm(self) -> None:
        diag = diagnose_ping_quality(
            gateway_ip="192.168.1.1",
            gw_loss_pct=100.0,
            gw_avg_ms=None,
            gw_jitter_ms=None,
            net_loss_pct=0.0,
            net_avg_ms=16.0,
            net_jitter_ms=1.8,
        )
        self.assertEqual(diag, "stable")

    @unittest.skipUnless(sys.platform == "win32", "Windows IcmpSendEcho test")
    def test_icmp_loopback_live_safe(self) -> None:
        rtt = ping_ipv4_once("127.0.0.1", timeout_ms=500)
        self.assertIsNotNone(rtt)
        self.assertGreaterEqual(rtt or 0.0, 0.0)
        self.assertIsNone(ping_ipv4_once("not-an-ip", timeout_ms=200))

    def test_dual_ping_worker_demo_mode(self) -> None:
        from PyQt6.QtCore import Qt

        worker = DualPingWorker(interval_sec=0.5, demo_mode=True)
        seen: list[PingSample] = []
        worker.sample_ready.connect(lambda s: seen.append(s), Qt.ConnectionType.DirectConnection)
        worker.start()
        deadline = time.monotonic() + 2.5
        while not seen and time.monotonic() < deadline:
            time.sleep(0.05)
        worker.stop()
        worker.wait(2000)
        self.assertGreaterEqual(len(seen), 1)
        self.assertIsInstance(seen[0], PingSample)


class TestStutterAndGamingDiagnostics(unittest.TestCase):
    def test_ram_channel_inference(self) -> None:
        mode, warn, _, _ = infer_ram_channel_mode([{"DeviceLocator": "DIMM_A2", "BankLabel": "BANK 1"}])
        self.assertEqual(mode, "single")
        self.assertTrue(warn)

        mode, warn, _, _ = infer_ram_channel_mode(
            [
                {"DeviceLocator": "DIMM_A1", "BankLabel": "BANK 0"},
                {"DeviceLocator": "DIMM_A2", "BankLabel": "BANK 0"},
            ]
        )
        self.assertEqual(mode, "single")
        self.assertTrue(warn)

        mode, warn, _, _ = infer_ram_channel_mode(
            [
                {"DeviceLocator": "DIMM_A2", "BankLabel": "BANK 0"},
                {"DeviceLocator": "DIMM_B2", "BankLabel": "BANK 2"},
            ]
        )
        self.assertEqual(mode, "dual")
        self.assertFalse(warn)

        mode, warn, _, _ = infer_ram_channel_mode(
            [
                {"DeviceLocator": "DIMM_A1", "BankLabel": "P0 CHANNEL A"},
                {"DeviceLocator": "DIMM_B1", "BankLabel": "P0 CHANNEL B"},
                {"DeviceLocator": "DIMM_C1", "BankLabel": "P0 CHANNEL C"},
                {"DeviceLocator": "DIMM_D1", "BankLabel": "P0 CHANNEL D"},
            ]
        )
        self.assertEqual(mode, "quad")
        self.assertFalse(warn)

        mode, warn, _, _ = infer_ram_channel_mode([])
        self.assertEqual(mode, "unknown")
        self.assertFalse(warn)

    def test_mpo_parsing(self) -> None:
        self.assertEqual(parse_mpo_overlay_test_mode(None), ("enabled", None))
        self.assertEqual(parse_mpo_overlay_test_mode(0), ("enabled", 0))
        self.assertEqual(parse_mpo_overlay_test_mode(5), ("disabled", 5))
        self.assertEqual(parse_mpo_overlay_test_mode(99), ("unknown", 99))

    @unittest.skipUnless(sys.platform == "win32", "Windows timer & PDH checks")
    def test_timer_resolution_and_pdh_reader_live_safe(self) -> None:
        t_min, t_max, t_cur = query_timer_resolution()
        self.assertIsNotNone(t_min)
        self.assertIsNotNone(t_max)
        self.assertIsNotNone(t_cur)
        self.assertLessEqual(t_min or 0.0, t_max or 0.0)

        with StutterTelemetryReader() as reader:
            s1 = reader.sample(include_top_process=True)
            time.sleep(0.25)
            s2 = reader.sample(include_top_process=True)
        self.assertIsInstance(s1, StutterSample)
        self.assertIsInstance(s2, StutterSample)
        self.assertIsNotNone(s2.ram_pct)
        # First global call warms up tracker, second shouldn't crash
        name, pct = get_top_process_spike()
        self.assertIsInstance(name, str)
        if pct is not None:
            self.assertGreaterEqual(pct, 0.0)

    def test_black_box_ring_buffer_and_freeze(self) -> None:
        rec = BlackBoxRecorder(max_samples=30, max_snapshots=5)
        for i in range(40):
            rec.record(
                BlackBoxSample(
                    timestamp=float(i),
                    cpu_pct=float(i),
                    ram_pct=50.0,
                    dpc_pct=0.5 if i != 35 else 6.2,
                    interrupt_pct=0.3,
                    hard_page_faults_per_sec=10.0,
                    gateway_rtt_ms=1.5,
                    internet_rtt_ms=20.0 if i != 35 else 180.0,
                )
            )
        buf = rec.get_buffer()
        self.assertEqual(len(buf), 30)
        self.assertEqual(buf[0].timestamp, 10.0)
        self.assertEqual(buf[-1].timestamp, 39.0)

        snap = rec.freeze_snapshot("Test Crash", "nvlddmkm.sys", "Simulated")
        self.assertIsInstance(snap, BlackBoxSnapshot)
        self.assertEqual(len(snap.samples), 30)
        self.assertEqual(snap.peak_dpc_pct, 6.2)
        self.assertEqual(snap.peak_internet_rtt_ms, 180.0)

        for idx in range(7):
            rec.freeze_snapshot(f"Trigger {idx}")
        self.assertEqual(len(rec.get_snapshots()), 5)

    def test_module_detective_mappings(self) -> None:
        cases = [
            (r"C:\Windows\System32\nvwgf2umx.dll", "0xc0000005", "gpu_nvidia", None, "module+exception"),
            ("nvlddmkm.sys", "", "gpu_nvidia", None, "module"),
            ("amdwddmg.sys", "", "gpu_amd", None, "module"),
            ("atidxx64.dll", "", "gpu_amd", None, "module"),
            ("d3d11.dll", "", "directx", None, "module"),
            ("d3d12.dll", "", "directx", None, "module"),
            ("dxgi.dll", "", "directx", None, "module"),
            ("vcruntime140.dll", "", "vcredist", "Microsoft.VCRedist.2015+.x64", "module"),
            ("msvcp140.dll", "", "vcredist", "Microsoft.VCRedist.2015+.x64", "module"),
            ("ucrtbase.dll", "0xc0000409", "crt", "Microsoft.VCRedist.2015+.x64", "module+exception"),
            ("ntdll.dll", "0xc0000374", "os_core", None, "module+exception"),
            ("kernelbase.dll", "", "os_core", None, "module"),
            ("UnityPlayer.dll", "", "game_engine", None, "module"),
            ("EasyAntiCheat_EOS.sys", "", "anticheat", None, "module"),
            ("vgk.sys", "", "anticheat", None, "module"),
            ("FACEIT.sys", "", "anticheat", None, "module"),
            ("MyGame.exe", "0xc0000005", "memory_access", None, "exception"),
            ("MyGame.exe", "0xc0000409", "stack_overrun", None, "exception"),
            ("MyGame.exe", "0xc0000374", "heap_corruption", None, "exception"),
            ("MyGame.exe", "0x80000003", "breakpoint", None, "exception"),
            ("UnknownCustom.dll", "", "unknown", None, "fallback"),
        ]
        for mod, exc, cat, winget_id, matched_by in cases:
            with self.subTest(mod=mod, exc=exc):
                diag = analyze_crash_module(mod, exc, "TestApp")
                self.assertIsInstance(diag, ModuleDiagnosis)
                self.assertEqual(diag.category, cat)
                self.assertEqual(diag.app_center_winget_id, winget_id)
                self.assertEqual(diag.matched_by, matched_by)
                self.assertTrue(diag.summary_en and diag.summary_tr and diag.summary_es)
                self.assertTrue(diag.tip_en and diag.tip_tr and diag.tip_es)


class TestDemoGeneratorsAndSafety(unittest.TestCase):
    def test_demo_generators(self) -> None:
        net = generate_demo_network_power()
        self.assertIsInstance(net, NetworkPowerReport)
        self.assertIsNotNone(net.primary_adapter)
        self.assertGreaterEqual(len(net.reset_events), 1)

        p_stable = generate_demo_ping_sample(0)
        p_isp = generate_demo_ping_sample(13)
        self.assertEqual(p_stable.diagnosis, "stable")
        self.assertEqual(p_isp.diagnosis, "isp_issue")

        gaming = generate_demo_gaming_stability()
        self.assertIsInstance(gaming, GamingStabilityInfo)
        self.assertEqual(gaming.ram_channel_mode, "single")
        self.assertTrue(gaming.ram_channel_warning)

        st_norm = generate_demo_stutter_sample(0)
        st_spike = generate_demo_stutter_sample(10)
        self.assertGreater(st_spike.dpc_pct or 0.0, st_norm.dpc_pct or 0.0)

        bb = generate_demo_black_box()
        self.assertEqual(len(bb.samples), 30)
        self.assertIsNotNone(bb.peak_dpc_pct)

    def test_zero_shell_true_in_v20_modules(self) -> None:
        for rel in ("core/network_power_scanner.py", "core/stutter_monitor.py"):
            path = REPO_ROOT / rel
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"Forbidden shell=True found in {rel}:{node.lineno}")


if __name__ == "__main__":
    unittest.main()
