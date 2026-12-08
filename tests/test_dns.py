"""Regression tests for tshark's nested JSON DNS dissector output."""
from __future__ import annotations

import unittest
import subprocess

from analyzers.dns import analyze
from main import ROOT, find_tshark, read_capture


class DnsTsharkIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        capture = ROOT / "Package" / "dns_udp_tcp.pcapng"
        if not capture.is_file():
            raise unittest.SkipTest(f"real DNS capture is missing: {capture}")
        tshark = find_tshark()
        cls.tshark = tshark
        cls.capture = capture
        cls.all_packets = read_capture(capture, tshark)
        cls.packets = cls.all_packets
        cls.result = analyze(cls.packets)["observed"]

    @staticmethod
    def _frame_number(packet):
        layers = packet.get("_source", packet).get("layers", {})
        frame = layers.get("frame", {})
        while isinstance(frame, list):
            frame = frame[0] if frame else {}
        number = frame.get("frame.number", 0) if isinstance(frame, dict) else 0
        while isinstance(number, list):
            number = number[0] if number else 0
        return int(number or 0)

    def test_primary_capture_has_ten_dns_responses(self):
        self.assertEqual(self.result["dns_messages"]["udp_responses"], 6)
        self.assertEqual(self.result["dns_messages"]["tcp_responses"], 4)
        self.assertEqual(sum(self.result["dns_messages"][key]
                             for key in ("udp_responses", "tcp_responses")), 10)

    def test_udp_query_is_paired_with_response_and_latency(self):
        exchanges = self.result["dns_exchanges"]["udp"]
        pair = next(x for x in exchanges if x["request_frame"] == 1)
        self.assertEqual(pair["response_frame"], 2)
        self.assertEqual(pair["response_ms"], 136.952)

    def test_truncated_root_replies_and_tcp_fallbacks_are_detected(self):
        self.assertEqual(self.result["dns_truncated_udp_response_frames"], [32, 44])
        candidates = self.result["udp_to_tcp_fallback_candidates"]
        self.assertEqual(
            [(x["udp_truncated_response_frame"], x["tcp_query_frame"]) for x in candidates],
            [(32, 36), (44, 48)],
        )

    def test_nested_question_and_resource_records_are_extracted(self):
        frame2 = next(x for x in self.result["frames"] if x["frame"] == 2)
        detail = frame2["dns_detail"]
        self.assertEqual(detail["questions"][0]["name"], "tuoitre.vn")
        self.assertEqual(detail["questions"][0]["type"], "1")
        self.assertEqual(detail["counts"], {"queries": "1", "answers": "3", "auth_rr": "0", "additional": "0"})
        answer = detail["records"]["Answers"]
        self.assertEqual(len(answer), 3)
        self.assertEqual({rr["dns.a"] for rr in answer.values()},
                         {"14.225.199.147", "123.30.151.125", "14.225.10.24"})
        frame49 = next(x for x in self.result["frames"] if x["frame"] == 49)
        self.assertEqual(frame49["dns_detail"]["counts"]["additional"], "16")
        self.assertEqual(len(frame49["dns_detail"]["records"]["Additional records"]), 16)

    def test_full_capture_response_frames_match_direct_tshark_filter(self):
        proc = subprocess.run(
            [self.tshark, "-n", "-r", str(self.capture), "-Y", "dns.flags.response == 1",
             "-T", "fields", "-e", "frame.number"],
            check=True, capture_output=True, text=True, encoding="utf-8", errors="replace")
        direct_frames = sorted(int(line) for line in proc.stdout.splitlines() if line.strip())
        observed = analyze(self.all_packets)["observed"]
        analyzed_frames = sorted(row["frame"] for row in observed["frames"]
                                 if row["dns"] and row["dns_detail"]["response"])
        self.assertEqual(len(self.all_packets), 54,
                         "primary verified DNS capture should contain 54 packets")
        self.assertEqual(analyzed_frames, direct_frames)
        self.assertEqual(len(direct_frames), 10)

    def test_primary_verified_session_has_both_fallback_exchanges(self):
        self.assertEqual(self.result["dns_truncated_udp_response_frames"], [32, 44])
        self.assertEqual([(x["udp_truncated_response_frame"], x["tcp_query_frame"])
                          for x in self.result["udp_to_tcp_fallback_candidates"]],
                         [(32, 36), (44, 48)])


class DnsTimestampTests(unittest.TestCase):
    def packet(self, number, timestamp, *, response):
        dns = {
            "dns.id": "0x1234",
            "dns.flags_tree": {"dns.flags.response": "1" if response else "0",
                                "dns.flags.truncated": "0"},
            "dns.count.queries": "1", "dns.count.answers": "0",
            "dns.count.auth_rr": "0", "dns.count.add_rr": "0",
            "Queries": {"example.test: type A, class IN": {
                "dns.qry.name": "example.test", "dns.qry.type": "1", "dns.qry.class": "0x0001"}},
        }
        layers = {
            "frame": {"frame.number": str(number), "frame.time_epoch": timestamp, "frame.len": "60"},
            "ip": {"ip.src": "192.0.2.10" if not response else "192.0.2.53",
                   "ip.dst": "192.0.2.53" if not response else "192.0.2.10", "ip.hdr_len": "20"},
            "udp": {"udp.srcport": "53000" if not response else "53",
                    "udp.dstport": "53" if not response else "53000", "udp.hdr_len": "8"},
            "dns": dns,
        }
        return {"_source": {"layers": layers}}

    def test_iso8601_epoch_values_pair_with_elapsed_time(self):
        packets = [self.packet(1, "2026-12-02T10:00:00.000000Z", response=False),
                   self.packet(2, "2026-12-02T10:00:00.025000Z", response=True)]
        result = analyze(packets)["observed"]["dns_exchanges"]["udp"][0]
        self.assertAlmostEqual(result["response_ms"], 25.0)

    def test_numeric_epoch_values_remain_supported(self):
        packets = [self.packet(1, 1000.0, response=False), self.packet(2, 1000.125, response=True)]
        result = analyze(packets)["observed"]["dns_exchanges"]["udp"][0]
        self.assertAlmostEqual(result["response_ms"], 125.0)


if __name__ == "__main__":
    unittest.main()
