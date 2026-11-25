import queue
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import main


class TickClock:
    def __init__(self, ticks):
        self.now = 0
        self.ticks = ticks
        self.observe = lambda: None

    def wait(self, _seconds):
        self.now += 1
        self.observe()
        return self.now > self.ticks


class MonitorRecoveryTests(unittest.TestCase):
    def test_codex_transport_errors_keep_the_last_value_until_recovery(self):
        clock = TickClock(16)
        worker = main.CodexUsageWorker(clock)
        attempts = []
        frames = []
        clock.observe = lambda: frames.append(worker.current())

        def fetch():
            attempts.append(clock.now)
            if len(attempts) in (2, 3):
                raise RuntimeError("account/rateLimits/read: RPC error -32603")
            return (83, 71) if len(attempts) == 1 else (81, 69)

        worker.client = Mock(process=None)
        worker.client.fetch_remaining_percentages.side_effect = fetch
        with (
            patch.object(main, "codex_desktop_is_running", return_value=True),
            patch.object(main, "_codex_desktop_process", object()),
            patch.object(main.time, "monotonic", side_effect=lambda: clock.now),
            patch.object(main, "CODEX_USAGE_REFRESH_SECONDS", 6),
            patch.object(main, "CODEX_USAGE_RETRY_SECONDS", 2),
            patch.object(main, "logger") as log,
        ):
            worker.run()
        self.assertEqual(attempts, [1, 7, 9, 13])
        self.assertIn(main.CodexUsageSnapshot(True, 83, 71, stale=True, failed=True), frames)
        self.assertEqual(worker.current(), main.CodexUsageSnapshot(True, 81, 69))
        log.warning.assert_called_once()

    def test_codex_retries_immediately_when_desktop_process_changes(self):
        clock = TickClock(4)
        worker = main.CodexUsageWorker(clock)
        first, replacement = object(), object()

        def detect():
            main._codex_desktop_process = first if clock.now < 3 else replacement
            return True

        worker.client = Mock(process=None)
        worker.client.fetch_remaining_percentages.side_effect = [(83, 71), (70, 65)]
        with (
            patch.object(main, "codex_desktop_is_running", side_effect=detect),
            patch.object(main, "_codex_desktop_process", None),
            patch.object(main.time, "monotonic", side_effect=lambda: clock.now),
        ):
            worker.run()
        self.assertEqual(worker.client.fetch_remaining_percentages.call_count, 2)
        self.assertEqual(worker.current(), main.CodexUsageSnapshot(True, 70, 65))

    def test_controller_recheck_keeps_working_traffic_socket(self):
        client = main.MihomoClient(main.Settings(ports="9090,9097"))
        client.port = 9097
        traffic = client.traffic_socket = Mock()
        with patch.object(client, "_request", return_value={"version": "test"}) as request:
            self.assertTrue(client.discover())
        request.assert_called_once_with("/version", timeout=0.8)
        traffic.close.assert_not_called()
        self.assertIs(client.traffic_socket, traffic)

    def test_exit_lookup_uses_configured_http_port_when_mixed_port_is_disabled(self):
        client = main.MihomoClient(main.Settings())
        with patch.object(client, "_request", return_value={"mixed-port": 0, "port": 17899}):
            self.assertEqual(client.http_proxy_port(), 17899)
        with patch.object(client, "_request", return_value={"mixed-port": 0, "socks-port": 7898}):
            with self.assertRaises(RuntimeError):
                client.http_proxy_port()

    def test_ui_updates_quota_without_network_frame_and_retries_paint(self):
        app = SimpleNamespace(
            events=queue.Queue(),
            latest_network=main.Snapshot(name="洛杉矶"),
            codex_usage=Mock(),
            settings=main.Settings(),
            paused=False,
            last_text="",
            last_color="",
            detail=Mock(),
            detail_window=None,
            render_error=None,
            record_status=False,
            root=Mock(),
            consume_updates=Mock(),
            render_overlay=Mock(side_effect=[OSError(6, "window unavailable"), None]),
        )
        app.codex_usage.current.return_value = main.CodexUsageSnapshot(True, 83, 71)
        with patch.object(main, "logger"):
            main.OverlayApp.consume_updates(app)
            main.OverlayApp.consume_updates(app)
        self.assertEqual(app.root.after.call_count, 2)
        self.assertIn("洛杉矶", app.last_text)
        self.assertTrue(app.last_text.endswith("83%   71%"))


if __name__ == "__main__":
    unittest.main()
