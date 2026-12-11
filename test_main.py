import copy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import main


class StatelessUpdateTests(unittest.TestCase):
    def setUp(self):
        self.outbound = {"tag": "out-auto-test", "protocol": "vless",
                         "settings": {"vnext": [{"address": "example.com", "port": 443}]}}
        self.profile = {"config": {"outbounds": [self.outbound]}}

    def test_identical_outbounds_are_published_every_time(self):
        with tempfile.TemporaryDirectory() as directory:
            api = unittest.mock.Mock()
            candidates = {"outbounds": {"test": {"outbound": self.outbound,
                          "latency_ms": 10, "download_mbps": 5}}}
            with patch.object(main, "DRY_RUN", False), patch.object(main.config, "backup_dir", Path(directory)):
                for run in ("first", "second"):
                    main.publish_candidates(copy.deepcopy(candidates), api, self.profile, run)
            self.assertEqual(api.update_outbounds.call_count, 2)
            self.assertEqual(len(list(Path(directory).glob("*.json"))), 2)

    def test_each_run_checks_all_discovered_candidates(self):
        source = main.subscription_hash(main.config.urls[0])
        discovered = {main.outbound_hash(self.outbound): (self.outbound, [source])}
        with patch.object(main, "require_xray"), patch.object(main, "configure_xray_concurrency"), \
                patch.object(main, "RemnawaveAPI") as api, \
                patch.object(main, "download_opener"), patch.object(main.config, "geoip_country_codes", []), \
                patch.object(main, "refresh_subscriptions", return_value=(discovered, set())), \
                patch.object(main, "probe_candidates", return_value=[(self.outbound, [source], SimpleNamespace(latency_ms=10))]) as probes, \
                patch.object(main, "refresh_speed") as speed, \
                patch.object(main, "publish_candidates", return_value=([], [])) as publish:
            api.return_value.get_profile.return_value = self.profile
            main.run_routines()
            main.run_routines()
            self.assertEqual(probes.call_count, 2)
            self.assertEqual(speed.call_count, 2)
            self.assertEqual(publish.call_count, 2)
            self.assertIsNot(publish.call_args_list[0].args[0], publish.call_args_list[1].args[0])

    def test_dry_run_does_not_publish_or_backup(self):
        api = unittest.mock.Mock()
        candidates = {"outbounds": {"test": {"outbound": self.outbound, "latency_ms": 10}}}
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(main, "DRY_RUN", True), patch.object(main.config, "backup_dir", Path(directory)):
                main.publish_candidates(candidates, api, self.profile, "dry")
            api.update_outbounds.assert_not_called()
            self.assertEqual(list(Path(directory).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
