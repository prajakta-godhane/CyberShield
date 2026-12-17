import unittest

from agent.live_feature_pipeline import normalize_argus_interpacket_times


class ArgusTimingUnitTests(unittest.TestCase):
    def test_interpacket_metrics_are_converted_from_microseconds_to_milliseconds(self):
        values = {
            "sinpkt": 98_120.592,
            "dinpkt": 0.0,
            "sjit": 13_676_919.916891,
            "djit": None,
            "tcprtt": 0.082877,
            "synack": 0.082877,
            "ackdat": 0.0,
        }

        normalized = normalize_argus_interpacket_times(values)

        self.assertAlmostEqual(normalized["sinpkt"], 98.120592)
        self.assertEqual(normalized["dinpkt"], 0.0)
        self.assertAlmostEqual(normalized["sjit"], 13_676.919916891)
        self.assertIsNone(normalized["djit"])
        self.assertEqual(normalized["tcprtt"], 0.082877)
        self.assertEqual(normalized["synack"], 0.082877)
        self.assertEqual(normalized["ackdat"], 0.0)


if __name__ == "__main__":
    unittest.main()
