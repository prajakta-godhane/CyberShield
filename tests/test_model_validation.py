import unittest

from app.api import wilson_interval


class WilsonIntervalTests(unittest.TestCase):
    def test_no_samples_has_no_interval(self):
        self.assertIsNone(wilson_interval(0, 0))

    def test_zero_errors_still_reports_uncertainty(self):
        lower, upper = wilson_interval(0, 100)
        self.assertEqual(lower, 0.0)
        self.assertGreater(upper, 0.0)

    def test_all_successes_interval_is_bounded(self):
        lower, upper = wilson_interval(25, 25)
        self.assertGreater(lower, 0.0)
        self.assertEqual(upper, 1.0)


if __name__ == "__main__":
    unittest.main()
