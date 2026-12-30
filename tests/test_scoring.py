import unittest

from analyzer.scoring import (
    calculate_risk_score,
    score_breakdown
)


class TestRiskScoring(unittest.TestCase):

    def test_low_risk(self):
        result = calculate_risk_score(
            [], [], [], [], []
        )

        self.assertEqual(result, (0, "LOW"))

    def test_medium_risk(self):
        result = calculate_risk_score(
            ["dringend", "bestätigen sie"],
            [],
            ["Simulated suspicious URL: https://test.invalid"],
            [],
            []
        )

        self.assertEqual(result, (33, "MEDIUM"))

    def test_fake_dhl_high_risk(self):
        result = calculate_risk_score(
            ["dringend", "bestätigen sie"],
            ["Possible dhl impersonation"],
            ["Simulated suspicious URL: https://delivery.example.invalid"],
            [],
            []
        )

        self.assertEqual(result, (73, "HIGH"))

    def test_fake_sparkasse_high_risk(self):
        result = calculate_risk_score(
            [
                "dringend",
                "konto wurde gesperrt",
                "bestätigen sie"
            ],
            ["Possible sparkasse impersonation"],
            ["Simulated suspicious URL: https://bank.example.invalid"],
            [],
            [
                "SPF authentication failed",
                "DKIM authentication failed",
                "DMARC authentication failed"
            ]
        )

        self.assertEqual(result, (100, "HIGH"))

    def test_correlation_bonus(self):
        result = calculate_risk_score(
            [],
            ["Possible dhl impersonation"],
            ["Suspicious URL: https://test.invalid"],
            [],
            []
        )

        self.assertEqual(result, (50, "MEDIUM"))

    def test_duplicate_keywords(self):
        result = calculate_risk_score(
            ["dringend", "dringend", "DRINGEND"],
            [],
            [],
            [],
            []
        )

        self.assertEqual(result, (8, "LOW"))

    def test_duplicate_urls(self):
        result = calculate_risk_score(
            [],
            [],
            [
                "Insecure HTTP URL: http://test.invalid",
                "Simulated suspicious URL: http://test.invalid",
                "Long URL: http://test.invalid"
            ],
            [],
            []
        )

        self.assertEqual(result, (10, "LOW"))

    def test_duplicate_authentication_failures(self):
        result = calculate_risk_score(
            [],
            [],
            [],
            [],
            ["SPF authentication failed"] * 5
        )

        self.assertEqual(result, (15, "LOW"))

    def test_duplicate_brand_warnings(self):
        result = calculate_risk_score(
            [],
            ["Possible dhl impersonation"] * 5,
            [],
            [],
            []
        )

        self.assertEqual(result, (25, "LOW"))

    def test_duplicate_attachment_warnings(self):
        result = calculate_risk_score(
            [],
            [],
            [],
            ["Suspicious attachment: test.exe"] * 5,
            []
        )

        self.assertEqual(result, (20, "LOW"))

    def test_keyword_cap(self):
        result = calculate_risk_score(
            [
                "dringend",
                "konto wurde gesperrt",
                "bestätigen sie",
                "sofort",
                "letzte warnung"
            ],
            [],
            [],
            [],
            []
        )

        self.assertEqual(result, (40, "MEDIUM"))

    def test_url_cap(self):
        result = calculate_risk_score(
            [],
            [],
            [
                f"Suspicious URL: https://test{i}.invalid"
                for i in range(10)
            ],
            [],
            []
        )

        self.assertEqual(result, (30, "MEDIUM"))

    def test_maximum_score(self):
        result = calculate_risk_score(
            [
                "dringend",
                "konto wurde gesperrt",
                "bestätigen sie"
            ],
            ["Brand impersonation"],
            [
                f"Suspicious URL: https://test{i}.invalid"
                for i in range(10)
            ],
            ["Suspicious attachment: test.exe"],
            [
                "SPF authentication failed",
                "DKIM authentication failed",
                "DMARC authentication failed"
            ]
        )

        self.assertEqual(result, (100, "HIGH"))

    def test_medium_risk_boundary(self):
        below = calculate_risk_score(
            ["dringend", "bestätigen sie"],
            [], [], [], []
        )

        boundary = calculate_risk_score(
            ["sofort"],
            [],
            [],
            ["Suspicious attachment: test.exe"],
            []
        )

        self.assertEqual(below, (23, "LOW"))
        self.assertEqual(boundary, (30, "MEDIUM"))

    def test_high_risk_boundary(self):
        below = calculate_risk_score(
            ["dringend"],
            ["Possible dhl impersonation"],
            ["Suspicious URL: https://test.invalid"],
            [],
            []
        )

        boundary = calculate_risk_score(
            ["sofort"],
            ["Possible dhl impersonation"],
            ["Suspicious URL: https://test.invalid"],
            [],
            []
        )

        self.assertEqual(below, (58, "MEDIUM"))
        self.assertEqual(boundary, (60, "HIGH"))

    def test_score_breakdown(self):
        parts = score_breakdown(
            ["dringend", "bestätigen sie"],
            ["Possible dhl impersonation"],
            ["Suspicious URL: https://test.invalid"],
            [],
            []
        )

        self.assertIn(
            ("German phishing keywords", 23),
            parts
        )

        self.assertIn(
            ("Brand impersonation", 25),
            parts
        )

        self.assertIn(
            ("Suspicious URLs", 10),
            parts
        )

        self.assertIn(
            ("Brand impersonation + suspicious URL", 15),
            parts
        )

        self.assertEqual(
            sum(points for _, points in parts),
            73
        )


if __name__ == "__main__":
    unittest.main()