import unittest

from analyzer.scoring import calculate_risk_score


class TestRiskScoring(unittest.TestCase):

    def test_low_risk(self):
        score, risk_level = calculate_risk_score(
            [],
            [],
            [],
            [],
            []
        )

        self.assertEqual(score, 0)
        self.assertEqual(risk_level, "LOW")

    def test_medium_risk(self):
        score, risk_level = calculate_risk_score(
            ["dringend", "bestätigen sie"],
            ["Possible dhl impersonation"],
            ["Simulated suspicious URL"],
            [],
            []
        )

        self.assertEqual(score, 58)
        self.assertEqual(risk_level, "MEDIUM")

    def test_high_risk(self):
        score, risk_level = calculate_risk_score(
            ["dringend", "konto wurde gesperrt", "bestätigen sie"],
            ["Possible sparkasse impersonation"],
            ["Simulated suspicious URL"],
            [],
            [
                "SPF authentication failed",
                "DKIM authentication failed",
                "DMARC authentication failed"
            ]
        )

        self.assertEqual(score, 100)
        self.assertEqual(risk_level, "HIGH")

    def test_maximum_score(self):
        score, risk_level = calculate_risk_score(
            ["dringend"] * 20,
            ["Brand impersonation"] * 10,
            ["Suspicious URL"] * 10,
            ["Suspicious attachment"] * 10,
            [
                "SPF authentication failed",
                "DKIM authentication failed",
                "DMARC authentication failed"
            ]
        )

        self.assertEqual(score, 100)
        self.assertEqual(risk_level, "HIGH")


if __name__ == "__main__":
    unittest.main()