import unittest

from mango.evaluation import cve_applicability as A

CPE = "cpe:2.3:o:tenda:ac15_firmware:15.03.05.19:*:*:*:*:*:*:*"


def cve(criteria=CPE):
    return {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": criteria}]}]}]}


class TestCveApplicability(unittest.TestCase):
    def setUp(self):
        self.context = {"vendor": "tenda", "products": ["ac15", "ac15_firmware"],
                        "version": "15.03.05.19"}

    def test_exact_version_matches(self):
        self.assertEqual(A.evaluate(cve(), self.context)[0], A.MATCHED)

    def test_wrong_version_is_out_of_range(self):
        context = dict(self.context, version="15.03.05.20")
        self.assertEqual(A.evaluate(cve(), context)[0], A.OUT_OF_RANGE)

    def test_wrong_vendor_is_product_mismatch(self):
        context = dict(self.context, vendor="dlink", products=["dir"])
        self.assertEqual(A.evaluate(cve(), context)[0], A.PRODUCT_MISMATCH)

    def test_no_cpe_is_not_covered(self):
        self.assertEqual(A.evaluate({}, self.context)[0], A.NOT_COVERED)


if __name__ == "__main__":
    unittest.main()
