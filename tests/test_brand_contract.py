import json
import re
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BRAND = ROOT / "src/clients/packages/ui/brand"
SVG = "{http://www.w3.org/2000/svg}"


class BrandContract(unittest.TestCase):
    def test_approved_names_and_shared_monogram(self):
        manifest = json.loads((BRAND / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["suite"], "R-Suite")
        self.assertEqual(set(manifest["products"]), {"R-Suite", "R-I", "R-E", "R-D", "R-C"})
        self.assertEqual(manifest["products"]["R-I"]["label"], "Identity")
        self.assertEqual(manifest["products"]["R-E"]["label"], "Email Server")
        self.assertEqual(manifest["products"]["R-D"]["label"], "Drive")
        self.assertEqual(manifest["products"]["R-C"]["label"], "Connect")
        self.assertEqual(len({p["asset"] for p in manifest["products"].values()}), 5)
        shapes = []
        for name, product in manifest["products"].items():
            with self.subTest(product=name):
                self.assertRegex(product["accent"], r"^#[0-9a-fA-F]{6}$")
                file = BRAND / product["asset"]
                self.assertEqual(file.parent, BRAND)
                root = ET.parse(file).getroot()
                self.assertEqual(root.tag, SVG + "svg")
                self.assertEqual(root.attrib["viewBox"], "0 0 100 100")
                self.assertIn(name, root.find(SVG + "title").text)
                self.assertEqual(root.find(SVG + "rect").attrib["fill"], product["accent"])
                path = root.find(SVG + "path")
                self.assertEqual(path.attrib["fill"], "#ffffff")
                shapes.append(path.attrib["d"])
                for node in root.iter():
                    self.assertIn(node.tag, {SVG + "svg", SVG + "title", SVG + "rect", SVG + "path"})
                    self.assertFalse(any("href" in key or key.startswith("on") for key in node.attrib))
        self.assertEqual(len(set(shapes)), 1)
        for theme in ("light", "dark"):
            for token in ("background", "foreground", "surface"):
                self.assertTrue(re.fullmatch(r"#[0-9a-fA-F]{6}", manifest["themes"][theme][token]))
