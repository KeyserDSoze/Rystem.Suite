"""Contract for the disposable serde_with manifest-only experiment."""
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from probe_serde_with_chrono import remove_weak_edges

MANIFEST = '''[package]
name = "serde_with"
version = "3.25.0"

[features]
default = ["std", "macros"]
chrono_0_4 = ["dep:chrono_0_4"]
std = [
    "alloc",
    "chrono_0_4?/clock",
    "chrono_0_4?/std",
    "serde_core/std",
]

[dependencies.chrono_0_4]
package = "chrono"
version = "0.4.20"
optional = true
default-features = false
'''


class SerdeWithChronoContract(unittest.TestCase):
    def test_only_two_weak_std_edges_removed(self):
        changed = remove_weak_edges(MANIFEST)
        original = tomllib.loads(MANIFEST)
        original["features"]["std"] = ["alloc", "serde_core/std"]
        self.assertEqual(tomllib.loads(changed), original)
        self.assertIn('chrono_0_4 = ["dep:chrono_0_4"]', changed)
        for bad in (
            MANIFEST.replace("3.25.0", "3.25.1"),
            MANIFEST.replace('    "chrono_0_4?/clock",\n', ""),
            MANIFEST + '\n[features.extra]\n',
            MANIFEST.replace("optional = true", "optional = false"),
            MANIFEST.replace('    "chrono_0_4?/std",\n', '') + '\n# "chrono_0_4?/std",\n',
        ):
            with self.subTest(bad=bad), self.assertRaises((ValueError, tomllib.TOMLDecodeError)):
                remove_weak_edges(bad)


if __name__ == "__main__":
    unittest.main()
