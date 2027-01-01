# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2027, JohnsonGee

"""Synthetic Madrid touch tests. Only Python's standard library is required."""
import json
from math import sqrt
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / "tools/touch_replay.py"
if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent))
from tools.touch_replay import replay


def sample(degrees=90):
    return json.loads((HERE / f"fixtures/touch-{degrees}.json").read_text("utf8"))


def rear(frames):
    return replay(dict(screens=sample(270)["screens"], frames=frames))["screens"]["rear"]


class TouchReplay(unittest.TestCase):
    def test_five_points(self):
        for angle in (90, 270):
            with self.subTest(angle=angle):
                screens = replay(sample(angle))["screens"]
                panel = screens["rear"]
                self.assertEqual((panel["status"], panel["rotation"]), ("matched", angle))
                candidates = {c["rotation"]: c for c in panel["candidates"]}
                self.assertEqual(set(candidates), {90, 270})
                good, bad = candidates[angle], candidates[360 - angle]
                self.assertEqual((good["valid_points"], bad["valid_points"]), (5, 5))
                self.assertEqual(good["max_error_px"], 0)
                self.assertEqual([p["pixel"] for p in good["points"]],
                                 [[39, 59], [556, 59], [39, 916], [556, 916], [298, 488]])
                self.assertEqual([p["error_px"] for p in bad["points"]],
                                 [sqrt(517**2 + 857**2)] * 4 + [sqrt(2)])
                self.assertEqual(bad["max_error_px"], bad["points"][0]["error_px"])

    def test_front_scale_and_interleaved_contact_history(self):
        result = replay(sample(), include_frames=True)
        front = result["screens"]["front"]
        self.assertEqual(front["rotation"], 0)
        candidate, = front["candidates"]
        self.assertEqual((candidate["valid_points"], candidate["max_error_px"]), (5, 0))
        frames = result["frames"]
        self.assertEqual(frames[0]["contacts"], [dict(slot=0, id=0, x=192, y=321)])
        self.assertEqual(frames[1]["contacts"], [dict(slot=0, id=0, x=59, y=556)])
        self.assertEqual(frames[2]["contacts"], [dict(slot=0, id=0, x=2223, y=321)])
        self.assertEqual(frames[3]["contacts"], [])
        self.assertEqual(frames[4]["contacts"], [dict(slot=0, id=1, x=59, y=39)])
        self.assertEqual([f["contacts"] for f in frames[-2:]], [[], []])

    def test_offset_axes_and_inclusive_endpoints(self):
        data = sample(270)
        data["screens"]["rear"].update(x=[10, 2937], y=[20, 1807])
        data["frames"] = [
            dict(screen="rear", seq=0, updates=[dict(slot=0, id=0, x=10, y=20)],
                 target=dict(slot=0, id=0, x=0, y=975)),
            dict(screen="rear", seq=1, updates=[dict(slot=0, x=2937, y=1807)],
                 target=dict(slot=0, id=0, x=595, y=0)),
            dict(screen="rear", seq=2, updates=[dict(slot=0, x=15, y=28)],
                 target=dict(slot=0, id=0, x=2, y=974)),
        ]
        panel = replay(data)["screens"]["rear"]
        self.assertEqual(panel["rotation"], 270)
        self.assertEqual(panel["candidates"][1]["max_error_px"], 0)

    def test_ten_fingers_per_screen(self):
        data = sample()
        contacts = [dict(slot=i, id=100-i, x=i, y=20+i) for i in range(10)]
        data["frames"] = [
            dict(screen=name, seq=0, updates=contacts[::-1]) for name in ("front", "rear")
        ] + [
            dict(screen="front", seq=1, updates=[dict(slot=1, id=-1), dict(slot=7, x=55)]),
            dict(screen="rear", seq=1, updates=[dict(slot=7, id=93, y=77)]),
            dict(screen="front", seq=2, updates=[dict(slot=7, id=17, x=23, y=42)]),
            dict(screen="rear", seq=2, updates=[dict(slot=i, id=-1) for i in range(10)]),
        ]
        frames = [f["contacts"] for f in replay(data, include_frames=True)["frames"]]
        self.assertEqual(frames[:2], [contacts, contacts])
        self.assertEqual(frames[2], contacts[:1] + contacts[2:7] + [dict(slot=7, id=93, x=55, y=27)]
                         + contacts[8:])
        self.assertEqual(frames[3][7], dict(slot=7, id=93, x=7, y=77))
        self.assertEqual(frames[4][6], dict(slot=7, id=17, x=23, y=42))
        self.assertEqual(frames[5], [])

    def test_loss_invalidates_only_affected_screen(self):
        for loss in (dict(seq=10, dropped=True), dict(seq=11, updates=[])):
            data = sample()
            data["frames"].extend([dict(screen="rear", **loss),
                                   dict(screen="rear", seq=loss["seq"]+1,
                                        updates=[dict(slot=0, id=5, x=59, y=556)])])
            result = replay(data, include_frames=True)
            self.assertEqual(result["screens"]["front"]["rotation"], 0)
            panel = result["screens"]["rear"]
            self.assertEqual((panel["rotation"], panel["reason"], panel["candidates"]),
                             (None, "lost_state", []))
            self.assertEqual([f["contacts"] for f in result["frames"][-2:]], [None, None])

    def test_complete_snapshot_starts_new_calibration(self):
        before = sample()["frames"]
        after = sample(270)["frames"]
        snapshot = [dict(slot=i, id=-1) for i in range(10)]
        snapshot[7], = after[0].pop("updates")
        after[0]["snapshot"] = snapshot
        for frame in after:
            frame["seq"] += 12
        lost = [dict(screen="rear", seq=10, dropped=True),
                dict(screen="rear", seq=11, updates=[dict(slot=7, x=5)],
                     target=dict(slot=7, id=10, x=39, y=59))]
        data = dict(screens=sample()["screens"], frames=before + lost + after)
        panel = replay(data)["screens"]["rear"]
        self.assertEqual(panel["rotation"], 270)
        self.assertEqual(panel["candidates"][1]["valid_points"], 5)
        snapshot[9] = snapshot[0]
        with self.assertRaisesRegex(ValueError, "ten slots"):
            replay(data)
        snapshot.pop()
        with self.assertRaisesRegex(ValueError, "ten slots"):
            replay(data)

    def test_bounds_and_identity(self):
        invalid = [dict(slot=-1), dict(slot=10), dict(id=-2), dict(id=True), dict(x=-1),
                   dict(x=976), dict(y=596), dict(x=0.0), dict(slot=False)]
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(ValueError):
                data = sample(270)
                data["frames"][0]["updates"][0].update(change)
                replay(data)
        for change in (dict(id=11), dict(slot=1), dict(x=596), dict(y=976), dict(y=False)):
            with self.subTest(target=change), self.assertRaises(ValueError):
                data = sample(270)
                data["frames"][0]["target"].update(change)
                replay(data)

    def test_invalid_transitions(self):
        start = sample(270)["frames"][0]
        for change in (dict(slot=1, x=8), dict(slot=7, id=11, y=1),
                       dict(slot=1, id=10, x=5, y=8), dict(slot=7, id=-1, x=5)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                rear([start, dict(screen="rear", seq=1, updates=[change])])
        with self.assertRaisesRegex(ValueError, "sequence"):
            rear([start, start])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            rear([start, dict(screen="rear", seq=1, updates=[dict(slot=7, id=-1)]),
                  dict(screen="rear", seq=2, updates=[dict(slot=7, id=10, x=0)])])

    def test_unverified_geometry_is_replay_only(self):
        for metadata in (dict(source="android"), dict(source="pixels"), dict(source="unknown"),
                         dict(orientation=None), dict(orientation=90), dict(x=[0, 976]),
                         dict(x=[0, 97599], y=[0, 59599])):
            with self.subTest(metadata=metadata):
                data = sample(270)
                data["screens"]["rear"].update(metadata)
                result = replay(data, include_frames=True)
                panel = result["screens"]["rear"]
                self.assertEqual((panel["status"], panel["rotation"], panel["candidates"]),
                                 ("undetermined", None, []))
                self.assertEqual(result["frames"][1]["contacts"][0]["x"], 916)

    def test_center_near_tie_and_stationary_contact(self):
        center = dict(slot=1, id=0, x=298, y=488)
        frame = dict(screen="rear", seq=0, updates=[dict(slot=1, id=0, x=488, y=297)], target=center)
        self.assertEqual(rear([frame])["reason"], "ambiguous")
        other = dict(screen="rear", seq=1, updates=[dict(slot=1, x=490)], target=dict(center, y=490))
        self.assertEqual(rear([frame, other])["reason"], "ambiguous")
        first = sample(270)["frames"][0]
        close = dict(screen="rear", seq=1, updates=[], target=dict(first["target"], x=40))
        self.assertEqual(rear([first, close])["reason"], "insufficient_targets")

    def test_maximum_error_controls_choice(self):
        frames = sample(270)["frames"]
        point = frames[0]["target"]
        point.update(x=42, y=63)
        report = rear(frames)
        self.assertEqual(report["rotation"], 270)
        self.assertEqual(report["candidates"][1]["max_error_px"], 5)
        point.update(x=51, y=59)
        self.assertEqual(rear(frames)["rotation"], 270)
        point["x"] += 1
        report = rear(frames)
        self.assertEqual((report["rotation"], report["reason"]), (None, "no_match"))

    def test_cli_is_deterministic_and_rejects_bad_input(self):
        command = [sys.executable, "-S", TOOL, "--frames", HERE / "fixtures/touch-90.json"]
        first = subprocess.check_output(command)
        self.assertEqual(first, subprocess.check_output(command))
        self.assertEqual(json.loads(first), replay(sample(), include_frames=True))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            duplicate = json.dumps(sample()).replace('"seq": 0', '"seq": 9, "seq": 0', 1)
            for raw in (duplicate, 'null', '{'):
                path.write_text(raw, encoding="utf8")
                result = subprocess.run([sys.executable, TOOL, path], capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
