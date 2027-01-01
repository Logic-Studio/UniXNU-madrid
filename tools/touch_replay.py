# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2027, JohnsonGee

"""Replay normalized Type B touch frames and compare Madrid panel transforms offline."""
import argparse
import json
from math import hypot
from pathlib import Path


# Input grid, native panel pixels and the rotations accepted by madrid_touch().
PANELS = {
    "front": ((1208, 2624), (1208, 2624), (0,)),
    "rear": ((976, 596), (596, 976), (90, 270)),
}
SLOTS = 10
TOLERANCE_PX = 12


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fields(obj, required, optional=()):
    require(isinstance(obj, dict) and set(required) <= obj.keys() <= set(required) | set(optional),
            f"expected fields {required}, optional {optional}")


def integer(value, low, high, name):
    require(type(value) is int and low <= value <= high, f"invalid {name}")
    return value


def unique_keys(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, f"duplicate field {name}")
        result[name] = value
    return result


class Screen:
    """Each input device has its own sequence, active slots and calibration pairs."""

    def __init__(self, name, meta):
        self.grid, self.size, self.rotations = PANELS[name]
        fields(meta, ("source", "orientation", "x", "y"))
        self.source = meta["source"]
        require(self.source in ("controller", "android", "pixels", "unknown"), "invalid source")
        self.orientation = meta["orientation"]
        require(self.orientation is None or
                (type(self.orientation) is int and self.orientation in (0, 90, 180, 270)),
                "invalid display orientation")
        self.axes = {}
        for axis in ("x", "y"):
            bounds = meta[axis]
            require(isinstance(bounds, list) and len(bounds) == 2, f"invalid {axis} range")
            low, high = bounds
            require(type(low) is int and type(high) is int and low < high, f"invalid {axis} range")
            self.axes[axis] = (low, high)
        self.seq = -1
        self.active = {}
        self.pairs = []

    def update(self, change):
        fields(change, ("slot",), ("id", "x", "y"))
        slot = integer(change["slot"], 0, SLOTS - 1, "slot")
        require(len(change) > 1, "empty slot update")
        if "id" in change:
            integer(change["id"], -1, 0x7fffffff, "tracking ID")
        for axis, bounds in self.axes.items():
            if axis in change:
                integer(change[axis], *bounds, axis)
        if change.get("id") == -1:
            require(len(change) == 2, "coordinates on release")
            if self.active is not None:
                self.active.pop(slot, None)
            return
        if self.active is None:
            return
        previous = self.active.get(slot, {})
        if "id" in change and change["id"] != previous.get("id"):
            previous = {}  # A new contact must supply both axes, even on slot reuse.
        contact = previous | change
        require("id" in contact, "update on inactive slot")
        self.active[slot] = contact

    def frame(self, frame):
        fields(frame, ("screen", "seq"), ("updates", "snapshot", "dropped", "target"))
        seq = frame["seq"]
        require(type(seq) is int and seq > self.seq, "invalid frame sequence")
        require(len(frame.keys() & {"updates", "snapshot", "dropped"}) == 1,
                "expected updates, snapshot or dropped")
        if "dropped" in frame:
            require(frame["dropped"] is True and "target" not in frame, "invalid dropped frame")
        if seq != self.seq + 1 or "dropped" in frame:
            self.active = None
            self.pairs.clear()
        self.seq = seq
        changes = frame.get("updates", frame.get("snapshot", []))
        require(isinstance(changes, list), "expected slot list")
        if "snapshot" in frame:
            self.active = {}
        for change in changes:
            self.update(change)
        if "snapshot" in frame:
            require(len(changes) == SLOTS and len({c["slot"] for c in changes}) == SLOTS,
                    "snapshot must include all ten slots")
        if self.active is not None:
            ids = [c["id"] for c in self.active.values()]
            require(len(ids) == len(set(ids)), "duplicate active tracking ID")
            require(all("x" in c and "y" in c for c in self.active.values()), "incomplete contact")
        if "target" in frame:
            target = frame["target"]
            fields(target, ("slot", "id", "x", "y"))
            slot = integer(target["slot"], 0, SLOTS - 1, "target slot")
            tracking = integer(target["id"], 0, 0x7fffffff, "target ID")
            for axis, count in zip(("x", "y"), self.size):
                integer(target[axis], 0, count - 1, f"target {axis}")
            if self.active is not None:
                contact = self.active.get(slot)
                require(contact and contact["id"] == tracking, "target does not match active contact")
                self.pairs.append((seq, contact, target))
        if self.active is not None:
            return [self.active[slot] for slot in sorted(self.active)]
        return None

    def candidate(self, rotation):
        points = []
        for seq, contact, target in self.pairs:
            # MadridTouch.c uses integer cell counts, including both axis endpoints.
            x, y = ((contact[axis] - low) * count // (high - low + 1)
                    for (axis, (low, high)), count in zip(self.axes.items(), self.grid))
            if rotation == 90:
                x, y = self.size[0] - 1 - y, x
            elif rotation == 270:
                x, y = y, self.size[1] - 1 - x
            error = hypot(x - target["x"], y - target["y"])
            points.append(dict(seq=seq, slot=contact["slot"], id=contact["id"],
                               pixel=[x, y], target=[target["x"], target["y"]], error_px=error))
        return dict(rotation=rotation, valid_points=len(points), points=points,
                    max_error_px=max(p["error_px"] for p in points))

    def report(self):
        result = dict(source=self.source, status="undetermined", rotation=None, candidates=[])
        if self.active is None:
            return dict(result, reason="lost_state")
        if self.source != "controller":
            return dict(result, reason="unverified_controller_coordinates")
        if self.orientation != 0:
            return dict(result, reason="native_orientation_required")
        width, height = (high - low + 1 for low, high in self.axes.values())
        # Goodix reports the two extents as 16-bit counts. A swapped or
        # differently proportioned grid needs independent axis calibration.
        if max(width, height) > 0xffff or width * self.grid[1] != height * self.grid[0]:
            return dict(result, reason="incompatible_axes")
        if not self.pairs:
            return dict(result, reason="no_targets")
        candidates = [self.candidate(angle) for angle in self.rotations]
        result["candidates"] = candidates
        best = min(candidates, key=lambda c: c["max_error_px"])
        if best["max_error_px"] > TOLERANCE_PX:
            return dict(result, reason="no_match")
        if len(candidates) == 2:
            gap = abs(candidates[0]["max_error_px"] - candidates[1]["max_error_px"])
            if gap <= TOLERANCE_PX:
                return dict(result, reason="ambiguous")
        # A stationary contact can fit several nearby targets within tolerance.
        xs, ys = zip(*((t["x"], t["y"]) for _, _, t in self.pairs))
        if max(max(xs) - min(xs), max(ys) - min(ys)) <= 2 * TOLERANCE_PX:
            return dict(result, reason="insufficient_targets")
        return dict(result, status="matched", rotation=best["rotation"], reason="within_tolerance")


def replay(data, *, include_frames=False):
    fields(data, ("screens", "frames"))
    screens = data["screens"]
    require(isinstance(screens, dict) and screens and screens.keys() <= PANELS.keys(), "invalid screens")
    states = {name: Screen(name, meta) for name, meta in screens.items()}
    require(isinstance(data["frames"], list) and data["frames"], "expected frames")
    frames = []
    for index, frame in enumerate(data["frames"]):
        try:
            require(isinstance(frame, dict) and isinstance(frame.get("screen"), str)
                    and frame["screen"] in states, "undeclared screen")
            name = frame["screen"]
            contacts = states[name].frame(frame)
            if include_frames:
                frames.append(dict(screen=name, seq=frame["seq"], contacts=contacts))
        except ValueError as error:
            raise ValueError(f"frame {index}: {error}") from error
    result = dict(screens={name: state.report() for name, state in states.items()})
    if include_frames:
        result["frames"] = frames
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="normalized JSON with screen metadata and frames")
    parser.add_argument("--frames", action="store_true", help="include active contacts after each frame")
    args = parser.parse_args()
    try:
        data = json.loads(args.input.read_text("utf8"), object_pairs_hook=unique_keys)
        result = replay(data, include_frames=args.frames)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
