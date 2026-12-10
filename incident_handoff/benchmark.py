"""Deterministic comparison on captured-record replay with deliberate controls."""

import hashlib
import json
from itertools import permutations
from pathlib import Path
import tempfile

from .evidence import Identity, Request, correlate


def benchmark(target, before, after):
    request = Request(Identity(target, before["boot"], "original"), before["event"], before["code"])

    with tempfile.TemporaryDirectory(prefix="incident-handoff-bench-") as scratch:
        directory = Path(scratch)
        text = before["contents"].decode("utf-8")
        first, second = text.splitlines()
        def manifest(name, metadata, contents, **identity):
            log = directory / f"{name}.log"
            log.write_bytes(contents)
            path = directory / f"{name}.json"
            path.write_text(json.dumps({
                "version": 1, "target": target, "session": metadata["boot"],
                "instance": "original", "release": metadata["release"],
                "anchor": metadata["anchor"], "origin": "Controlled benchmark derivative",
                "kind": "sample", "log": log.name,
                "sha256": hashlib.sha256(contents).hexdigest(), **identity,
            }), encoding="utf-8")
            return path

        original = manifest("original", before, before["contents"])
        replacement = manifest("replacement", after, after["contents"], instance="replacement")
        wrong_boot = manifest("wrong-boot", before, before["contents"], session=after["boot"])
        wrong_instance = manifest("wrong-instance", before, before["contents"], instance="replacement")
        wrong_target = manifest("wrong-target", before, before["contents"], target="another-target")
        first_time, _, rest = second.partition(" ")
        seconds, milliseconds = first_time.split(".")
        next_ms = int(milliseconds) + 1
        moved_time = f"{int(seconds) + next_ms // 1000}.{next_ms % 1000:03}"
        second_copy = f"{first}\n{moved_time} {rest}\n"
        ambiguous = manifest("ambiguous", before, second_copy.encode())
        corrupt = manifest("broken", before, (text + "incomplete row\n").encode())
        cases = (
            ("Original plus three same-message identity decoys", (original, wrong_boot, wrong_instance, wrong_target), "present"),
            ("Same-message decoys only", (wrong_boot, wrong_instance, wrong_target), "missing"),
            ("Distinct matching records", (original, ambiguous, wrong_boot), "unresolved"),
            ("Malformed capture beside valid evidence", (original, corrupt, wrong_target), "unresolved"),
            ("Replacement with no incident event", (replacement,), "missing"),
        )
        totals = []
        for label, candidates, expected in cases:
            total = exact_correct = handoff_correct = 0
            for ordered in permutations(candidates):
                total += 1
                result = correlate(request, ordered)
                expected_source = "original.log" if expected == "present" else None
                chosen = result["record"]["source"] if result["record"] else None
                handoff_correct += result["status"] == expected and chosen == expected_source
                # Baseline returns the first file containing the requested event text.
                baseline = None
                for path in ordered:
                    candidate_log = path.with_suffix(".log")
                    if request.event in candidate_log.read_text(encoding="utf-8"):
                        baseline = candidate_log.name
                        break
                exact_correct += expected != "unresolved" and baseline == expected_source
            totals.append({
                "case": label, "expected": expected, "trials": total,
                "first_text_match_correct": exact_correct, "handoff_correct": handoff_correct,
            })
    return {
        "provenance": "Controlled permutations of normalized QNX capture records and derived controls",
        "benchmark_scope": "Decision accuracy on this fixture only",
        "cases": totals,
        "trials": sum(row["trials"] for row in totals),
        "first_text_match_correct": sum(row["first_text_match_correct"] for row in totals),
        "handoff_correct": sum(row["handoff_correct"] for row in totals),
    }
