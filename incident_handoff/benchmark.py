"""Deterministic comparison on captured-record replay with deliberate controls."""

import hashlib
import json
from itertools import permutations
from pathlib import Path
import tempfile

from .evidence import Identity, Request, correlate


def scoped_filter(request, paths, expected_buffer):
    """Filter by known identity, PID-qualified buffer and exact event, then abstain on duplicates."""
    matches = {}
    for path in paths:
        capture = json.loads(path.read_text(encoding="utf-8"))
        if Identity.from_dict(capture) != request.identity:
            continue
        log = path.parent / capture["log"]
        for line in log.read_text(encoding="utf-8").splitlines():
            columns = line.split(maxsplit=4)
            if (len(columns) == 5 and (columns[1], columns[2].rstrip("*")) == expected_buffer
                    and columns[3] == str(request.code) and columns[4] == request.event):
                matches.setdefault(tuple(columns), log.name)
    if len(matches) > 1:
        return "unresolved", None
    if matches:
        return "present", next(iter(matches.values()))
    return "missing", None


def benchmark(target, before, after):
    request = Request(Identity(target, before["boot"], "original"), before["event"], before["code"])

    with tempfile.TemporaryDirectory(prefix="incident-handoff-bench-") as scratch:
        directory = Path(scratch)
        text = before["contents"].decode("utf-8")
        first, second = text.splitlines()
        anchor_columns = first.split(maxsplit=4)
        expected_buffer = (anchor_columns[1], anchor_columns[2].rstrip("*"))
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
            total = exact_correct = scoped_correct = handoff_correct = 0
            for ordered in permutations(candidates):
                total += 1
                result = correlate(request, ordered)
                expected_source = "original.log" if expected == "present" else None
                chosen = result["record"]["source"] if result["record"] else None
                handoff_correct += result["status"] == expected and chosen == expected_source
                scoped_correct += scoped_filter(request, ordered, expected_buffer) == (expected, expected_source)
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
                "first_text_match_correct": exact_correct, "scoped_filter_correct": scoped_correct,
                "handoff_correct": handoff_correct,
            })
    return {
        "provenance": "Controlled permutations of normalized QNX capture records and derived controls",
        "benchmark_scope": "Decision accuracy on this fixture only",
        "scoped_filter": "Filter on target, boot, instance, the original PID-qualified buffer, exact event and code. Abstain on distinct candidates. No export integrity or anchor verification.",
        "cases": totals,
        "trials": sum(row["trials"] for row in totals),
        "first_text_match_correct": sum(row["first_text_match_correct"] for row in totals),
        "scoped_filter_correct": sum(row["scoped_filter_correct"] for row in totals),
        "handoff_correct": sum(row["handoff_correct"] for row in totals),
    }
