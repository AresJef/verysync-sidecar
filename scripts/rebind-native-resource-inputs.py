#!/usr/bin/env python3
"""Refresh the v34 input hashes, retaining the actual acquisition contract."""

import argparse
import importlib.util
import json
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--cargo", type=Path, required=True)
    p.add_argument("--toolchain", required=True)
    options = p.parse_args()
    if options.original.resolve() == options.output.resolve():
        raise ValueError("write the new input pin to a separate path")
    protocol = json.loads(options.original.read_bytes())
    if protocol["protocol_id"] != "VS045-native-resources-v34" or protocol["version"] != 34:
        raise ValueError("the input does not use the fixed v34 resource contract")
    scripts = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("v34_metrics", scripts / "measure-native-resources.py")
    metrics = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(metrics)
    source = metrics.source_identity(options.cargo, options.toolchain)
    if not source["rustc_version"].startswith(f"rustc {protocol['rust_release']} "):
        raise ValueError("the compiler does not match the v34 protocol")
    old = protocol["source_inputs"]
    if {"source_commit", "source_tree"}.intersection(old):
        raise ValueError("freeze measured inputs before binding the enclosing Git commit")
    protocol["source_inputs"] = {name: source[name] for name in old}
    with options.output.open("x", encoding="utf-8") as target:
        json.dump(protocol, target, indent=2)
        target.write("\n")
    changed = [name for name in old if old[name] != source[name]]
    print(json.dumps({"changed": changed, "measured_source_inputs": protocol["source_inputs"]}, sort_keys=True))


if __name__ == "__main__":
    main()
