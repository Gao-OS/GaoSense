"""CI only. Compare pinned public action files with configd's RawConfigParser."""

import configparser
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
fixtures = root / "opnsense-fixtures/src/opnsense/service/conf/actions.d"
files = sorted(fixtures.glob("actions_*.conf"))
assert len(files) == 31

expected = {}
for path in files:
    config = configparser.RawConfigParser()
    with path.open(encoding="utf-8") as source:
        config.read_file(source)
    topic = path.name.split("actions_")[-1].split(".")[0]
    for section in config.sections():
        name = f"{topic}.{section}"
        assert name not in expected
        expected[name] = dict(config.items(section))

# This one-time check runs outside the release. Keep all raw properties
# in memory and never log them, even on a mismatch.
check = """
alias GaoSense.Configd.Actions
merged =
  Path.wildcard("../opnsense-fixtures/src/opnsense/service/conf/actions.d/actions_*.conf")
  |> Enum.reduce(%{}, fn file, acc ->
    {:ok, incoming} = Actions.parse(Path.basename(file), File.read!(file))
    {:ok, merged} = Actions.merge(acc, incoming)
    merged
  end)
IO.puts(JSON.encode!(Map.new(merged, fn {name, action} -> {name, action.options} end)))
"""
output = subprocess.check_output(
    ["mix", "run", "--no-start", "--no-compile", "-e", check],
    cwd=root / "configd",
    env={**os.environ, "MIX_ENV": "test"},
)
actual = json.loads(output)
assert actual.keys() == expected.keys()
for name, options in expected.items():
    assert actual[name] == options, f"Mismatch in {name}"
count = sum(map(len, expected.values()))
assert (len(expected), count) == (366, 1563)
print(f"Verified {len(expected)} action paths and {count} properties against RawConfigParser")
