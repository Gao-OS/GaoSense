"""Offline compatibility check using the two pinned OPNsense trees and Jinja2.

Run after MIX_ENV=test mix compile in configd/. Never read appliance files or
render into a live target. Only the test process imports upstream Python.
"""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[1]
fixtures = ("opnsense-fixtures", "opnsense-26.7")

render = """
alias GaoSense.Configd.{Config, TemplateInventory, Templates}
[fixture | paths] = System.argv()
{:ok, rows} = TemplateInventory.list(Path.join(fixture, "opnsense/service/templates"))
setup = File.regular?(Path.join(fixture, "opnsense/scripts/kea/setup.sh"))
results = for path <- paths do
  {:ok, tree} = Config.parse(File.read!(path))
  Templates.bundle(tree, setup)
end
IO.puts(JSON.encode!([rows, results]))
"""


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def compare(index, fixture, paths):
    service = fixture / "opnsense/service"
    prefix = f"core_{index}"
    module(prefix, service / "modules/__init__.py")
    configure = module(prefix + ".config", service / "modules/config.py")
    engine = module(prefix + ".template", service / "modules/template.py")
    upstream = engine.Template()
    listing = sorted(upstream.list_modules())
    expected = [
        f"{name} [{len(upstream.list_module(name)['+TARGETS'])}]" for name in listing
    ]
    output = subprocess.check_output(
        ["mix", "run", "--no-start", "--no-compile", "-e", render, "--", fixture, *paths],
        cwd=root / "configd",
        env={**os.environ, "MIX_ENV": "test"},
    )
    rows, results = json.loads(output)
    assert rows == expected and len(rows) > 10, "Installed namespaces or counts differ"
    assert len(paths) == len(results)
    for path, result in zip(paths, results):
        data = configure.Config(path).get()
        env = upstream._j2_env
        env.globals["helpers"] = engine.template_helpers.Helpers(data)
        actual = dict(result)
        assert len(actual) == 14
        matched = set()
        for name in listing:
            for source, destination in upstream.list_module(name)["+TARGETS"].items():
                target = Path(destination)
                if target.parent != Path("/etc/rc.conf.d") and destination not in (
                    "/usr/local/etc/kea/keactrl.conf", "/usr/local/etc/flowd.conf"
                ):
                    continue
                assert target.name in actual, f"Missing rc renderer for {target}"
                template = f"{name}/{source}"
                content = env.get_template(template).render(data)
                # OPNsense appends a missing final newline when the source has it.
                raw = (service / "templates" / template).read_bytes()
                if raw.endswith(b"\n") and not content.endswith("\n"):
                    content += "\n"
                assert actual[target.name] == content, f"Mismatch for {template} ({path.name})"
                matched.add(target.name)
        assert matched == actual.keys()
    print(f"{fixture.parent.name}: {len(rows)} namespaces, {14 * len(paths)} files verified")


with tempfile.TemporaryDirectory() as tmp:
    paths = []
    for enabled in (0, 1):
        path = Path(tmp) / f"enabled-{enabled}.xml"
        path.write_text(f"""<opnsense>
          <dnsmasq><enable>{enabled}</enable></dnsmasq>
          <OPNsense>
            <monit><general><enabled>{enabled}</enabled></general></monit>
            <Netflow>
              <capture><interfaces>lan</interfaces><targets>{"private" if enabled else " "}</targets></capture>
              <collect><enable>{enabled}</enable></collect>
            </Netflow>
            <captiveportal><zones><zone><enabled>0</enabled></zone>
              <zone><enabled>{enabled}</enabled></zone></zones></captiveportal>
            <TrafficShaper><pipes><pipe><enabled>{enabled}</enabled></pipe></pipes></TrafficShaper>
            <Kea><dhcp6><general><enabled>{enabled}</enabled><interfaces>lan</interfaces>
              </general></dhcp6></Kea>
          </OPNsense>
        </opnsense>""")
        paths.append(path)
    for mode in ("netmap", "divert", "pcap"):
        path = Path(tmp) / f"ids-{mode}.xml"
        path.write_text(f"""<opnsense>
          <interfaces><wan><if>igb0</if></wan><lan><if>igb1</if></lan></interfaces>
          <OPNsense>
            <IDS><general>
              <enabled>1</enabled><mode>{mode}</mode><divert_listeners>3</divert_listeners>
              <interfaces>wan,lan,igb2</interfaces><verbosity>vv</verbosity>
            </general></IDS>
            <Hostwatch><general>
              <enabled>1</enabled><promisc>{int(mode == "divert")}</promisc>
              <expire4_interval>3600</expire4_interval><expire6_interval>7200</expire6_interval>
              <interface>lan,missing,wan</interface>
              <skip_nets>192.0.2.0/24,2001:db8::/48</skip_nets>
            </general></Hostwatch>
          </OPNsense>
        </opnsense>""")
        paths.append(path)
    for n in range(16):
        path = Path(tmp) / f"kea-{n}.xml"
        switches = "".join(
            f"<{family}><general><enabled>{(n >> i) & 1}</enabled></general></{family}>"
            for i, family in enumerate(("dhcp4", "dhcp6", "ddns", "ctrl_agent"))
        )
        path.write_text(f"<opnsense><OPNsense><Kea>{switches}</Kea></OPNsense></opnsense>")
        paths.append(path)
    for index, name in enumerate(fixtures):
        fixture = root / name / "src"
        compare(index, fixture, [fixture / "etc/config.xml.sample", *paths])
