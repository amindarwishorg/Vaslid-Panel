#!/usr/bin/env python3
"""sbom.py: CycloneDX 1.5 SBOM of the Vaslid VPN app (release assets, Z-45).

usage: python3 -I sbom.py VERSION GO_DEPS_JSON GRADLE_DEPS_TXT > sbom.cdx.json
  GO_DEPS_JSON:    output of `go list -deps -json ./...` in android/engine
                   (the packages compiled into the engine, tests excluded)
  GRADLE_DEPS_TXT: output of `./gradlew -q :app:dependencies
                   --configuration directReleaseRuntimeClasspath`
Reads only the two files; no network.
"""
import json
import re
import sys
import uuid
from datetime import datetime, timezone


def go_modules(path):
    # `go list -json` prints a stream of JSON objects
    text = open(path, encoding="utf-8").read()
    dec, i, mods = json.JSONDecoder(), 0, {}
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = dec.raw_decode(text, i)
        if obj.get("Standard"):
            continue
        m = obj.get("Module") or {}
        if m.get("Main") or not m.get("Path"):
            continue
        if m.get("Replace"):
            m = {**m, **{k: v for k, v in m["Replace"].items() if k in ("Path", "Version")}}
        mods[m["Path"]] = m.get("Version", "")
    return mods


def gradle_modules(path):
    mods = {}
    # lines like "+--- androidx.core:core-ktx:1.15.0 -> 1.16.0 (*)"
    rx = re.compile(r"[-\\+|\s]*([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^\s()]+)(?:\s*->\s*([^\s()]+))?")
    for line in open(path, encoding="utf-8"):
        if "---" not in line:
            continue
        m = rx.match(line.split("---", 1)[1])
        if not m:
            continue
        group, name, ver, resolved = m.groups()
        mods[f"{group}:{name}"] = resolved or ver
    return mods


def native_components():
    """The IPsec helper's C libraries (android/charon), pinned in its build.sh."""
    import os, re
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "android", "charon", "build.sh")
    pins = dict(re.findall(r"^([A-Z0-9_]+)=([0-9A-Za-z.]+)$", open(path).read(), re.M))
    out = []
    for name, key, purl, lic, url in [
        ("strongswan", "SWAN", "pkg:generic/strongswan@{v}", "GPL-2.0-or-later",
         "https://download.strongswan.org/strongswan-{v}.tar.bz2"),
        ("openssl", "OSSL", "pkg:generic/openssl@{v}", "Apache-2.0",
         "https://github.com/openssl/openssl/releases/download/openssl-{v}/openssl-{v}.tar.gz"),
    ]:
        v, h = pins[key + "_VERSION"], pins[key + "_SHA256"]
        out.append({"type": "library", "name": name, "version": v, "purl": purl.format(v=v),
                    "bom-ref": f"native:{name}@{v}", "licenses": [{"license": {"id": lic}}],
                    "externalReferences": [{"type": "distribution", "url": url.format(v=v),
                                            "hashes": [{"alg": "SHA-256", "content": h}]}]})
    return out


def main():
    version, go_json, gradle_txt = sys.argv[1:4]
    comps = []
    for p, v in sorted(go_modules(go_json).items()):
        comps.append({"type": "library", "name": p, "version": v,
                      "purl": f"pkg:golang/{p}@{v}", "bom-ref": f"go:{p}@{v}"})
    for ga, v in sorted(gradle_modules(gradle_txt).items()):
        g, a = ga.split(":", 1)
        comps.append({"type": "library", "group": g, "name": a, "version": v,
                      "purl": f"pkg:maven/{g}/{a}@{v}", "bom-ref": f"maven:{ga}@{v}"})
    comps += native_components()
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {"type": "application", "name": "Vaslid VPN", "group": "com.vaslid",
                          "version": version, "purl": f"pkg:android/com.vaslid.vpn@{version}",
                          "bom-ref": "app"},
            "tools": {"components": [{"type": "application", "name": "scripts/android/sbom.py"}]},
        },
        "components": comps,
        "dependencies": [{"ref": "app", "dependsOn": [c["bom-ref"] for c in comps]}],
    }
    json.dump(bom, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
