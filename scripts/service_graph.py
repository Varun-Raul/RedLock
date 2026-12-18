"""Maintain a local service map for this checkout. Requires Python with Graphify."""
import argparse
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "graphify-out"
STATE = OUT / "services.json"
STOP = OUT / "stop.request"
UPDATE = OUT / "update.request"
IGNORE = {"graphify-out", "node_modules", "target", "build", "dist", "out",
          "__pycache__", "vendor", "coverage", "venv", "bin", "obj"}
GROUPS = {"services", "business-services", "apps", "packages", "agents", "modules", "backend"}
MARKERS = {"pom.xml", "build.gradle", "build.gradle.kts", "package.json",
           "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml", "Dockerfile"}
SOURCE = set("py js ts jsx tsx mjs cjs java kt kts go rs rb php cs cpp c h hpp scala swift vue svelte sql sh ps1 proto csproj md json yaml yml toml".split())


def snapshot():
    digest = hashlib.sha256(Path(__file__).read_bytes())
    roots = set()
    for folder, dirs, files in os.walk(ROOT, onerror=raise_error):
        path = Path(folder)
        dirs[:] = sorted(name for name in dirs if not name.startswith(".")
                         and name.lower() not in IGNORE
                         and not (path / name).is_symlink()
                         and not os.path.isjunction(path / name))
        relative = path.relative_to(ROOT)
        if relative.parts:
            digest.update(f"dir:{relative.as_posix()}\n".encode())
            if (len(relative.parts) == 1 or path.parent.name in GROUPS
                    or MARKERS.intersection(files) or any(n.endswith(".csproj") for n in files)):
                roots.add(relative)
        for name in sorted(files):
            file = path / name
            if file.is_symlink() or name.startswith("."):
                continue
            if name not in MARKERS and file.suffix[1:].lower() not in SOURCE:
                continue
            stat = file.stat()
            digest.update(f"{relative / name}:{stat.st_size}:{stat.st_mtime_ns}\n".encode())
    return digest.hexdigest(), roots


def raise_error(error):
    raise error


def summarize(raw, roots):
    import networkx as nx
    graph = nx.Graph()
    for root in sorted(roots):
        if root.name not in GROUPS:
            graph.add_node(root.as_posix())
    owners = {}
    for node in raw["nodes"]:
        source = Path(node.get("source_file") or "")
        if source.is_absolute() and source.is_relative_to(ROOT):
            source = source.relative_to(ROOT)
        if source.is_absolute() or ".." in source.parts or not source.parts:
            continue
        owner = next((p.as_posix() for p in source.parents if p in roots), "Repository root")
        graph.add_node(owner)
        owners[node["id"]] = owner
    for link in raw["links"]:
        a, b = owners.get(link["source"]), owners.get(link["target"])
        if a and b and a != b and link.get("relation") != "contains":
            graph.add_edge(a, b, relation="related", confidence="EXTRACTED")
    for name in graph:
        graph.nodes[name].update(label=name, source_file=name, file_type="code", community=0)
    return graph


def refresh(fingerprint, roots):
    from graphify.export import to_html
    executable = shutil.which("graphify")
    if not executable:
        raise RuntimeError("Graphify CLI missing from PATH")
    result = subprocess.run([executable, "update", ".", "--force"], cwd=ROOT,
                            capture_output=True, timeout=300, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-1500:].decode(errors="replace"))
    raw = json.loads((OUT / "graph.json").read_text(encoding="utf8"))
    graph = summarize(raw, roots)
    html = OUT / "services.tmp.html"
    to_html(graph, {0: list(graph)}, str(html), {0: "Service map"})
    html.replace(OUT / "services.html")
    data = {"snapshot": fingerprint, "updated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "services": sorted(graph), "relationships": sorted(graph.edges)}
    temp = STATE.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2), encoding="utf8")
    temp.replace(STATE)
    logging.info("Updated %s", data)


def locked(handle):
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except OSError:
        return True


def run(watch):
    STOP.unlink(missing_ok=True)
    previous = None
    if watch and STATE.exists():
        try:
            previous = json.loads(STATE.read_text(encoding="utf8")).get("snapshot")
        except ValueError:
            logging.warning("Rebuilding unreadable service map")
    while not STOP.exists():
        try:
            current, roots = snapshot()
            if UPDATE.exists():
                UPDATE.unlink()
                previous = None
            if current != previous or not all((OUT / f).exists() for f in
                                               ("graph.json", "graph.html", "services.html", "services.json")):
                if watch:
                    time.sleep(2)
                    if snapshot()[0] != current:
                        continue
                refresh(current, roots)
                previous = current
            if not watch:
                return
            time.sleep(5)
        except Exception:
            if not watch:
                raise
            logging.exception("Refresh failed. Retrying in 30 seconds")
            time.sleep(30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["start", "watch", "stop", "status", "update"])
    command = parser.parse_args().command
    OUT.mkdir(exist_ok=True)
    logging.basicConfig(filename=OUT / "watch.log", level=logging.INFO,
                        format="%(asctime)s %(message)s")
    with (OUT / "watch.lock").open("a+b") as handle:
        active = locked(handle)
        if command == "status":
            print("Watcher active" if active else "Watcher stopped")
            if STATE.exists():
                print(STATE.read_text(encoding="utf8"))
            return
        if command == "stop":
            if active:
                STOP.touch()
            return
        if active:
            if command == "update":
                UPDATE.touch()
                print("Refresh queued.")
            else:
                print("Watcher already running.")
            return
        if command != "start":
            run(command == "watch")
            return
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    child = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "watch"],
                             cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=flags, start_new_session=os.name != "nt")
    for _ in range(50):
        time.sleep(0.1)
        with (OUT / "watch.lock").open("a+b") as handle:
            if locked(handle):
                print("Watcher started", child.pid)
                return
    raise RuntimeError("Watcher did not start. Check graphify-out/watch.log")


if __name__ == "__main__":
    main()
