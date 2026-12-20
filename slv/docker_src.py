"""Read logs from a running Docker container, read-only.

Only these docker commands are used (none of them change the container):
    docker ps                                   list running containers
    docker logs --timestamps [--since T] NAME   the container's console output
    docker exec NAME sh -c "find ..."           list log files inside the container
    docker exec NAME stat -c ...  FILE          size / time of a log file
    docker exec NAME tail -c +N FILE            read a log file from byte N
"""

import json
import re
import subprocess
import sys

CREATE_NO_WINDOW = 0x08000000 if sys.platform.startswith("win") else 0

# Where Tomcat (and IdentityIQ, which runs in Tomcat) usually write log files.
DEFAULT_DIRS = ["/usr/local/tomcat/logs", "/opt/tomcat/logs", "/opt/tomcat/latest/logs",
                "/var/log/tomcat*", "/opt/sailpoint/logs", "/opt/identityiq/logs"]

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
DIR_RE = re.compile(r"^/[A-Za-z0-9_./*-]{0,250}$")

# The folders are passed as arguments ("$@"), never pasted into the script text, so a
# folder name can't run commands. Unquoted $d only expands * wildcards.
FIND_SCRIPT = (
    'for d in "$CATALINA_BASE/logs" "$CATALINA_HOME/logs" "$@"; do '
    'for x in $d; do [ -d "$x" ] && find "$x" -maxdepth 2 -type f '
    "\\( -name '*.log' -o -name '*.txt' -o -name '*.out' -o -name '*.log.*' "
    "-o -name 'catalina*' -o -name 'localhost*' \\) 2>/dev/null; done; done; true")


def check_name(name):
    if not NAME_RE.match(name or ""):
        raise DockerError("Not a valid container name: %r" % name)
    return name


def check_dir(d):
    if not DIR_RE.match(d) or "/../" in d + "/":
        raise DockerError("Folder must be an absolute path like /opt/app/logs: %r" % d)
    return d


class DockerError(Exception):
    pass


def _run(args, timeout=60):
    try:
        p = subprocess.run(["docker"] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    except FileNotFoundError:
        raise DockerError("The 'docker' command was not found. Is Docker Desktop installed and running?")
    except subprocess.TimeoutExpired:
        raise DockerError("docker %s timed out" % args[0])
    if p.returncode != 0:
        raise DockerError((p.stderr or p.stdout).decode("utf-8", "replace").strip()[:500]
                          or "docker %s failed" % args[0])
    return p.stdout


def list_containers():
    out = _run(["ps", "--format", "{{json .}}"], timeout=20)
    items = []
    for line in out.decode("utf-8", "replace").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        items.append({"name": d.get("Names", ""), "image": d.get("Image", ""),
                      "status": d.get("Status", ""), "ports": d.get("Ports", "")})
    return items


def find_log_files(name, extra_dirs=()):
    check_name(name)
    dirs = [check_dir(d) for d in extra_dirs] + DEFAULT_DIRS
    out = _run(["exec", name, "sh", "-c", FIND_SCRIPT, "sh"] + dirs, timeout=60)
    seen = []
    for line in out.decode("utf-8", "replace").splitlines():
        p = line.strip()
        if p.startswith("/") and p not in seen:
            seen.append(p)
    return seen


def file_stat(name, path):
    check_name(name)
    out = _run(["exec", name, "stat", "-L", "-c", "%s %Y", path], timeout=30)
    size, mtime = out.decode().split()
    return int(size), float(mtime)


def open_file_from(name, path, offset):
    """Stream a container file from byte offset (0-based). Returns a Popen with .stdout."""
    check_name(name)
    try:
        return subprocess.Popen(["docker", "exec", name, "tail", "-c", "+%d" % (offset + 1), path],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
    except FileNotFoundError:
        raise DockerError("The 'docker' command was not found.")


def open_console_logs(name, since=None):
    check_name(name)
    if since and not re.match(r"^[0-9T:.\-Z]+$", since):
        since = None
    args = ["docker", "logs", "--timestamps"]
    if since:
        args += ["--since", since]
    args.append(name)
    try:
        return subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
    except FileNotFoundError:
        raise DockerError("The 'docker' command was not found.")


def parse_spec(text):
    """'docker:NAME' or 'docker:NAME:/extra/dir[,/other/dir]' -> (name, [dirs])"""
    body = text.strip()[len("docker:"):].lstrip("/")
    name, _, rest = body.partition(":")
    name = name.strip()
    if not name:
        raise ValueError("Write it as docker:CONTAINER_NAME (see the list under Browse…)")
    try:
        check_name(name)
        dirs = [check_dir(d.strip()) for d in rest.split(",") if d.strip()] if rest else []
    except DockerError as e:
        raise ValueError(str(e))
    return name, dirs
