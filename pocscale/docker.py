"""The few docker commands the package needs. Files go in and out with `docker cp`, so no folder is mounted and the
Docker host may be another machine. Every container: --network none, --pull never, removed at the end."""
import io
import os
import subprocess
import tarfile
import time
import uuid
from pathlib import Path, PurePosixPath

NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
NAME_PREFIX = os.environ.get("POCSCALE_CONTAINER_PREFIX", "pocscale-")


class DockerError(RuntimeError):
    pass


def docker(*args, data=None, timeout=None, check=True):
    try:
        r = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=timeout, creationflags=NOWIN)
    except FileNotFoundError:
        raise DockerError("the docker command was not found") from None
    if check and r.returncode:
        raise DockerError(f"docker {args[0]} failed: {r.stderr.decode(errors='replace').strip()[-400:]}")
    return r


def image_id(image: str) -> str:
    r = docker("image", "inspect", "--format", "{{.Id}}", image, check=False)
    if r.returncode:
        raise DockerError(f"image {image} is not on this machine; load it first (nothing is pulled automatically)")
    return r.stdout.decode().strip()


def tar_of(files: dict) -> bytes:
    """{absolute container path: bytes} -> tar, owner root, scripts executable"""
    b, now, seen = io.BytesIO(), int(time.time()), set()
    with tarfile.open(fileobj=b, mode="w") as t:
        for path, data in files.items():
            rel = path.lstrip("/")
            for parent in reversed(PurePosixPath(rel).parents):
                p = parent.as_posix()
                # only our own folders are written; folders of the image keep their owner and mode
                if p.startswith("pocscale") and p not in seen:
                    seen.add(p)
                    d = tarfile.TarInfo(p)
                    d.type, d.mode, d.mtime = tarfile.DIRTYPE, 0o755, now
                    t.addfile(d)
            m = tarfile.TarInfo(rel)
            m.size, m.mode, m.mtime = len(data), 0o755 if rel.endswith(".sh") else 0o644, now
            t.addfile(m, io.BytesIO(data))
    return b.getvalue()


def create(image, name, command, env=None, memory="6g", cpus="2", interactive=False, network="none") -> str:
    a = ["create", "--name", name, "--pull", "never", "--network", network, "--hostname", "pocscale-host",
         "--add-host", "pocscale-host:127.0.0.1", "--memory", str(memory), "--cpus", str(cpus), "--label", "pocscale=1"]
    if interactive:
        a += ["-it"]
    for k, v in (env or {}).items():
        a += ["-e", f"{k}={v}"]
    r = docker(*a, "--entrypoint", command[0], image, *command[1:])
    return r.stdout.decode().strip().splitlines()[-1]


def run_job(image: str, files: dict, command: list, out_dir: Path, timeout: int, env=None, **limits) -> dict:
    """files in, run, /pocscale/out back into out_dir -> facts of the container run"""
    rec = {"image": image, "image_id": image_id(image)}
    rec["container"] = f"{NAME_PREFIX}{uuid.uuid4().hex[:12]}"
    cid = create(image, rec["container"], command, env, **limits)
    t0 = time.time()
    try:
        docker("cp", "-", f"{cid}:/", data=tar_of(files))
        docker("start", cid)
        try:
            rec["exit"] = int(docker("wait", cid, timeout=timeout).stdout.decode().strip())
        except subprocess.TimeoutExpired:
            rec["exit"], rec["timed_out"] = None, True
            docker("kill", cid, check=False)
        rec["seconds"] = round(time.time() - t0, 1)
        r = docker("cp", f"{cid}:/pocscale/out/.", "-")
        with tarfile.open(fileobj=io.BytesIO(r.stdout)) as t:
            for m in t.getmembers():
                q = PurePosixPath(m.name)
                if m.isfile() and not q.is_absolute() and ".." not in q.parts and q.suffix != ".exec":
                    dst = out_dir / q
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(t.extractfile(m).read())
    finally:
        docker("rm", "-f", cid, check=False)
    return rec
