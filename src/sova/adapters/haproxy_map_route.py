"""One registered HAProxy route with durable restart state and live readback.

The map directory and Runtime API socket belong to a dedicated trusted edge
operator. A disk/runtime split is uncertain and requires reconciliation; a
generic retry never silently rewrites either side after a partial result.
"""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import socket
import stat
import tempfile

from sova.domain.contracts import ContractError

_NAME = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_PATH = re.compile(r"/[a-zA-Z0-9_./-]{1,300}")
_MAX_MAP_BYTES = 1024


class HAProxyMapRoute:
    def __init__(self, *, map_file, runtime_map, socket_path, sides, observe):
        for path in (map_file, runtime_map, socket_path):
            if (type(path) is not str or not _PATH.fullmatch(path)
                    or str(Path(path)) != path or ".." in Path(path).parts):
                raise ContractError("Canonical local HAProxy paths required")
        if len(os.fsencode(socket_path)) >= 104:
            raise ContractError("HAProxy Unix socket path too long")
        if (type(sides) is not dict or len(sides) != 2
                or any(type(v) is not str or not _NAME.fullmatch(v) for v in (*sides, *sides.values()))
                or len(set(sides.values())) != 2 or not callable(observe)):
            raise ContractError("Two distinct registered HAProxy backends and a live probe required")
        self.map_file, self.runtime_map = Path(map_file), runtime_map
        self.socket_path, self.sides = Path(socket_path), dict(sides)
        self.observe = observe

    def _protected_directory(self):
        directory = self.map_file.parent
        info = directory.stat()
        if (directory.resolve(strict=True) != directory or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_mode & 0o022):
            raise ContractError("HAProxy map requires a protected operator directory")
        return directory

    @contextmanager
    def _lock(self):
        directory = self._protected_directory()
        lock = directory / (self.map_file.name + ".lock")
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ContractError("HAProxy route lock is outside the operator boundary")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ContractError("HAProxy route already has a writer") from exc
            yield
        finally:
            os.close(fd)

    def _disk(self):
        fd = os.open(self.map_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ContractError("HAProxy route map is outside the operator boundary")
            value = source.read(_MAX_MAP_BYTES + 1)
        return next((side for side, backend in self.sides.items()
                     if value == f"active {backend}\n".encode("ascii")), None)

    def _exchange(self, command):
        info = self.socket_path.stat()
        if (self.socket_path.resolve(strict=True) != self.socket_path
                or not stat.S_ISSOCK(info.st_mode) or info.st_mode & 0o007):
            raise ContractError("Protected HAProxy Unix socket required")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(self.socket_path))
            client.sendall((command + "\n").encode("ascii"))
            client.shutdown(socket.SHUT_WR)
            reply = bytearray()
            while len(reply) <= _MAX_MAP_BYTES:
                data = client.recv(_MAX_MAP_BYTES + 1 - len(reply))
                if not data:
                    return reply.decode("ascii").strip()
                reply.extend(data)
        raise ContractError("HAProxy runtime reply exceeds its bound")

    def _runtime(self):
        reply = self._exchange("show map " + self.runtime_map)
        match = re.fullmatch(r"0x[0-9a-fA-F]+\s+active\s+([a-zA-Z0-9_-]{1,64})", reply)
        return next((side for side, backend in self.sides.items()
                     if match is not None and backend == match[1]), None)

    def get(self):
        try:
            with self._lock():
                disk = self._disk()
                if (disk is None or self._runtime() != disk or self.observe() != disk
                        or self.observe() != disk or self._runtime() != disk or self._disk() != disk):
                    return None
                return disk
        except (ContractError, OSError, UnicodeError):
            return None

    def _persist(self, side):
        with tempfile.NamedTemporaryFile(dir=self.map_file.parent, prefix=".sova-route-", delete=False) as output:
            pending = Path(output.name)
            try:
                os.fchmod(output.fileno(), self.map_file.stat().st_mode & 0o644)
                output.write(f"active {self.sides[side]}\n".encode("ascii"))
                output.flush()
                os.fsync(output.fileno())
                os.replace(pending, self.map_file)
                fd = os.open(self.map_file.parent, os.O_DIRECTORY | os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                pending.unlink(missing_ok=True)

    def set(self, side):
        if type(side) is not str or side not in self.sides:
            raise ContractError("Unregistered HAProxy route side")
        with self._lock():
            current = self._disk()
            if current is None or self._runtime() != current:
                raise ContractError("Durable and live HAProxy routes disagree")
            if current == side:
                return
            # Write the approved target before sending the external effect. A
            # restart also loads this selection; source writes stay fenced.
            self._persist(side)
            reply = self._exchange("set map " + self.runtime_map + " active " + self.sides[side])
            if reply or self._runtime() != side:
                raise ContractError("HAProxy may have applied an unconfirmed route")
