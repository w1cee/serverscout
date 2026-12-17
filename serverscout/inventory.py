import tomllib
from pathlib import Path

HOST_KEYS = {"host", "user", "key", "password", "port", "accept_new", "groups"}


class InventoryError(ValueError):
    pass


def target_key(server: dict) -> str:
    """Identity of one scan target: ``host:port``, IPv6 as ``[host]:port``.

    A local scan is just ``localhost``. It does not open a port.
    """
    if not isinstance(server, dict):
        raise ValueError("server entry must be a dict")
    if server.get("local"):
        return "localhost"
    host = server.get("host")
    if not isinstance(host, str) or not host.strip():
        raise ValueError("server entry has no host")
    port = server.get("port", 22)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"invalid port for {host}: {port!r}")
    shown = f"[{host}]" if ":" in host else host
    return f"{shown}:{port}"


def load_inventory(path: str | Path, group: str | None = None) -> list[dict]:
    """Read a TOML inventory and return server dicts for the scan engine."""
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise InventoryError(f"cannot read inventory {path}: {e}") from e

    defaults = data.get("defaults", {})
    hosts = data.get("hosts", [])
    unknown = set(defaults) - (HOST_KEYS - {"host", "groups"})
    if unknown:
        raise InventoryError(f"unknown keys in [defaults]: {sorted(unknown)}")
    if not hosts:
        raise InventoryError("inventory has no [[hosts]] entries")

    servers = []
    seen = set()
    for entry in hosts:
        unknown = set(entry) - HOST_KEYS
        if unknown:
            raise InventoryError(f"unknown keys in host entry: {sorted(unknown)}")
        if "host" not in entry:
            raise InventoryError("host entry without 'host'")
        groups = entry.get("groups", [])
        if group and group not in groups:
            continue
        server = {**defaults, **{k: v for k, v in entry.items() if k != "groups"}}
        try:
            key = target_key(server)
        except ValueError as e:
            raise InventoryError(str(e)) from e
        if key in seen:
            raise InventoryError(f"duplicate target: {key}")
        seen.add(key)
        servers.append(server)

    if not servers:
        raise InventoryError(f"no hosts in group '{group}'")
    return servers
