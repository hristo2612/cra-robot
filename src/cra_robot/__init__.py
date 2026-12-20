"""cra-robot: evidence CLI for ROS 2 robots under the EU Cyber Resilience Act and Machinery Regulation."""

__version__ = "1.1.1"


def default_cache() -> str:
    """CRA_ROBOT_CACHE, else ~/.cache/cra-robot when it can be created, else a per-user folder in the temp dir
    (a container run as `--user $(id -u):$(id -g)` has HOME=/ and cannot write /.cache)."""
    import os
    import tempfile
    from pathlib import Path

    env = os.environ.get("CRA_ROBOT_CACHE")
    if env:
        return env
    home = Path(os.path.expanduser("~")) / ".cache" / "cra-robot"
    try:
        home.mkdir(parents=True, exist_ok=True)
        if os.access(home, os.W_OK | os.X_OK):
            return str(home)
    except OSError:
        pass
    return str(Path(tempfile.gettempdir()) / f"cra-robot-cache-{os.getuid() if hasattr(os, 'getuid') else 'user'}")
