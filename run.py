import argparse
import getpass
import os
import sys

from backend.auth import Auth
from backend.database import Database


def bootstrap_admin(db, username):
    if not sys.stdin.isatty():
        raise ValueError("Run administrator setup in an interactive terminal")
    password = getpass.getpass("New admin password: ")
    if password != getpass.getpass("Repeat admin password: "):
        raise ValueError("Passwords did not match")
    db.initialize()
    if not Auth(db).bootstrap(username, password):
        raise ValueError("An administrator already exists")


def _env_port(default=2098):
    raw = os.getenv("ZEGA_GUARD_PORT", "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if 1 <= value <= 65535 else default


def main():
    parser = argparse.ArgumentParser(description="Run Zega Guard Enterprise")
    parser.add_argument("--host", default=os.getenv("ZEGA_GUARD_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=_env_port())
    parser.add_argument("--bootstrap-admin", metavar="USERNAME", help="Create the first admin and exit")
    args = parser.parse_args()
    if args.bootstrap_admin:
        try:
            bootstrap_admin(Database(), args.bootstrap_admin)
        except ValueError as exc:
            parser.exit(1, f"{exc}\n")
        print("Administrator created.")
        return
    import uvicorn

    uvicorn.run("backend.main:app", host=args.host, port=args.port, workers=1, proxy_headers=False, access_log=False,
                http="h11", ws="none", loop="asyncio", lifespan="on")


if __name__ == "__main__":
    main()
