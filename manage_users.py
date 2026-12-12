#!/usr/bin/env python3
"""Gestión de usuarios de ES Lens.

  python3 manage_users.py add <usuario>
  python3 manage_users.py passwd <usuario>
  python3 manage_users.py delete <usuario>
  python3 manage_users.py list
"""
import argparse
import getpass
import re
import sys

from auth_store import UserStore

USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{3,64}$")
MIN_PASSWORD = 12


def ask_password() -> str:
    pw = getpass.getpass("Contraseña: ")
    if not re.fullmatch(r"[0-9]{4}", pw) and len(pw) < MIN_PASSWORD:
        sys.exit(f"Usa un PIN de 4 cifras o una contraseña de al menos {MIN_PASSWORD} caracteres")
    if getpass.getpass("Repite la contraseña: ") != pw:
        sys.exit("Las contraseñas no coinciden")
    return pw


def main() -> None:
    parser = argparse.ArgumentParser(description="Gestión de usuarios de ES Lens")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("add", "passwd", "delete"):
        sub.add_parser(name).add_argument("username")
    sub.add_parser("list")
    args = parser.parse_args()
    store = UserStore()

    try:
        if args.cmd == "list":
            users = store.list()
            print("\n".join(users) if users else "(sin usuarios)")
        elif args.cmd == "add":
            if not USERNAME_RE.match(args.username):
                sys.exit("Usuario inválido: 3-64 caracteres [A-Za-z0-9._@-]")
            store.set_password(args.username, ask_password(), create=True)
            print(f"Usuario '{args.username}' creado")
        elif args.cmd == "passwd":
            store.set_password(args.username, ask_password(), create=False)
            print(f"Contraseña de '{args.username}' actualizada")
        elif args.cmd == "delete":
            store.delete(args.username)
            print(f"Usuario '{args.username}' eliminado (sus sesiones activas quedan invalidadas)")
    except ValueError as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
