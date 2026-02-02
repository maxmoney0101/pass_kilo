#!/usr/bin/env python3
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import os
import sqlite3
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from cryptography.fernet import Fernet, InvalidToken

SCRIPT_DIR = Path(__file__).resolve().parent
DB_PATH = SCRIPT_DIR / "vault.db"
KEY_PATH = SCRIPT_DIR / ".key"


# === Блок БД ===

def connect_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            master_hash TEXT NOT NULL
        )
        """
    )
    # password_enc храним как TEXT (base64-строка Fernet) для простоты и совместимости
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS entries (
            name TEXT PRIMARY KEY,
            login TEXT NOT NULL,
            password_enc TEXT NOT NULL
        )
        """
    )
    conn.commit()


def get_master_hash(conn: sqlite3.Connection) -> Optional[str]:
    cur = conn.execute("SELECT master_hash FROM meta WHERE id = 1")
    row = cur.fetchone()
    return row[0] if row else None


def set_master_hash(conn: sqlite3.Connection, master_hash: str) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO meta (id, master_hash) VALUES (1, ?)",
        (master_hash,),
    )
    conn.commit()


def add_entry(conn: sqlite3.Connection, name: str, login: str, password_enc: str) -> None:
    conn.execute(
        "INSERT INTO entries (name, login, password_enc) VALUES (?, ?, ?)",
        (name, login, password_enc),
    )
    conn.commit()


def get_entry(conn: sqlite3.Connection, name: str) -> Optional[Tuple[str, str, str]]:
    cur = conn.execute(
        "SELECT name, login, password_enc FROM entries WHERE name = ?",
        (name,),
    )
    return cur.fetchone()


def list_entries(conn: sqlite3.Connection) -> List[Tuple[str, str]]:
    cur = conn.execute("SELECT name, login FROM entries ORDER BY name")
    return cur.fetchall()


def delete_entry(conn: sqlite3.Connection, name: str) -> bool:
    cur = conn.execute("DELETE FROM entries WHERE name = ?", (name,))
    conn.commit()
    return cur.rowcount > 0


# === Блок криптографии ===

def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def prompt_new_master_password() -> str:
    pw1 = getpass.getpass("Создайте мастер-пароль: ")
    pw2 = getpass.getpass("Подтвердите мастер-пароль: ")
    if not pw1:
        print("Мастер-пароль не может быть пустым.")
        sys.exit(1)
    if pw1 != pw2:
        print("Пароли не совпадают.")
        sys.exit(1)
    return pw1


def ensure_master_password(conn: sqlite3.Connection) -> None:
    stored = get_master_hash(conn)
    if stored is None:
        pw = prompt_new_master_password()
        set_master_hash(conn, sha256_hex(pw))
        print("Мастер-пароль создан.")
        return
    pw = getpass.getpass("Введите мастер-пароль: ")
    if not hmac.compare_digest(sha256_hex(pw), stored):
        print("Неверный мастер-пароль.")
        sys.exit(1)


def load_or_create_key(path: Path) -> bytes:
    if path.exists():
        try:
            key = path.read_bytes()
        except OSError as exc:
            print(f"Ошибка чтения ключа: {exc}")
            sys.exit(1)
    else:
        key = Fernet.generate_key()
        try:
            path.write_bytes(key)
        except OSError as exc:
            print(f"Ошибка записи ключа: {exc}")
            sys.exit(1)
        if os.name != "nt":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        # На Windows права контролируются ACL файловой системы.
    try:
        Fernet(key)
    except Exception:
        print("Повреждённый ключ шифрования.")
        sys.exit(1)
    return key


def encrypt_password(fernet: Fernet, plain: str) -> str:
    token = fernet.encrypt(plain.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_password(fernet: Fernet, token_str: str) -> str:
    try:
        data = fernet.decrypt(token_str.encode("utf-8"))
    except InvalidToken:
        raise ValueError("Ошибка расшифровки: повреждённый ключ или данные.")
    return data.decode("utf-8")


# === Блок CLI ===

def prompt_nonempty_text(label: str) -> str:
    value = input(label).strip()
    if not value:
        print("Значение не может быть пустым.")
        sys.exit(1)
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Локальное CLI-хранилище паролей на SQLite + Fernet"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("add", help="Добавить запись")

    get_parser = subparsers.add_parser("get", help="Получить запись")
    get_parser.add_argument("name", help="Название записи")

    subparsers.add_parser("list", help="Список записей")

    del_parser = subparsers.add_parser("delete", help="Удалить запись")
    del_parser.add_argument("name", help="Название записи")

    new_parser = subparsers.add_parser("new", help="Сгенерировать пароль")
    new_parser.add_argument("--len", type=int, default=20, help="Длина пароля")

    return parser


def secure_shuffle(items: List[str]) -> None:
    import secrets

    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def generate_password(length: int) -> str:
    import secrets
    import string

    if length < 4:
        raise ValueError("Минимальная длина пароля — 4.")

    categories = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        string.punctuation,
    ]

    chars = [secrets.choice(cat) for cat in categories]
    all_chars = "".join(categories)
    for _ in range(length - len(chars)):
        chars.append(secrets.choice(all_chars))

    secure_shuffle(chars)
    return "".join(chars)


def handle_add(conn: sqlite3.Connection, fernet: Fernet) -> None:
    name = prompt_nonempty_text("Name: ")
    login = prompt_nonempty_text("Login: ")
    password = getpass.getpass("Password: ")
    if not password:
        print("Пароль не может быть пустым.")
        sys.exit(1)

    token = encrypt_password(fernet, password)
    try:
        add_entry(conn, name, login, token)
        print("Запись добавлена.")
    except sqlite3.IntegrityError:
        print("Запись с таким именем уже существует.")
        sys.exit(1)


def handle_get(conn: sqlite3.Connection, fernet: Fernet, name: str) -> None:
    row = get_entry(conn, name)
    if not row:
        print("Запись не найдена.")
        return
    _, login, token = row
    try:
        password = decrypt_password(fernet, token)
    except ValueError as exc:
        print(str(exc))
        sys.exit(1)
    print(f"Login: {login}")
    print(f"Password: {password}")


def handle_list(conn: sqlite3.Connection) -> None:
    rows = list_entries(conn)
    if not rows:
        print("Записей нет.")
        return
    for name, login in rows:
        print(f"{name}\t{login}")


def handle_delete(conn: sqlite3.Connection, name: str) -> None:
    if delete_entry(conn, name):
        print("Запись удалена.")
    else:
        print("Запись не найдена.")


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    key = load_or_create_key(KEY_PATH)
    fernet = Fernet(key)

    if args.command == "new":
        try:
            print(generate_password(args.len))
        except ValueError as exc:
            print(str(exc))
            sys.exit(1)
        return

    try:
        with connect_db(DB_PATH) as conn:
            init_db(conn)
            ensure_master_password(conn)

            if args.command == "add":
                handle_add(conn, fernet)
            elif args.command == "get":
                handle_get(conn, fernet, args.name)
            elif args.command == "list":
                handle_list(conn)
            elif args.command == "delete":
                handle_delete(conn, args.name)
            else:
                parser.error("Неизвестная команда")
    except sqlite3.Error as exc:
        print(f"Ошибка базы данных: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
