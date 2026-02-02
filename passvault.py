#!/usr/bin/env python3
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import logging
import os
import sqlite3
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from cryptography.fernet import Fernet, InvalidToken

SCRIPT_DIR = Path(__file__).resolve().parent
DB_PATH = SCRIPT_DIR / "vault.db"
KEY_PATH = SCRIPT_DIR / ".key"

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# === Блок БД ===

def connect_db(db_path: Path) -> sqlite3.Connection:
    """Подключается к базе данных SQLite.
    
    Args:
        db_path: Путь к файлу базы данных
        
    Returns:
        Объект соединения с базой данных
        
    Raises:
        sqlite3.Error: Если возникла ошибка при подключении к базе данных
    """
    try:
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA foreign_keys = ON")
        logger.debug(f"Успешное подключение к базе данных: {db_path}")
        return conn
    except sqlite3.Error as e:
        logger.error(f"Ошибка подключения к базе данных {db_path}: {e}")
        raise


def init_db(conn: sqlite3.Connection) -> None:
    """Инициализирует структуру базы данных.
    
    Создает таблицы meta и entries, если они не существуют.
    
    Args:
        conn: Соединение с базой данных
    """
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
    """Получает хэш мастер-пароля из базы данных.
    
    Args:
        conn: Соединение с базой данных
        
    Returns:
        Хэш мастер-пароля или None, если он не установлен
    """
    cur = conn.execute("SELECT master_hash FROM meta WHERE id = 1")
    row = cur.fetchone()
    return row[0] if row else None


def set_master_hash(conn: sqlite3.Connection, master_hash: str) -> None:
    """Устанавливает хэш мастер-пароля в базе данных.
    
    Args:
        conn: Соединение с базой данных
        master_hash: Хэш нового мастер-пароля
    """
    conn.execute(
        "INSERT OR REPLACE INTO meta (id, master_hash) VALUES (1, ?)",
        (master_hash,),
    )
    conn.commit()


def add_entry(conn: sqlite3.Connection, name: str, login: str, password_enc: str) -> None:
    """Добавляет новую запись в базу данных.
    
    Args:
        conn: Соединение с базой данных
        name: Название записи
        login: Логин
        password_enc: Зашифрованный пароль
    """
    conn.execute(
        "INSERT INTO entries (name, login, password_enc) VALUES (?, ?, ?)",
        (name, login, password_enc),
    )
    conn.commit()


def get_entry(conn: sqlite3.Connection, name: str) -> Optional[Tuple[str, str, str]]:
    """Получает запись из базы данных по имени.
    
    Args:
        conn: Соединение с базой данных
        name: Название записи
        
    Returns:
        Кортеж (name, login, password_enc) или None, если запись не найдена
    """
    cur = conn.execute(
        "SELECT name, login, password_enc FROM entries WHERE name = ?",
        (name,),
    )
    return cur.fetchone()


def list_entries(conn: sqlite3.Connection) -> List[Tuple[str, str]]:
    """Получает список всех записей из базы данных.
    
    Args:
        conn: Соединение с базой данных
        
    Returns:
        Список кортежей (name, login)
    """
    cur = conn.execute("SELECT name, login FROM entries ORDER BY name")
    return cur.fetchall()


def delete_entry(conn: sqlite3.Connection, name: str) -> bool:
    """Удаляет запись из базы данных по имени.
    
    Args:
        conn: Соединение с базой данных
        name: Название записи для удаления
        
    Returns:
        True, если запись была успешно удалена, иначе False
    """
    cur = conn.execute("DELETE FROM entries WHERE name = ?", (name,))
    conn.commit()
    return cur.rowcount > 0


# === Блок криптографии ===

def sha256_hex(value: str) -> str:
    """Вычисляет SHA-256 хэш строки и возвращает его в шестнадцатеричном формате.
    
    Args:
        value: Входная строка
        
    Returns:
        Шестнадцатеричное представление SHA-256 хэша
    """
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def prompt_new_master_password() -> str:
    """Запрашивает у пользователя новый мастер-пароль и подтверждение.
    
    Returns:
        Введенный пользователем мастер-пароль
    """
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
    """Проверяет наличие и корректность мастер-пароля.
    
    Если мастер-пароль не установлен, запрашивает создание нового.
    В противном случае, запрашивает ввод текущего мастер-пароля
    и проверяет его корректность.
    
    Args:
        conn: Соединение с базой данных
    """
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
    """Загружает существующий ключ шифрования или создает новый.
    
    Args:
        path: Путь к файлу ключа
        
    Returns:
        Ключ шифрования в байтах
    """
    if path.exists():
        try:
            # Устанавливаем безопасные права доступа к файлу ключа при каждом запуске
            if os.name != "nt":
                current_stat = path.stat()
                if current_stat.st_mode & 0o777 != 0o600:
                    os.chmod(path, 0o600)
                    logger.debug(f"Установлены безопасные права доступа 600 для файла ключа: {path}")
            
            key = path.read_bytes()
            logger.debug(f"Ключ загружен из файла: {path}")
        except OSError as exc:
            logger.error(f"Ошибка чтения ключа: {exc}")
            print(f"Ошибка чтения ключа: {exc}")
            sys.exit(1)
    else:
        try:
            key = Fernet.generate_key()
            path.write_bytes(key)
            logger.info(f"Новый ключ создан и сохранен в файл: {path}")
        except OSError as exc:
            logger.error(f"Ошибка записи ключа: {exc}")
            print(f"Ошибка записи ключа: {exc}")
            sys.exit(1)
        
        if os.name != "nt":
            try:
                os.chmod(path, 0o600)
                logger.debug(f"Установлены права доступа 600 для файла ключа: {path}")
            except OSError:
                logger.warning(f"Не удалось установить права доступа для файла ключа: {path}")
        # На Windows права контролируются ACL файловой системы.
    
    try:
        Fernet(key)
        logger.debug("Ключ шифрования проверен и действителен")
    except Exception:
        logger.error("Повреждённый ключ шифрования")
        print("Повреждённый ключ шифрования.")
        sys.exit(1)
    return key


def encrypt_password(fernet: Fernet, plain: str) -> str:
    """Шифрует пароль с использованием Fernet.
    
    Args:
        fernet: Объект Fernet для шифрования
        plain: Открытый текст пароля
        
    Returns:
        Зашифрованный пароль в виде строки
    """
    token = fernet.encrypt(plain.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_password(fernet: Fernet, token_str: str) -> str:
    """Расшифровывает пароль с использованием Fernet.
    
    Args:
        fernet: Объект Fernet для расшифровки
        token_str: Зашифрованный пароль в виде строки
        
    Returns:
        Расшифрованный пароль в виде строки
        
    Raises:
        ValueError: Если токен недействителен или данные повреждены
    """
    try:
        data = fernet.decrypt(token_str.encode("utf-8"))
    except InvalidToken:
        raise ValueError("Ошибка расшифровки: повреждённый ключ или данные.")
    return data.decode("utf-8")


# === Блок CLI ===

def prompt_nonempty_text(label: str) -> str:
    """Запрашивает у пользователя непустое текстовое значение.
    
    Args:
        label: Метка для приглашения к вводу
        
    Returns:
        Введенное пользователем непустое значение
    """
    value = input(label).strip()
    if not value:
        print("Значение не может быть пустым.")
        sys.exit(1)
    return value


def build_parser() -> argparse.ArgumentParser:
    """Создает и настраивает парсер аргументов командной строки.
    
    Returns:
        Настроенный объект argparse.ArgumentParser
    """
    parser = argparse.ArgumentParser(
        description="Локальное CLI-хранилище паролей на SQLite + Fernet",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры использования:
  %(prog)s add                    - Добавить новую запись
  %(prog)s get mysite            - Получить запись 'mysite'
  %(prog)s list                  - Показать все записи
  %(prog)s delete mysite         - Удалить запись 'mysite'
  %(prog)s new                   - Сгенерировать случайный пароль
  %(prog)s new --len 16          - Сгенерировать пароль длиной 16 символов
        """
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    subparsers.add_parser("add", help="Добавить новую запись в хранилище")
    
    get_parser = subparsers.add_parser("get", help="Получить запись из хранилища")
    get_parser.add_argument("name", help="Название записи для получения")
    
    list_parser = subparsers.add_parser("list", help="Показать список всех записей")
    list_parser.add_argument("-v", "--verbose", action="store_true", help="Подробный вывод")
    
    del_parser = subparsers.add_parser("delete", help="Удалить запись из хранилища")
    del_parser.add_argument("name", help="Название записи для удаления")
    
    new_parser = subparsers.add_parser("new", help="Сгенерировать случайный пароль")
    new_parser.add_argument("--len", type=int, default=20, help="Длина генерируемого пароля (по умолчанию 20)")
    
    return parser


def secure_shuffle(items: List[str]) -> None:
    """Безопасно перемешивает элементы списка с использованием криптографически безопасного генератора случайных чисел.
    
    Args:
        items: Список элементов для перемешивания
    """
    import secrets
    
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def generate_password(length: int) -> str:
    """Генерирует безопасный случайный пароль заданной длины.
    
    Args:
        length: Длина пароля (минимум 4 символа)
        
    Returns:
        Сгенерированный пароль
        
    Raises:
        ValueError: Если длина меньше 4
    """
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
    """Обрабатывает команду получения записи по имени.
    
    Args:
        conn: Соединение с базой данных
        fernet: Объект Fernet для расшифровки пароля
        name: Название записи для получения
    """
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


def handle_list(conn: sqlite3.Connection, verbose: bool = False) -> None:
    """Обрабатывает команду вывода списка всех записей.
    
    Args:
        conn: Соединение с базой данных
        verbose: Флаг для подробного вывода
    """
    rows = list_entries(conn)
    if not rows:
        print("Записей нет.")
        return
    
    if verbose:
        print(f"{'Название':<20} {'Логин':<20}")
        print("-" * 40)
        for name, login in rows:
            print(f"{name:<20} {login:<20}")
    else:
        for name, login in rows:
            print(f"{name}\t{login}")


def handle_delete(conn: sqlite3.Connection, name: str) -> None:
    """Обрабатывает команду удаления записи по имени.
    
    Args:
        conn: Соединение с базой данных
        name: Название записи для удаления
    """
    if delete_entry(conn, name):
        print("Запись удалена.")
    else:
        print("Запись не найдена.")


def main() -> None:
    """Основная функция приложения - точка входа в программу.
    
    Обрабатывает аргументы командной строки и вызывает соответствующие
    обработчики команд (add, get, list, delete, new).
    """
    try:
        parser = build_parser()
        args = parser.parse_args()
        
        key = load_or_create_key(KEY_PATH)
        fernet = Fernet(key)
        
        if args.command == "new":
            try:
                print(generate_password(args.len))
            except ValueError as exc:
                logger.error(f"Ошибка генерации пароля: {exc}")
                print(str(exc))
                sys.exit(1)
            return
        
        with connect_db(DB_PATH) as conn:
            init_db(conn)
            ensure_master_password(conn)
            
            if args.command == "add":
                handle_add(conn, fernet)
            elif args.command == "get":
                handle_get(conn, fernet, args.name)
            elif args.command == "list":
                handle_list(conn, verbose=getattr(args, 'verbose', False))
            elif args.command == "delete":
                handle_delete(conn, args.name)
            else:
                parser.error("Неизвестная команда")
    except KeyboardInterrupt:
        logger.info("Операция прервана пользователем")
        print("\nОперация прервана пользователем.")
        sys.exit(1)
    except Exception as e:
        logger.critical(f"Непредвиденная ошибка: {e}")
        print(f"Произошла непредвиденная ошибка: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
