"""Генерація симетричних ключів через CSPRNG операційної системи."""

from __future__ import annotations

import platform
import secrets
from pathlib import Path

OUTPUT = Path(__file__).resolve().parent.parent / "output" / "csprng.txt"
KEY_BYTES = 32
KEY_COUNT = 4


def generate_keys(count: int, size: int) -> tuple[bytes, ...]:
    return tuple(secrets.token_bytes(size) for _ in range(count))


def render(keys: tuple[bytes, ...]) -> str:
    rows = [f"  key_{index} = {key.hex()}" for index, key in enumerate(keys, start=1)]
    sections = [
        "Експеримент: криптографічно стійкий генератор",
        f"Python {platform.python_version()}, {platform.system()} {platform.release()}",
        "API: secrets.token_bytes -> os.urandom",
        "На Linux os.urandom читає ядерний CSPRNG через getrandom(2).",
        "Користувацький seed цей API не приймає.",
        f"Довжина ключа: {KEY_BYTES * 8} біт",
        "",
        *rows,
        "",
        "Повторний запуск процесу дає інші байти: seed програми не фіксується.",
    ]
    return "\n".join(sections) + "\n"


def publish(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(text, end="")


def main() -> None:
    keys = generate_keys(KEY_COUNT, KEY_BYTES)
    if len(set(keys)) != KEY_COUNT or any(len(key) != KEY_BYTES for key in keys):
        raise RuntimeError("генератор повернув ключі однакової довжини, що збігаються між собою")
    publish(OUTPUT, render(keys))


if __name__ == "__main__":
    main()
