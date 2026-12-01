"""Порівняння двох послідовностей Mersenne Twister з однаковим seed."""

from __future__ import annotations

import random
from pathlib import Path

OUTPUT = Path(__file__).resolve().parent.parent / "output" / "prng.txt"
SEED = 20261201
COUNT = 8
SAMPLE_BOUND = 2**32


def draw(seed: int, count: int) -> tuple[int, ...]:
    generator = random.Random(seed)
    return tuple(generator.randrange(SAMPLE_BOUND) for _ in range(count))


def render(first: tuple[int, ...], second: tuple[int, ...]) -> str:
    same = first == second
    sections = [
        "Експеримент: стандартний некриптографічний PRNG",
        "API: random.Random, генератор Mersenne Twister стандартної бібліотеки Python",
        f"seed = {SEED}",
        f"Кількість значень: {COUNT}, кожне з діапазону [0, 2^32)",
        "",
        "Запуск A, одне створення генератора з цим seed:",
        "  " + " ".join(str(value) for value in first),
        "Запуск B, новий генератор з тим самим seed:",
        "  " + " ".join(str(value) for value in second),
        f"Послідовності збігаються: {'так' if same else 'ні'}",
        "",
        "Наслідок для ключів: хто знає seed, отримує ті самі байти.",
        "Алгоритм не розрахований на непередбачуваність і не накопичує ентропію ОС.",
    ]
    return "\n".join(sections) + "\n"


def publish(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(text, end="")


def main() -> None:
    first = draw(SEED, COUNT)
    second = draw(SEED, COUNT)
    if first != second:
        raise RuntimeError("однаковий seed має відтворювати послідовність")
    publish(OUTPUT, render(first, second))


if __name__ == "__main__":
    main()
