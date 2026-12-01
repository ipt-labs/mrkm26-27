"""Контрольний приклад Ed25519: підпис, перевірка і відхилення зміненого повідомлення."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

OUTPUT = Path(__file__).resolve().parent.parent / "output" / "sign.txt"
MESSAGE = "Тестове повідомлення для цифрового підпису".encode()
PUBLIC_KEY_LENGTH = 32
SIGNATURE_LENGTH = 64


@dataclass(frozen=True)
class SignedMessage:
    public_key: bytes
    message: bytes
    signature: bytes


def public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def sign(message: bytes) -> tuple[Ed25519PublicKey, SignedMessage]:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    signed = SignedMessage(public_bytes(public_key), message, private_key.sign(message))
    return public_key, signed


def accepted(public_key: Ed25519PublicKey, signature: bytes, message: bytes) -> bool:
    try:
        public_key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


def flip_last_byte(message: bytes) -> bytes:
    altered = bytearray(message)
    altered[-1] ^= 0x01
    return bytes(altered)


def format_field(label: str, data: bytes, width: int = 64) -> str:
    encoded = data.hex()
    chunks = [encoded[index : index + width] for index in range(0, len(encoded), width)]
    head, *tail = chunks
    rows = [f"  {label} = {head}"]
    rows.extend(f"    {chunk}" for chunk in tail)
    return "\n".join(rows)


def render(signed: SignedMessage, altered: bytes) -> str:
    sections = [
        "Експеримент: цифровий підпис Ed25519",
        f"Бібліотека: cryptography {cryptography.__version__}",
        "",
        "Крок 1. Генерація пари ключів",
        "  API: Ed25519PrivateKey.generate()",
        "  Закритий ключ у вивід не друкується.",
        f"  Довжина відкритого ключа: {len(signed.public_key) * 8} біт",
        format_field("public_key", signed.public_key),
        "",
        "Крок 2. Створення підпису",
        f"  Повідомлення: {signed.message.decode()}",
        f"  Довжина підпису: {len(signed.signature)} байт",
        format_field("signature", signed.signature),
        "",
        "Крок 3. Перевірка підпису відповідним відкритим ключем",
        "  Результат: підпис прийнято",
        "",
        "Крок 4. Перевірка після зміни повідомлення",
        f"  Змінене повідомлення: {altered.decode()}",
        "  Результат: відхилено, виняток InvalidSignature",
    ]
    return "\n".join(sections) + "\n"


def publish(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(text, end="")


def main() -> None:
    public_key, signed = sign(MESSAGE)
    if len(signed.public_key) != PUBLIC_KEY_LENGTH or len(signed.signature) != SIGNATURE_LENGTH:
        raise RuntimeError("неочікуваний розмір ключа або підпису Ed25519")
    if not accepted(public_key, signed.signature, MESSAGE):
        raise RuntimeError("дійсний підпис відхилено")

    altered = flip_last_byte(MESSAGE)
    altered_ok = accepted(public_key, signed.signature, altered)
    if altered_ok:
        raise RuntimeError("підпис зміненого повідомлення не мав пройти перевірку")

    publish(OUTPUT, render(signed, altered))


if __name__ == "__main__":
    main()
