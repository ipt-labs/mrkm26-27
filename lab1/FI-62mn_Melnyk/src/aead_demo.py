"""Контрольний приклад AES-256-GCM: шифрування, розшифрування і відхилення підміни."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OUTPUT = Path(__file__).resolve().parent.parent / "output" / "aead.txt"
PLAINTEXT = "Тестове повідомлення лабораторної роботи №1".encode()
ASSOCIATED_DATA = b"lab1-aead"
KEY_BITS = 256
NONCE_LENGTH = 12
TAG_LENGTH = 16


@dataclass(frozen=True)
class SealedMessage:
    key: bytes
    nonce: bytes
    associated_data: bytes
    plaintext: bytes
    body: bytes
    tag: bytes

    @property
    def ciphertext(self) -> bytes:
        return self.body + self.tag


@dataclass(frozen=True)
class TamperCheck:
    body: bytes
    rejected: bool
    error_name: str | None


def seal(plaintext: bytes, associated_data: bytes) -> SealedMessage:
    key = AESGCM.generate_key(bit_length=KEY_BITS)
    nonce = os.urandom(NONCE_LENGTH)
    sealed = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    body, tag = sealed[:-TAG_LENGTH], sealed[-TAG_LENGTH:]
    return SealedMessage(key, nonce, associated_data, plaintext, body, tag)


def open_message(message: SealedMessage) -> bytes:
    return AESGCM(message.key).decrypt(
        message.nonce,
        message.ciphertext,
        message.associated_data,
    )


def tamper_first_byte(message: SealedMessage) -> TamperCheck:
    altered = bytearray(message.ciphertext)
    altered[0] ^= 0x01
    try:
        AESGCM(message.key).decrypt(message.nonce, bytes(altered), message.associated_data)
    except InvalidTag:
        return TamperCheck(bytes(altered[:-TAG_LENGTH]), rejected=True, error_name="InvalidTag")
    return TamperCheck(bytes(altered[:-TAG_LENGTH]), rejected=False, error_name=None)


def format_field(label: str, data: bytes, width: int = 64) -> str:
    encoded = data.hex()
    chunks = [encoded[index : index + width] for index in range(0, len(encoded), width)]
    head, *tail = chunks
    rows = [f"  {label} = {head}"]
    rows.extend(f"    {chunk}" for chunk in tail)
    return "\n".join(rows)


def render(message: SealedMessage, opened: bytes, tamper: TamperCheck) -> str:
    sections = [
        "Експеримент: симетричне автентифіковане шифрування AES-256-GCM",
        f"Бібліотека: cryptography {cryptography.__version__}",
        f"Криптографічний бекенд: {backend.openssl_version_text()}",
        "",
        "Крок 1. Генерація ключа",
        "  API: AESGCM.generate_key(bit_length=256)",
        "  Джерело випадковості: os.urandom, тобто CSPRNG операційної системи.",
        f"  Довжина ключа: {len(message.key) * 8} біт",
        format_field("key", message.key),
        "  Це ефемерний тестовий ключ. У прикладній системі його не друкують.",
        "",
        "Крок 2. Шифрування",
        f"  Відкритий текст: {message.plaintext.decode()}",
        f"  AAD (автентифікується, але не шифрується): {message.associated_data.decode()}",
        "  nonce: 96 біт, згенерований окремо від ключа і передається у відкритому вигляді.",
        format_field("nonce", message.nonce),
        format_field(f"ciphertext ({len(message.body)} байт)", message.body),
        format_field(f"tag ({len(message.tag)} байт)", message.tag),
        "",
        "Крок 3. Розшифрування незміненого повідомлення",
        f"  Відновлений текст: {opened.decode()}",
        f"  Збіг з оригіналом: {'так' if opened == message.plaintext else 'ні'}",
        "",
        "Крок 4. Зміна одного байта ciphertext",
        "  Змінений байт: індекс 0, операція XOR 0x01",
        format_field("змінений ciphertext", tamper.body),
        f"  Результат: відхилено, виняток {tamper.error_name}",
        "  Відкритий текст не повернуто.",
    ]
    return "\n".join(sections) + "\n"


def publish(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(text, end="")


def main() -> None:
    message = seal(PLAINTEXT, ASSOCIATED_DATA)
    opened = open_message(message)
    if opened != PLAINTEXT:
        raise RuntimeError("розшифрований текст не збігається з оригіналом")

    tamper = tamper_first_byte(message)
    if not tamper.rejected:
        raise RuntimeError("змінений ciphertext не мав розшифруватись")

    publish(OUTPUT, render(message, opened, tamper))


if __name__ == "__main__":
    main()
