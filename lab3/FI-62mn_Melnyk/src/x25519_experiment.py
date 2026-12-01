"""Узгодження спільного секрету X25519 і виведення з нього ключа AES-256."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

OUTPUT = Path(__file__).resolve().parent.parent / "output" / "x25519.txt"
KEY_INFO = b"lab3-x25519"
SHARED_SECRET_LENGTH = 32
AES_KEY_LENGTH = 32


@dataclass(frozen=True)
class Agreement:
    alice_public: bytes
    bob_public: bytes
    alice_shared: bytes
    bob_shared: bytes
    alice_key: bytes
    bob_key: bytes

    @property
    def secrets_match(self) -> bool:
        return self.alice_shared == self.bob_shared

    @property
    def keys_match(self) -> bool:
        return self.alice_key == self.bob_key


def public_bytes(public_key: X25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def derive_aes_key(shared_secret: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_LENGTH,
        salt=None,
        info=KEY_INFO,
    ).derive(shared_secret)


def agree() -> Agreement:
    alice = X25519PrivateKey.generate()
    bob = X25519PrivateKey.generate()
    alice_shared = alice.exchange(bob.public_key())
    bob_shared = bob.exchange(alice.public_key())
    return Agreement(
        public_bytes(alice.public_key()),
        public_bytes(bob.public_key()),
        alice_shared,
        bob_shared,
        derive_aes_key(alice_shared),
        derive_aes_key(bob_shared),
    )


def render(result: Agreement) -> str:
    sections = [
        "Експеримент: узгодження спільного секрету X25519",
        f"Бібліотека: cryptography {cryptography.__version__}",
        "Закриті ключі у вивід не друкуються.",
        "",
        "Крок 1–2. Alice і Bob незалежно генерують пари ключів",
        f"  public_key_Alice = {result.alice_public.hex()}",
        f"  public_key_Bob = {result.bob_public.hex()}",
        "",
        "Крок 3. Між сторонами передано лише відкриті ключі",
        "  Alice отримує public_key_Bob",
        "  Bob отримує public_key_Alice",
        "",
        "Крок 4–5. Кожна сторона рахує спільний секрет локально",
        f"  shared_Alice = {result.alice_shared.hex()}",
        f"  shared_Bob = {result.bob_shared.hex()}",
        f"  Секрети збігаються: {'так' if result.secrets_match else 'ні'}",
        "",
        "Похідний ключ AES-256 через HKDF-SHA256, info = lab3-x25519",
        f"  aes_key_Alice = {result.alice_key.hex()}",
        f"  aes_key_Bob = {result.bob_key.hex()}",
        f"  Похідні ключі збігаються: {'так' if result.keys_match else 'ні'}",
        "",
        "Сам спільний секрет мережею не передавався.",
    ]
    return "\n".join(sections) + "\n"


def publish(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(text, end="")


def main() -> None:
    result = agree()
    if len(result.alice_shared) != SHARED_SECRET_LENGTH:
        raise RuntimeError("спільний секрет X25519 має містити 32 байти")
    if not result.secrets_match:
        raise RuntimeError("Alice і Bob отримали різні спільні секрети")
    if not result.keys_match:
        raise RuntimeError("HKDF дав різні ключі з одного секрету")
    publish(OUTPUT, render(result))


if __name__ == "__main__":
    main()
