"""Ed25519: перевірка справжнього підпису, зміненого повідомлення і чужого ключа."""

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

OUTPUT = Path(__file__).resolve().parent.parent / "output" / "signature.txt"
MESSAGE = "Документ №3: тестове повідомлення для підпису".encode()


@dataclass(frozen=True)
class SignatureCheck:
    public_key: bytes
    message: bytes
    accepted: bool


def public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def verify(public_key: Ed25519PublicKey, signature: bytes, message: bytes) -> SignatureCheck:
    try:
        public_key.verify(signature, message)
    except InvalidSignature:
        return SignatureCheck(public_bytes(public_key), message, accepted=False)
    return SignatureCheck(public_bytes(public_key), message, accepted=True)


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


def outcome(check: SignatureCheck) -> str:
    if check.accepted:
        return "підпис прийнято"
    return "відхилено, виняток InvalidSignature"


def render(
    signer_public: bytes,
    signature: bytes,
    valid: SignatureCheck,
    altered: SignatureCheck,
    other: SignatureCheck,
) -> str:
    sections = [
        "Експеримент: цифровий підпис Ed25519",
        f"Бібліотека: cryptography {cryptography.__version__}",
        "Закриті ключі у вивід не друкуються.",
        "",
        "Крок 1–2. Пара ключів підписувача і тестове повідомлення",
        format_field("public_key_signer", signer_public),
        f"  повідомлення = {MESSAGE.decode()}",
        "",
        "Крок 3. Підпис закритим ключем",
        format_field("signature", signature),
        "",
        "Крок 4. Перевірка відкритим ключем підписувача",
        f"  Результат: {outcome(valid)}",
        "",
        "Крок 5. Те саме повідомлення змінено на один байт",
        f"  змінене повідомлення = {altered.message.decode()}",
        f"  Результат: {outcome(altered)}",
        "",
        "Крок 6. Перевірка іншим відкритим ключем",
        format_field("public_key_other", other.public_key),
        f"  Результат: {outcome(other)}",
    ]
    return "\n".join(sections) + "\n"


def publish(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(text, end="")


def main() -> None:
    signer = Ed25519PrivateKey.generate()
    signer_public = signer.public_key()
    signature = signer.sign(MESSAGE)

    valid = verify(signer_public, signature, MESSAGE)
    altered = verify(signer_public, signature, flip_last_byte(MESSAGE))
    other_key = Ed25519PrivateKey.generate().public_key()
    other = verify(other_key, signature, MESSAGE)

    if not valid.accepted:
        raise RuntimeError("дійсний підпис відхилено")
    if altered.accepted:
        raise RuntimeError("змінене повідомлення не мало пройти перевірку")
    if other.accepted:
        raise RuntimeError("чужий відкритий ключ не мав прийняти підпис")

    publish(OUTPUT, render(public_bytes(signer_public), signature, valid, altered, other))


if __name__ == "__main__":
    main()
