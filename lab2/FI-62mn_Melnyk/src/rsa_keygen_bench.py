"""Спостереження часу генерації RSA-2048 і RSA-4096."""

from __future__ import annotations

import platform
import statistics
import time
from dataclasses import dataclass
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from cryptography.hazmat.primitives.asymmetric import rsa

OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"
RUNS = 4
KEY_SIZES = (2048, 4096)
PUBLIC_EXPONENT = 65537


@dataclass(frozen=True)
class KeygenSample:
    bits: int
    times: tuple[float, ...]

    @property
    def minimum(self) -> float:
        return min(self.times)

    @property
    def median(self) -> float:
        return float(statistics.median(self.times))

    @property
    def maximum(self) -> float:
        return max(self.times)


def cpu_model() -> str:
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8")
    except OSError:
        return platform.processor() or "невідомий процесор"
    for line in cpuinfo.splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return platform.processor() or "невідомий процесор"


def time_keygen(bits: int) -> float:
    started = time.perf_counter()
    key = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)
    elapsed = time.perf_counter() - started
    modulus_bits = key.public_key().public_numbers().n.bit_length()
    if modulus_bits != bits:
        raise RuntimeError(f"RSA-{bits}: модуль має {modulus_bits} біт")
    return elapsed


def measure(bits: int, runs: int) -> KeygenSample:
    return KeygenSample(bits, tuple(time_keygen(bits) for _ in range(runs)))


def render(samples: tuple[KeygenSample, ...]) -> str:
    by_size = {sample.bits: sample for sample in samples}
    sections = [
        "Експеримент: генерація пар ключів RSA",
        "API: cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        f"Публічна експонента: {PUBLIC_EXPONENT}",
        f"Запусків на кожну довжину: {RUNS}",
        f"Процесор: {cpu_model()}",
        "Вимірювання стінного часу одного виклику, без статистичного прогріву.",
        "Матеріал ключів у вивід не друкується.",
        "",
    ]
    for sample in samples:
        sections.append(f"RSA-{sample.bits}")
        sections.extend(
            f"  запуск {index}: {elapsed:.3f} с"
            for index, elapsed in enumerate(sample.times, start=1)
        )
        sections.extend(
            [
                f"  мінімум: {sample.minimum:.3f} с",
                f"  медіана: {sample.median:.3f} с",
                f"  максимум: {sample.maximum:.3f} с",
                "",
            ]
        )
    ratio = by_size[4096].median / by_size[2048].median
    sections.append(f"Відношення медіан 4096/2048: {ratio:.2f}")
    return "\n".join(sections) + "\n"


def write_figure(samples: tuple[KeygenSample, ...], path: Path) -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.labelsize": 11,
            "xtick.labelsize": 10,
            "ytick.labelsize": 10,
            "legend.fontsize": 10,
        }
    )
    figure, axis = plt.subplots(figsize=(7.2, 4.2))
    positions = list(range(1, RUNS + 1))
    width = 0.36
    colors = {2048: "#24577a", 4096: "#c47b2b"}
    for offset, sample in zip((-width / 2, width / 2), samples, strict=True):
        bars = axis.bar(
            [position + offset for position in positions],
            sample.times,
            width=width,
            label=f"RSA-{sample.bits}",
            color=colors[sample.bits],
        )
        for bar, value in zip(bars, sample.times, strict=True):
            axis.annotate(
                f"{value:.2f}",
                xy=(bar.get_x() + bar.get_width() / 2, bar.get_height()),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8,
            )
    peak = max(sample.maximum for sample in samples)
    axis.set_xlabel("Номер запуску")
    axis.set_ylabel("Час генерації, с")
    axis.set_xticks(positions)
    axis.set_ylim(0, peak * 1.18)
    axis.legend(frameon=False)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.tight_layout()
    figure.savefig(path)
    figure.savefig(path.with_suffix(".png"), dpi=160)
    plt.close(figure)


def publish(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(text, end="")


def main() -> None:
    samples = tuple(measure(bits, RUNS) for bits in KEY_SIZES)
    publish(OUTPUT_DIR / "rsa_times.txt", render(samples))
    write_figure(samples, OUTPUT_DIR / "rsa_keygen_time.pdf")


if __name__ == "__main__":
    main()
