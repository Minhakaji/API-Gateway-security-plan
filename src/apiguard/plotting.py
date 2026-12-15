"""
Vẽ biểu đồ cho báo cáo và slide (ảnh PNG tĩnh, nền sáng).

Quy ước màu: dùng bảng màu phân loại cố định, màu theo đối tượng chứ không
theo thứ hạng; chữ luôn dùng màu chữ, không dùng màu của chuỗi dữ liệu.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # vẽ không cần màn hình (chạy được trên server)
import matplotlib.pyplot as plt  # noqa: E402

# Bảng màu (khớp với slide).
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#6a4ce2"]
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e6e6e6"


def _style(ax, title: str, xlabel: str = "", ylabel: str = "") -> None:
    """Áp kiểu chung: lưới mờ, bỏ khung thừa, tiêu đề mô tả nội dung."""
    ax.set_title(title, loc="left", fontsize=12, color=TEXT, fontweight="bold", pad=12)
    ax.set_xlabel(xlabel, color=TEXT_2, fontsize=10)
    ax.set_ylabel(ylabel, color=TEXT_2, fontsize=10)
    ax.tick_params(colors=TEXT_2, labelsize=9, length=0)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color("#bdbdbd")
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def grouped_bars(
    categories: list[str],
    series: dict[str, list[float]],
    title: str,
    ylabel: str,
    out: Path,
    value_fmt: str = "{:.1%}",
    ylim: tuple[float, float] | None = None,
) -> None:
    """Biểu đồ cột nhóm: mỗi nhóm là một hạng mục, mỗi cột là một chuỗi."""
    fig, ax = plt.subplots(figsize=(8, 4.2), dpi=200)
    n = len(series)
    width = 0.8 / n
    for i, (name, values) in enumerate(series.items()):
        xs = [c + (i - (n - 1) / 2) * width for c in range(len(categories))]
        bars = ax.bar(xs, values, width * 0.92, color=SERIES[i], label=name, zorder=2)
        for b, v in zip(bars, values):
            ax.text(b.get_x() + b.get_width() / 2, b.get_height(), value_fmt.format(v),
                    ha="center", va="bottom", fontsize=8, color=TEXT)
    ax.set_xticks(range(len(categories)), categories)
    if ylim:
        ax.set_ylim(*ylim)
    _style(ax, title, ylabel=ylabel)
    if n > 1:
        ax.legend(frameon=False, fontsize=9, labelcolor=TEXT, loc="upper left", bbox_to_anchor=(0, -0.12), ncol=n)
    fig.tight_layout()
    fig.savefig(out, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def score_histogram(
    normal_scores, attack_scores, threshold: float, title: str, xlabel: str, out: Path
) -> None:
    """Phân bố điểm của request bình thường và tấn công, kèm đường ngưỡng."""
    fig, ax = plt.subplots(figsize=(8, 4), dpi=200)
    hi = max(max(normal_scores, default=1), max(attack_scores, default=1))
    bins = [hi * i / 40 for i in range(41)]
    ax.hist(normal_scores, bins=bins, color=SERIES[0], alpha=0.85, label="Bình thường", zorder=2)
    ax.hist(attack_scores, bins=bins, color=SERIES[1], alpha=0.75, label="Tấn công", zorder=2)
    ax.axvline(threshold, color=TEXT, linestyle="--", linewidth=1.2)
    ax.text(threshold, ax.get_ylim()[1] * 0.95, "  ngưỡng", color=TEXT, fontsize=9, va="top")
    _style(ax, title, xlabel=xlabel, ylabel="Số request")
    ax.legend(frameon=False, fontsize=9, labelcolor=TEXT)
    fig.tight_layout()
    fig.savefig(out, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def timeline(hourly: dict[str, list[tuple]], title: str, out: Path) -> None:
    """Số lượt đăng nhập bị gắn cờ theo giờ, mỗi đường là một sự cố."""
    fig, ax = plt.subplots(figsize=(9, 4), dpi=200)
    for i, (name, points) in enumerate(hourly.items()):
        xs = [p[0] for p in points]
        ys = [p[1] for p in points]
        ax.plot(xs, ys, color=SERIES[i % len(SERIES)], linewidth=2, label=name)
    _style(ax, title, ylabel="Lượt đăng nhập bị gắn cờ / giờ")
    ax.legend(frameon=False, fontsize=8, labelcolor=TEXT, loc="upper left", bbox_to_anchor=(0, -0.15), ncol=2)
    fig.autofmt_xdate()
    fig.tight_layout()
    fig.savefig(out, bbox_inches="tight", facecolor="white")
    plt.close(fig)
