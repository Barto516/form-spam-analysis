"""Wykresy do analizy. Liczby w tytułach zawsze pochodzą z danych."""

from pathlib import Path

import matplotlib
import pandas as pd
from matplotlib import pyplot as plt

from spam import CHECK, MIN_HUMAN_SECONDS, NORMAL, SPAM, find_sources_to_block

# Kolor należy do rodzaju zgłoszenia, więc jest ten sam na każdym wykresie
COLORS = {SPAM: "#f47230", CHECK: "#00b894", NORMAL: "#257de0"}
GRAY = "#666666"
DASHED = {"color": GRAY, "linewidth": 1.5, "linestyle": (0, (6, 4))}
LEGEND = {"loc": "lower right", "bbox_to_anchor": (1, 0.98), "ncols": 3}

matplotlib.use("Agg")
plt.rcParams.update(
    {
        "font.sans-serif": ["Arial", "DejaVu Sans"],
        "font.size": 11,
        "text.color": "#191919",
        "axes.labelcolor": GRAY,
        "axes.titlecolor": GRAY,
        "axes.titlelocation": "left",
        "axes.titlesize": 11,
        "axes.edgecolor": "#c2c2c2",
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.axisbelow": True,
        "grid.color": "#e7e7e7",
        "xtick.color": GRAY,
        "ytick.color": GRAY,
        "legend.frameon": False,
        "figure.constrained_layout.use": True,
        "savefig.dpi": 150,
    }
)


def save_charts(data: pd.DataFrame, folder: Path) -> None:
    charts = {
        "1_dni.png": draw_days(data),
        "2_godziny.png": draw_hours(data),
        "3_czas_i_dlugosc.png": draw_time_and_length(data),
        "4_adresy_ip.png": draw_sources(data),
    }
    for name, figure in charts.items():
        figure.savefig(folder / name)
        plt.close(figure)


def new_chart(
    title: str, height: float, rows: int = 1
) -> tuple[plt.Figure, plt.Axes]:
    figure, axes = plt.subplots(
        rows, sharex=True, sharey=True, figsize=(10, height)
    )
    figure.suptitle(title, x=0.01, ha="left", size=15, weight="bold")
    return figure, axes


def draw_days(data: pd.DataFrame) -> plt.Figure:
    days = data.groupby([data["timestamp"].dt.day, "label"]).size()
    days = days.unstack(fill_value=0).reindex(columns=COLORS, fill_value=0)
    spam = days[SPAM]
    figure, axes = new_chart(
        f"Spam dzień po dniu: od {spam.min()} do {spam.max()} zgłoszeń",
        height=5,
    )
    bottom = 0
    for label, color in COLORS.items():
        axes.bar(
            days.index,
            days[label],
            bottom=bottom,
            width=0.75,
            color=color,
            edgecolor="white",
            label=label,
        )
        bottom += days[label]
    axes.axhline(spam.mean(), **DASHED)
    axes.annotate(
        f"spam: średnio\n{spam.mean():.0f} dziennie",
        (1.01, spam.mean()),
        xycoords=("axes fraction", "data"),
        va="center",
    )
    axes.set_title("liczba zgłoszeń każdego dnia")
    axes.set_xlabel("dzień miesiąca")
    axes.set_xticks([1, 5, 10, 15, 20, 25, 30])
    axes.set_xlim(0.3, 31.7)
    axes.grid(axis="y")
    axes.legend(**LEGEND)
    return figure


def draw_hours(data: pd.DataFrame) -> plt.Figure:
    hours = pd.crosstab(
        data["timestamp"].dt.hour, data["group"], normalize="columns"
    )
    hours = hours.reindex(range(24), fill_value=0) * 100
    sizes = data.groupby("label")["group"].value_counts()
    groups = [
        (group, size, COLORS[label])
        for label in COLORS
        for (kind, group), size in sizes.items()
        if kind == label
    ]
    figure, _ = new_chart(
        "O jakich godzinach piszą boty, a o jakich ludzie",
        height=max(4, 1.6 * len(groups)),
        rows=len(groups),
    )
    for axes, (group, size, color) in zip(figure.axes, groups, strict=True):
        axes.bar(hours.index, hours[group], width=0.75, color=color)
        axes.set_title(f"{group}: {size} zgłoszeń")
        axes.grid(axis="y")
    axes.set_xlabel("godzina")
    axes.set_xticks(range(0, 24, 2))
    figure.supylabel("% zgłoszeń danej grupy", size=11, color=GRAY)
    return figure


def draw_time_and_length(data: pd.DataFrame) -> plt.Figure:
    times = data.groupby("label")["form_fill_time_sec"].agg(["min", "max"])
    ranges = [
        f"{label} {times.at[label, 'min']}-{times.at[label, 'max']} s"
        for label in COLORS
        if label in times.index
    ]
    figure, axes = new_chart(
        f"Czas wypełniania: {', '.join(ranges)}", height=5.5
    )
    for label, color in COLORS.items():
        part = data[data["label"] == label]
        axes.scatter(
            part["form_fill_time_sec"],
            part["message_length"],
            s=14,
            alpha=0.45,
            linewidths=0,
            color=color,
            label=label,
        )
    axes.axvline(MIN_HUMAN_SECONDS, **DASHED)
    axes.annotate(
        f" granica: {MIN_HUMAN_SECONDS} s",
        (MIN_HUMAN_SECONDS, 0.95),
        xycoords=("data", "axes fraction"),
    )
    axes.set_title("każda kropka to jedno zgłoszenie")
    axes.set_xlabel("czas wypełniania w sekundach (skala logarytmiczna)")
    axes.set_ylabel("długość wiadomości w znakach")
    axes.set_xscale("log")
    seconds = [1, 2, 5, 10, 30, 60, 120, 300, 600]
    axes.set_xticks(seconds, seconds)
    axes.minorticks_off()
    axes.grid()
    legend = axes.legend(markerscale=2, **LEGEND)
    for dot in legend.legend_handles:
        dot.set_alpha(1)
    return figure


def draw_sources(data: pd.DataFrame) -> plt.Figure:
    """Porównaj adresy botów z klientami.

    Adres IP klienta to dane osobowe, dlatego klienci są bez numerów.
    """
    blocked = find_sources_to_block(data, "ip")
    rows = [(ip, count, SPAM) for ip, count in blocked.items()]
    for label, name in (
        (CHECK, "klient do sprawdzenia"),
        (NORMAL, "najaktywniejszy zwykły adres"),
    ):
        counts = data.loc[data["label"] == label, "ip"].value_counts()
        if not counts.empty:
            rows.append((name, counts.max(), label))
    bars = pd.DataFrame(rows, columns=["name", "count", "label"])
    bars = bars.sort_values("count", ignore_index=True)

    figure, axes = new_chart(
        f"Adresy IP, które wysyłają wyłącznie spam: {len(blocked)}",
        height=4.5,
    )
    for label, color in COLORS.items():
        part = bars[bars["label"] == label]
        drawn = axes.barh(
            part.index, part["count"], height=0.65, color=color, label=label
        )
        axes.bar_label(drawn, padding=4)
    axes.set_title("liczba zgłoszeń z jednego adresu IP")
    axes.set_yticks(bars.index, bars["name"])
    axes.set_xticks([])
    axes.spines["bottom"].set_visible(False)
    axes.legend(**LEGEND)
    return figure
