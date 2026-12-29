"""Analiza spamu w zgłoszeniach z formularza kontaktowego.

Uruchomienie: python analyze.py submissions.csv
"""

import argparse
import sys
from pathlib import Path

import pandas as pd

from charts import save_charts
from spam import (
    CAMPAIGNS,
    CHECK,
    NORMAL,
    OTHER_SPAM,
    SPAM,
    classify,
    compare_rules,
    find_sources_to_block,
    load_data,
    share_stopped_later,
)

RESULTS = Path("results")


def main() -> None:
    parser = argparse.ArgumentParser(description="Analiza spamu w formularzu")
    parser.add_argument("file", nargs="?", default="submissions.csv")
    path = parser.parse_args().file
    try:
        data = classify(load_data(path))
    except FileNotFoundError:
        sys.exit(f"Nie ma pliku {path}. Skopiuj go do tego folderu.")
    except ValueError as error:
        sys.exit(f"Nie da się wczytać pliku {path}: {error}")

    ips = find_sources_to_block(data, "ip")
    domains = find_sources_to_block(data, "domain")

    RESULTS.mkdir(exist_ok=True)
    save_list(ips, RESULTS / "blocked_ips.txt")
    save_list(domains, RESULTS / "blocked_domains.txt")
    save_charts(data, RESULTS)

    print_data_overview(data)
    print_scale(data)
    print_rules(data)
    print_campaigns(data)
    print_sources(data, ips, domains)
    print_hours(data)
    print_people_to_check(data)
    print(f"\nWykresy i listy do blokowania są w folderze {RESULTS}/\n")


def save_list(sources: pd.Series, path: Path) -> None:
    lines = "".join(f"{source}\n" for source in sources.index)
    path.write_text(lines, encoding="utf-8")


def header(text: str) -> None:
    print(f"\n{text}\n{'-' * 70}")


def number(value: int) -> str:
    return f"{value:,}".replace(",", " ")


def percent(value: float) -> str:
    return f"{value:.1%}".replace(".", ",")


def unique(values: pd.Series) -> str:
    return ", ".join(sorted(values.dropna().unique()))


def print_data_overview(data: pd.DataFrame) -> None:
    header("DANE")
    dates = data["timestamp"]
    print(
        f"Okres:              {dates.min():%d.%m.%Y} - {dates.max():%d.%m.%Y}"
    )
    print(f"Zgłoszenia:         {number(len(data))}")
    print(f"Powtórzone wiersze: {data.duplicated().sum()}")
    countries = data.groupby("ip")["country"].nunique()
    print(
        f"Adresy IP:          {len(countries)},"
        f" w tym {(countries > 1).sum()} z więcej niż jednym krajem"
    )
    print(f"Adresy e-mail:      {data['email'].nunique()}")
    empty = data.isna().sum()
    for column, count in empty[empty > 0].items():
        print(f"Puste pole:         {column} ({number(count)} razy)")


def print_scale(data: pd.DataFrame) -> None:
    header("ILE JEST SPAMU")
    for label in (SPAM, CHECK, NORMAL):
        count = (data["label"] == label).sum()
        share = percent(count / len(data))
        print(f"{label:<16}{number(count):>7}{share:>8}")

    is_spam = data["label"] == SPAM
    day = data["timestamp"].dt.day
    daily = is_spam.groupby(day).sum()
    print(
        f"\nDziennie: średnio {daily.mean():.0f} spamu,"
        f" najmniej {daily.min()}, najwięcej {daily.max()}"
    )
    print("\nDni        Zgłoszenia   Spam   Udział")
    for week, spam in is_spam.groupby((day - 1) // 7):
        days = day[spam.index]
        period = f"{days.min()}-{days.max()}"
        print(
            f"{period:<11}{number(len(spam)):>10}{spam.sum():>7}"
            f"{percent(spam.mean()):>9}"
        )


def print_rules(data: pd.DataFrame) -> None:
    header("CO BY BYŁO, GDYBY WYSTARCZAŁ JEDEN SYGNAŁ")
    print(f"{'Reguła':<38}{'złapany spam':>13}{'niesłusznie':>13}")
    for name, (spam, others) in compare_rules(data).items():
        print(f"{name:<38}{number(spam):>13}{number(others):>13}")


def print_campaigns(data: pd.DataFrame) -> None:
    header("KTO WYSYŁA SPAM")
    for name in (*CAMPAIGNS, OTHER_SPAM):
        group = data[data["group"] == name]
        if group.empty:
            continue
        hours = group["timestamp"].dt.hour
        print(f"{name}: {number(len(group))} zgłoszeń")
        print(f"  adresy IP   {unique(group['ip'])}")
        print(f"  domeny      {unique(group['domain'])}")
        print(f"  kraj        {unique(group['country'])}")
        print(f"  wejście z   {unique(group['referrer'])}")
        print(f"  program     {unique(group['user_agent'])}")
        print(f"  godziny     {hours.min()}:00-{hours.max()}:59")
        print(f"  pułapka     {number(group['trap'].sum())} razy wypełniona")
        print(f"  tematy      {unique(group['subject'])}\n")


def print_sources(
    data: pd.DataFrame, ips: pd.Series, domains: pd.Series
) -> None:
    header("CO ZABLOKOWAĆ (źródła, z których przyszedł wyłącznie spam)")
    for name, sources in (("Adres IP", ips), ("Domena", domains)):
        print(f"{name:<26}{'spam':>6}")
        for source, count in sources.items():
            print(f"{source:<26}{count:>6}")
        print()
    stopped = share_stopped_later(data)
    if pd.notna(stopped):
        print(
            "Lista adresów IP z pierwszych 7 dni zatrzymałaby"
            f" {stopped:.0%} późniejszego spamu."
        )


def print_hours(data: pd.DataFrame) -> None:
    header("GODZINY NAJWIĘKSZEJ AKTYWNOŚCI")
    hours = data["timestamp"].dt.hour
    for label in (SPAM, NORMAL):
        top = hours[data["label"] == label].value_counts().head(3)
        text = ", ".join(f"{hour}:00 ({count})" for hour, count in top.items())
        print(f"{label:<10}{text or 'brak'}")
    night = data.loc[hours < 6, "label"]
    print(
        f"W nocy, od 0:00 do 5:59: {number(len(night))} zgłoszeń,"
        f" w tym {number((night == SPAM).sum())} to spam"
    )


def print_people_to_check(data: pd.DataFrame) -> None:
    header("DO SPRAWDZENIA PRZEZ CZŁOWIEKA (nie blokować)")
    people = data[data["label"] == CHECK]
    if people.empty:
        print("brak")
    for email, group in people.groupby("email"):
        print(f"{email}, IP {unique(group['ip'])}, zgłoszeń: {len(group)}")
        print(f"  tematy: {unique(group['subject'])}")


if __name__ == "__main__":
    main()
