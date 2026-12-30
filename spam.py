"""Wczytanie danych, definicja spamu i szukanie jego źródeł."""

import pandas as pd

COLUMNS = {
    "timestamp",
    "ip",
    "email",
    "subject",
    "message_length",
    "country",
    "user_agent",
    "referrer",
    "form_fill_time_sec",
    "honeypot_field",
}

# W danych nie ma ani jednego zgłoszenia między 8. a 30. sekundą,
# więc każda granica z tego przedziału daje ten sam wynik
MIN_HUMAN_SECONDS = 10

# Jeden sygnał może mieć niewinne wyjaśnienie, dwa naraz już nie
SIGNALS_FOR_SPAM = 2

# Kilka wiadomości to za mało, żeby blokować adres
MIN_SPAM_TO_BLOCK = 10

SPAM = "spam"
CHECK = "do sprawdzenia"
NORMAL = "zwykłe"

SIGNALS = {
    "trap": "wypełniona pułapka",
    "too_fast": f"czas poniżej {MIN_HUMAN_SECONDS} s",
    "odd_browser": "skrypt lub stara przeglądarka",
}

# Czego chce nadawca: słowa, po których poznajemy temat wiadomości
CAMPAIGNS = {
    "Reklamy": "offer|money|deals|cheap",
    "SEO": "seo|google|guest post",
    "Phishing": "account|security",
}
OTHER_SPAM = "Inny spam"


def load_data(path: str) -> pd.DataFrame:
    data = pd.read_csv(path)
    missing = COLUMNS - set(data.columns)
    if missing:
        raise ValueError(f"brakuje kolumn: {', '.join(sorted(missing))}")
    if data.empty:
        raise ValueError("w pliku nie ma żadnych zgłoszeń")
    data["timestamp"] = pd.to_datetime(data["timestamp"])
    if data["timestamp"].dt.to_period("M").nunique() > 1:
        raise ValueError("w pliku są dane z więcej niż jednego miesiąca")
    data["domain"] = data["email"].str.split("@").str[-1]
    return data


def classify(data: pd.DataFrame) -> pd.DataFrame:
    """Policz sygnały bota i nadaj każdemu zgłoszeniu etykietę.

    Adres IP, domena, kraj i temat celowo nie są sygnałami. Dzięki temu
    listy do blokowania są wynikiem analizy, a nie jej założeniem.
    """
    browser = data["user_agent"].fillna("")
    is_script = ~browser.str.startswith("Mozilla/")
    is_old = browser.str.contains("MSIE")
    data = data.assign(
        trap=data["honeypot_field"].notna(),
        too_fast=data["form_fill_time_sec"] < MIN_HUMAN_SECONDS,
        odd_browser=is_script | is_old,
    )
    data["signals"] = data[list(SIGNALS)].sum(axis=1)

    data["label"] = NORMAL
    data.loc[data["signals"] > 0, "label"] = CHECK
    data.loc[data["signals"] >= SIGNALS_FOR_SPAM, "label"] = SPAM
    return name_campaigns(data)


def name_campaigns(data: pd.DataFrame) -> pd.DataFrame:
    """Podziel spam na kampanie według tematu wiadomości."""
    is_spam = data["label"] == SPAM
    data["group"] = data["label"].mask(is_spam, OTHER_SPAM)
    for name, words in CAMPAIGNS.items():
        matches = data["subject"].str.contains(words, case=False, na=False)
        data.loc[is_spam & matches, "group"] = name
    return data


def compare_rules(data: pd.DataFrame) -> dict[str, tuple[int, int]]:
    """Sprawdź, ile spamu i ile innych zgłoszeń złapie każda reguła."""
    is_spam = data["label"] == SPAM
    rules = {f"tylko {name}": data[key] for key, name in SIGNALS.items()}
    rules[f"co najmniej {SIGNALS_FOR_SPAM} sygnały"] = is_spam
    return {
        name: (int((caught & is_spam).sum()), int((caught & ~is_spam).sum()))
        for name, caught in rules.items()
    }


def find_sources_to_block(data: pd.DataFrame, column: str) -> pd.Series:
    """Znajdź źródła, z których przyszedł spam i nic poza spamem."""
    is_spam = data["label"] == SPAM
    spam = data.loc[is_spam, column].value_counts()
    others = data.loc[~is_spam, column]
    return spam[(spam >= MIN_SPAM_TO_BLOCK) & ~spam.index.isin(others)]


def share_stopped_later(data: pd.DataFrame, days: int = 7) -> float:
    """Jaką część późniejszego spamu zatrzyma lista z pierwszych dni?"""
    day = data["timestamp"].dt.day
    blocked = find_sources_to_block(data[day <= days], "ip").index
    later_spam = data[(day > days) & (data["label"] == SPAM)]
    return later_spam["ip"].isin(blocked).mean()
