"""Render the README's performance tables from compare.py's results.

compare.py --readme writes everything between the README's benchmark markers
from here, so that part of the README is never edited by hand.
"""

START, END = "<!-- benchmark:start -->", "<!-- benchmark:end -->"
OURS, OTHERS = "wsrs", ("websockets", "wsproto")
LOWER_IS_BETTER = {"P50 µs", "P99 µs", "KiB/connection"}
ECHOES = ("echo, 16 B text", "echo, 1 KiB text", "echo, 1 KiB text, compressed")
MESSAGES = (*ECHOES, "echo, 16 B text, 100 at once")
TRANSFERS = (
    "1 MiB binary, client to server",
    "1 MiB binary, server to client",
    "1 MiB text, client to server",
)
# One table per dimension, so each compares like with like:
# (title, lower is better, [(scenario, metric, row label)]).
TABLES = [
    (
        "Messages per second",
        False,
        [(name, "messages/s", name) for name in MESSAGES],
    ),
    (
        "Bulk transfer, Gbit/s",
        False,
        [(name, "Gbit/s", name) for name in TRANSFERS],
    ),
    (
        "Echo latency, µs",
        True,
        [
            (name, metric, f"{metric.split()[0]}, {name}")
            for name in ECHOES
            for metric in ("P50 µs", "P99 µs")
        ],
    ),
    (
        "Memory per idle connection, KiB",
        True,
        [("idle connections", "KiB/connection", "")],
    ),
]
# The README shows the first tables; the rest fold under this summary.
SHOWN = 2
SUMMARY = "Echo latency and memory"


def number(value: float) -> str:
    return f"{value:,.0f}" if value >= 100 else f"{value:#.3g}"


def advantage(row: dict, other: str) -> str:
    """How many times better wsrs does than ``other``, or the reverse."""
    ratio = row[OURS] / row[other]
    if row["metric"] in LOWER_IS_BETTER:
        ratio = 1 / ratio
    # Where the other library does better, name it and invert the ratio.
    name = "" if ratio >= 1 else f"{other} "
    return f"{name}{max(ratio, 1 / ratio):.1f}\N{MULTIPLICATION SIGN}"


def table(title: str, lower: bool, rows: list[tuple[str, dict]]) -> list[str]:
    stacks = [stack for stack in (OURS, *OTHERS) if stack in rows[0][1]]
    compared = [other for other in OTHERS if OURS in stacks and other in stacks]
    header = ["", *stacks, *(f"vs {other}" for other in compared)]
    lines = [
        f"**{title}** ({'lower' if lower else 'higher'} is better)",
        "",
        "| " + " | ".join(header) + " |",
        "|---|" + "---:|" * (len(header) - 1),
    ]
    for label, row in rows:
        cells = [number(row[stack]) for stack in stacks]
        cells += [advantage(row, other) for other in compared]
        lines.append(f"| {label or 'WebSocket'} | " + " | ".join(cells) + " |")
    return [*lines, ""]


def environment_line(env: dict) -> str:
    python = f"{env['implementation']} {env['python']}"
    if env["free_threaded"]:
        python += " free-threaded"
    parts = [
        *(f"{name} {version}" for name, version in env["versions"].items()),
        python,
        env["cpu"],
        env["os"],
        env["date"],
    ]
    return f"_Environment: {' · '.join(parts)}_"


def render(results: dict) -> str:
    """Return the Markdown tables and environment line for ``results``."""
    found = {(r["scenario"], r["metric"]): r for r in results["results"]}
    tables = []
    for title, lower, entries in TABLES:
        rows = [
            (label, found[scenario, metric])
            for scenario, metric, label in entries
            if (scenario, metric) in found
        ]
        tables.append(table(title, lower, rows) if rows else [])
    lines = [line for lines in tables[:SHOWN] for line in lines]
    if folded := [line for lines in tables[SHOWN:] for line in lines]:
        lines += ["<details>", f"<summary>{SUMMARY}</summary>", "", *folded]
        lines += ["</details>", ""]
    return "\n".join([*lines, environment_line(results["environment"])]) + "\n"


def replace_marked(document: str, section: str) -> str:
    """Return ``document`` with the text between the markers replaced."""
    before, start, rest = document.partition(START)
    _, end, after = rest.partition(END)
    if not start or not end:
        raise ValueError(f"{START} and {END} not found")
    return f"{before}{START}\n\n{section}\n{END}{after}"
