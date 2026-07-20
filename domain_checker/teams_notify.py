"""Format and (optionally) post match batches to Microsoft Teams."""

from __future__ import annotations

from typing import Any, Iterable


def chunked(items: list[Any], size: int = 10) -> Iterable[list[Any]]:
    if size < 1:
        raise ValueError("size must be >= 1")
    for i in range(0, len(items), size):
        yield items[i : i + size]


def format_alert_card(batch: list[dict[str, Any]], batch_index: int, total_batches: int) -> dict:
    """
    Adaptive Card payload for a Teams Incoming Webhook / Bot.

    Keep fields short — analysts scan 10 rows at a time.
    """
    facts = []
    for row in batch:
        label = row.get("Suspicious Domain", "?")
        value = (
            f"≈ {row.get('Closest Legit Domain', '')} "
            f"({row.get('Similarity %', '?')}%) "
            f"| Alive={row.get('Alive', '')} "
            f"| Parked={row.get('Parked', '')} "
            f"| KW={row.get('Keyword Match') or '-'} "
            f"| Leet={row.get('Leetspeak', '')} "
            f"| HG={row.get('Homoglyph', '')} "
            f"| TLD={row.get('TLD Swap', '')}"
        )
        facts.append({"title": label, "value": value})

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": f"Domain lookalike alerts ({batch_index}/{total_batches})",
                            "weight": "Bolder",
                            "size": "Medium",
                        },
                        {
                            "type": "FactSet",
                            "facts": facts,
                        },
                    ],
                },
            }
        ],
    }


def build_teams_batches(results: list[dict[str, Any]], batch_size: int = 10) -> list[dict]:
    batches = list(chunked(results, batch_size))
    total = len(batches) or 1
    return [
        format_alert_card(batch, i + 1, total)
        for i, batch in enumerate(batches)
    ]


async def post_to_teams_webhook(webhook_url: str, payloads: list[dict]) -> None:
    """Post Adaptive Card batches to a Teams Incoming Webhook URL."""
    import aiohttp

    async with aiohttp.ClientSession() as session:
        for payload in payloads:
            async with session.post(webhook_url, json=payload) as resp:
                resp.raise_for_status()
