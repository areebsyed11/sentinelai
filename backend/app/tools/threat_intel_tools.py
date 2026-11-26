"""Read-only Threat Intelligence tools: ChromaDB RAG (MITRE ATT&CK + CVE) and local IOC reputation lookup."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.data.seed_data import load_dataset
from app.rag.knowledge_base import get_knowledge_base


def query_mitre_attack_rag(query: str, top_k: int = 5) -> Dict[str, Any]:
    """Retrieve relevant MITRE ATT&CK techniques from ChromaDB vector store."""
    kb = get_knowledge_base()
    hits = kb.search(query=query, top_k=top_k, source_type="mitre_attack")
    return {
        "tool": "query_mitre_attack_rag",
        "query": query,
        "embedding_backend": kb.embedding_backend,
        "count": len(hits),
        "evidence_ids": [h["doc_id"] for h in hits],
        "results": hits,
    }


def query_cve_rag(query: str, explicit_cve_ids: Optional[List[str]] = None, top_k: int = 4) -> Dict[str, Any]:
    """Retrieve relevant CVE vulnerability records via ChromaDB RAG plus exact CVE ID lookup."""
    kb = get_knowledge_base()
    results_by_id: Dict[str, Dict[str, Any]] = {}

    for cve_id in explicit_cve_ids or []:
        exact = kb.lookup_by_id(cve_id)
        if exact and exact["source_type"] == "cve":
            results_by_id[exact["doc_id"]] = exact

    semantic_hits = kb.search(query=query, top_k=top_k, source_type="cve")
    for hit in semantic_hits:
        if hit["doc_id"] not in results_by_id:
            results_by_id[hit["doc_id"]] = hit

    results = list(results_by_id.values())[: max(top_k, len(explicit_cve_ids or []))]
    return {
        "tool": "query_cve_rag",
        "query": query,
        "embedding_backend": kb.embedding_backend,
        "count": len(results),
        "evidence_ids": [r["doc_id"] for r in results],
        "results": results,
    }


def lookup_ioc_reputation(indicators: List[str]) -> Dict[str, Any]:
    """Check IP addresses and domains against the local synthetic/public-format IOC threat feed & allowlist."""
    feed = load_dataset("ioc_feed")
    normalized = {i.strip().lower() for i in indicators if i and i.strip()}

    matches: List[Dict[str, Any]] = []
    matched_indicators: set[str] = set()

    for entry in feed:
        ind = entry["indicator"].strip().lower()
        if ind in normalized or any(ind in q or q in ind for q in normalized if len(q) >= 5):
            matches.append(entry)
            matched_indicators.add(ind)

    unlisted = sorted(
        i for i in normalized if not any(m in i or i in m for m in matched_indicators)
    )

    return {
        "tool": "lookup_ioc_reputation",
        "checked_count": len(normalized),
        "matched_count": len(matches),
        "evidence_ids": [m["ioc_id"] for m in matches],
        "matches": matches,
        "unlisted_indicators": unlisted,
    }
