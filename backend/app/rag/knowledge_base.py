"""ChromaDB retrieval: MITRE ATT&CK / CVE knowledge base and long-term case memory.

* ``SecurityKnowledgeBase`` - semantic search over ATT&CK techniques and CVE records (RAG for the
  Threat Intel agent). Uses the ``all-MiniLM-L6-v2`` sentence-transformer when it is cached locally
  and falls back to a deterministic TF-IDF embedding when offline.
* ``CaseMemory`` - episodic memory of investigations that an analyst has reviewed (approved,
  rejected or corrected). The Context agent can recall similar past cases; analyst corrections are
  stored with the case so the system learns from feedback. Disabled during evaluation runs to avoid
  leaking labels between benchmark cases.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
from typing import Any, Dict, List, Optional

import chromadb
import numpy as np
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from sklearn.feature_extraction.text import TfidfVectorizer

from app.config import settings
from app.data.kb_content import CVE_DESCRIPTIONS, MITRE_ATTACK_TECHNIQUES

logger = logging.getLogger(__name__)


class LocalTfidfEmbedding(EmbeddingFunction[Documents]):
    def __init__(self, corpus: List[str]) -> None:
        self.vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", sublinear_tf=True, max_features=768)
        self.vectorizer.fit(corpus)

    def __call__(self, input: Documents) -> Embeddings:  # noqa: A002 - chroma API name
        mat = self.vectorizer.transform(list(input)).toarray().astype(np.float32)
        norms = np.linalg.norm(mat, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        return (mat / norms).tolist()

    @staticmethod
    def name() -> str:
        return "sentinel-tfidf"


class MiniLMEmbedding(EmbeddingFunction[Documents]):
    def __init__(self, model_name: str) -> None:
        from sentence_transformers import SentenceTransformer

        self.model = SentenceTransformer(model_name, device="cpu", local_files_only=True)

    def __call__(self, input: Documents) -> Embeddings:  # noqa: A002
        return self.model.encode(list(input), normalize_embeddings=True).tolist()

    @staticmethod
    def name() -> str:
        return "sentinel-minilm"


def _mitre_doc(t: Dict[str, Any]) -> str:
    return (f"MITRE ATT&CK {t['technique_id']} - {t['name']} (Tactic: {t['tactic']}; Platforms: "
            f"{', '.join(t['platforms'])}). Description: {t['description']} Detection: {t['detection']} "
            f"Mitigation: {t['mitigation']}")


def _cve_doc(c: Dict[str, Any]) -> str:
    return (f"{c['cve_id']} (CVSS {c['cvss_score']} {c['severity'].upper()}) Product: {c['affected_product']}. "
            f"Related ATT&CK: {', '.join(c.get('related_mitre', []))}. Description: {c['description']} "
            f"Remediation: {c['remediation']}")


def _has_cached_minilm(model_name: str) -> bool:
    hub = os.path.join(os.path.expanduser("~"), ".cache", "huggingface", "hub")
    return os.path.isdir(os.path.join(hub, f"models--sentence-transformers--{model_name.replace('/', '--')}"))


class SecurityKnowledgeBase:
    NAME = "sentinel_attack_cve"

    def __init__(self, persist_dir: Optional[str] = None) -> None:
        self.persist_dir = persist_dir or settings.resolved_chroma_dir
        self.records: Dict[str, Dict[str, Any]] = {}
        for t in MITRE_ATTACK_TECHNIQUES:
            self.records[t["technique_id"].upper()] = {
                "id": t["technique_id"], "type": "attack", "title": f"{t['technique_id']} {t['name']}",
                "tactic": t["tactic"], "text": _mitre_doc(t), "raw": t}
        for c in CVE_DESCRIPTIONS:
            self.records[c["cve_id"].upper()] = {
                "id": c["cve_id"], "type": "cve", "title": f"{c['cve_id']} {c['affected_product']}",
                "tactic": ", ".join(c.get("related_mitre", [])), "text": _cve_doc(c), "raw": c}
        self.client = chromadb.PersistentClient(path=self.persist_dir,
                                                settings=chromadb.config.Settings(anonymized_telemetry=False))
        self.embedding = self._embedding()
        self.collection = self._index()

    def _embedding(self) -> EmbeddingFunction:
        if _has_cached_minilm(settings.embedding_model):
            try:
                emb = MiniLMEmbedding(settings.embedding_model)
                self.backend = f"sentence-transformers/{settings.embedding_model}"
                return emb
            except Exception as exc:  # noqa: BLE001
                logger.info("MiniLM unavailable (%s); using TF-IDF embeddings", type(exc).__name__)
        self.backend = "tfidf-local"
        return LocalTfidfEmbedding([r["text"] for r in self.records.values()])

    def _fingerprint(self) -> str:
        h = hashlib.sha256(self.backend.encode())
        for k in sorted(self.records):
            h.update(k.encode())
            h.update(self.records[k]["text"].encode())
        return h.hexdigest()[:16]

    def _index(self):
        suffix = "minilm" if self.backend.startswith("sentence") else "tfidf"
        name = f"{self.NAME}_{suffix}"
        fp = self._fingerprint()
        col = self.client.get_or_create_collection(name=name, embedding_function=self.embedding,
                                                   metadata={"hnsw:space": "cosine", "fingerprint": fp})
        if (col.metadata or {}).get("fingerprint") != fp or col.count() != len(self.records):
            self.client.delete_collection(name)
            col = self.client.create_collection(name=name, embedding_function=self.embedding,
                                                metadata={"hnsw:space": "cosine", "fingerprint": fp})
            recs = list(self.records.values())
            col.upsert(ids=[r["id"] for r in recs], documents=[r["text"] for r in recs],
                       metadatas=[{"type": r["type"], "title": r["title"], "tactic": r["tactic"]} for r in recs])
        return col

    def search(self, query: str, kind: Optional[str] = None, top_k: int = 5) -> List[Dict[str, Any]]:
        if not query.strip():
            return []
        res = self.collection.query(query_texts=[query], n_results=min(top_k, len(self.records)),
                                    where={"type": kind} if kind in ("attack", "cve") else None)
        out = []
        for rid, dist in zip(res["ids"][0], res["distances"][0]):
            rec = self.records[rid.upper()]
            out.append({"id": rec["id"], "type": rec["type"], "title": rec["title"], "tactic": rec["tactic"],
                        "similarity": round(max(0.0, 1.0 - float(dist)), 3), "text": rec["text"][:600]})
        return out

    def get(self, rid: str) -> Optional[Dict[str, Any]]:
        rec = self.records.get(rid.strip().upper())
        if not rec:
            return None
        return {"id": rec["id"], "type": rec["type"], "title": rec["title"], "tactic": rec["tactic"],
                "text": rec["text"], "raw": rec["raw"]}

    def stats(self) -> Dict[str, Any]:
        return {"embedding_backend": self.backend, "documents": self.collection.count(),
                "attack_techniques": len(MITRE_ATTACK_TECHNIQUES), "cves": len(CVE_DESCRIPTIONS)}


class CaseMemory:
    NAME = "sentinel_case_memory"

    def __init__(self, kb: SecurityKnowledgeBase) -> None:
        self.kb = kb
        suffix = "minilm" if kb.backend.startswith("sentence") else "tfidf"
        self.collection = kb.client.get_or_create_collection(name=f"{self.NAME}_{suffix}", embedding_function=kb.embedding,
                                                             metadata={"hnsw:space": "cosine"})

    def remember(self, case_id: str, text: str, metadata: Dict[str, Any]) -> None:
        meta = {k: (v if isinstance(v, (str, int, float, bool)) else str(v)) for k, v in metadata.items() if v is not None}
        self.collection.upsert(ids=[case_id], documents=[text], metadatas=[meta])

    def recall(self, query: str, top_k: int = 3, exclude: Optional[str] = None) -> List[Dict[str, Any]]:
        n = self.collection.count()
        if n == 0 or not query.strip():
            return []
        res = self.collection.query(query_texts=[query], n_results=min(top_k + 1, n))
        out = []
        for cid, doc, meta, dist in zip(res["ids"][0], res["documents"][0], res["metadatas"][0], res["distances"][0]):
            if cid == exclude:
                continue
            out.append({"case_id": cid, "similarity": round(max(0.0, 1.0 - float(dist)), 3), "summary": doc[:700], **meta})
        return out[:top_k]

    def count(self) -> int:
        return self.collection.count()

    def prune(self, keep: set) -> int:
        """Forget cases whose investigation no longer exists (e.g. after the database was reset)."""
        stale = [cid for cid in self.collection.get(include=[])["ids"] if cid not in keep]
        if stale:
            self.collection.delete(ids=stale)
        return len(stale)


_kb: Optional[SecurityKnowledgeBase] = None
_mem: Optional[CaseMemory] = None
_lock = threading.Lock()


def kb_ready() -> bool:
    """True once the knowledge base has been built (it loads in the background at startup)."""
    return _kb is not None


def get_kb() -> SecurityKnowledgeBase:
    global _kb
    with _lock:
        if _kb is None:
            _kb = SecurityKnowledgeBase()
        return _kb


def get_case_memory() -> CaseMemory:
    global _mem
    kb = get_kb()
    with _lock:
        if _mem is None:
            _mem = CaseMemory(kb)
        return _mem
