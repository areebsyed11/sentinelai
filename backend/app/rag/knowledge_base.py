"""ChromaDB-backed RAG pipeline for MITRE ATT&CK techniques and NVD CVE descriptions.

Uses SentenceTransformers (all-MiniLM-L6-v2) when locally cached/available, and automatically
falls back to deterministic TF-IDF vector embeddings inside ChromaDB if offline without cached
HuggingFace weights, ensuring 100% reproducible, traceable vector retrieval.
"""

from __future__ import annotations

import hashlib
import logging
import os
from typing import Any, Dict, List, Optional

import chromadb
import numpy as np
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from sklearn.feature_extraction.text import TfidfVectorizer

from app.config import settings
from app.data.mitre_cve_kb import CVE_DESCRIPTIONS, MITRE_ATTACK_TECHNIQUES

logger = logging.getLogger(__name__)


class LocalTfidfEmbeddingFunction(EmbeddingFunction[Documents]):
    """Deterministic local TF-IDF embedding function compatible with ChromaDB."""

    def __init__(self, corpus: List[str]) -> None:
        self.vectorizer = TfidfVectorizer(
            ngram_range=(1, 2),
            stop_words="english",
            sublinear_tf=True,
            max_features=768,
        )
        self.vectorizer.fit(corpus)

    def __call__(self, input: Documents) -> Embeddings:
        mat = self.vectorizer.transform(list(input)).toarray().astype(np.float32)
        # Ensure non-zero vector for cosine distance stability
        norms = np.linalg.norm(mat, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        mat = mat / norms
        return mat.tolist()


class SentenceTransformerEmbeddingAdapter(EmbeddingFunction[Documents]):
    """ChromaDB embedding adapter wrapping local SentenceTransformer model."""

    def __init__(self, model_name: str, local_files_only: bool = False) -> None:
        from sentence_transformers import SentenceTransformer

        self.model_name = model_name
        self.model = SentenceTransformer(
            model_name,
            device="cpu",
            local_files_only=local_files_only,
        )

    def __call__(self, input: Documents) -> Embeddings:
        vecs = self.model.encode(list(input), normalize_embeddings=True)
        return vecs.tolist()


def _format_mitre_document(item: Dict[str, Any]) -> str:
    return (
        f"MITRE ATT&CK {item['technique_id']} - {item['name']} "
        f"(Tactic: {item['tactic']}; Platforms: {', '.join(item['platforms'])}). "
        f"Description: {item['description']} "
        f"Detection: {item['detection']} "
        f"Mitigation: {item['mitigation']}"
    )


def _format_cve_document(item: Dict[str, Any]) -> str:
    return (
        f"{item['cve_id']} (CVSS {item['cvss_score']} - {item['severity'].upper()}) "
        f"Product: {item['affected_product']}. "
        f"Related MITRE: {', '.join(item.get('related_mitre', []))}. "
        f"Description: {item['description']} "
        f"Remediation: {item['remediation']}"
    )


class SecurityKnowledgeBase:
    """Persistent ChromaDB vector store for MITRE ATT&CK and CVE RAG retrieval."""

    COLLECTION_NAME = "sentinelai_security_kb"

    def __init__(self, persist_dir: Optional[str] = None, allow_model_download: bool = False) -> None:
        self.persist_dir = persist_dir or settings.resolved_chroma_dir
        self.allow_model_download = allow_model_download
        self.embedding_backend: str = "uninitialized"
        self._records_by_id: Dict[str, Dict[str, Any]] = {}
        self._all_documents: List[Dict[str, Any]] = []
        self._prepare_records()

        self.client = chromadb.PersistentClient(
            path=self.persist_dir,
            settings=chromadb.config.Settings(anonymized_telemetry=False),
        )
        self.embedding_fn = self._init_embedding_function()
        self.collection = self._ensure_indexed()

    def _prepare_records(self) -> None:
        self._all_documents = []
        self._records_by_id = {}

        for item in MITRE_ATTACK_TECHNIQUES:
            text = _format_mitre_document(item)
            rec = {
                "doc_id": item["doc_id"],
                "source_type": "mitre_attack",
                "title": f"{item['technique_id']} — {item['name']}",
                "tactic": item["tactic"],
                "severity": "info",
                "text": text,
                "raw": item,
            }
            self._all_documents.append(rec)
            self._records_by_id[item["doc_id"]] = rec

        for item in CVE_DESCRIPTIONS:
            text = _format_cve_document(item)
            rec = {
                "doc_id": item["doc_id"],
                "source_type": "cve",
                "title": f"{item['cve_id']} — {item['affected_product']}",
                "tactic": ", ".join(item.get("related_mitre", [])),
                "severity": item["severity"],
                "cvss_score": float(item["cvss_score"]),
                "text": text,
                "raw": item,
            }
            self._all_documents.append(rec)
            self._records_by_id[item["doc_id"]] = rec

    def _init_embedding_function(self) -> EmbeddingFunction[Documents]:
        model_name = settings.embedding_model
        # Fast-path check: avoid importing heavy torch/sentence_transformers if offline & uncached
        hf_cache = os.path.join(os.path.expanduser("~"), ".cache", "huggingface", "hub")
        cache_slug = f"models--sentence-transformers--{model_name.replace('/', '--')}"
        has_local_cache = os.path.isdir(os.path.join(hf_cache, cache_slug))

        if self.allow_model_download or has_local_cache:
            try:
                adapter = SentenceTransformerEmbeddingAdapter(
                    model_name=model_name,
                    local_files_only=not self.allow_model_download,
                )
                self.embedding_backend = f"sentence-transformers/{model_name}"
                return adapter
            except Exception as exc:
                logger.info(
                    "SentenceTransformer '%s' unavailable (%s). Using deterministic ChromaDB TF-IDF embeddings.",
                    model_name,
                    type(exc).__name__,
                )

        corpus = [d["text"] for d in self._all_documents]
        self.embedding_backend = "chromadb-tfidf-local"
        return LocalTfidfEmbeddingFunction(corpus=corpus)

    def _corpus_fingerprint(self) -> str:
        """Hash of every indexed document plus the embedding backend.

        Used to detect a stale persisted index (e.g., the knowledge base text was edited, or the
        TF-IDF vocabulary changed) even when the document count is unchanged.
        """
        h = hashlib.sha256(self.embedding_backend.encode("utf-8"))
        for d in self._all_documents:
            h.update(d["doc_id"].encode("utf-8"))
            h.update(d["text"].encode("utf-8"))
        return h.hexdigest()[:16]

    def _ensure_indexed(self):
        # Use backend-tagged collection name so vector dimensions never clash if user later downloads MiniLM
        suffix = "minilm" if self.embedding_backend.startswith("sentence-transformers") else "tfidf"
        col_name = f"{self.COLLECTION_NAME}_{suffix}"
        fingerprint = self._corpus_fingerprint()
        metadata = {
            "hnsw:space": "cosine",
            "embedding_backend": self.embedding_backend,
            "corpus_fingerprint": fingerprint,
        }
        collection = self.client.get_or_create_collection(
            name=col_name,
            embedding_function=self.embedding_fn,
            metadata=metadata,
        )
        stored_fp = (collection.metadata or {}).get("corpus_fingerprint")
        if stored_fp != fingerprint:
            # Stale vectors from an older corpus/vocabulary: rebuild the collection from scratch
            logger.info("Knowledge base changed (fingerprint %s -> %s); re-indexing.", stored_fp, fingerprint)
            self.client.delete_collection(col_name)
            collection = self.client.create_collection(
                name=col_name,
                embedding_function=self.embedding_fn,
                metadata=metadata,
            )
        if collection.count() != len(self._all_documents):
            ids = [d["doc_id"] for d in self._all_documents]
            docs = [d["text"] for d in self._all_documents]
            metas = [
                {
                    "doc_id": d["doc_id"],
                    "source_type": d["source_type"],
                    "title": d["title"],
                    "tactic": d["tactic"],
                    "severity": d["severity"],
                }
                for d in self._all_documents
            ]
            collection.upsert(ids=ids, documents=docs, metadatas=metas)
        return collection

    def search(
        self,
        query: str,
        top_k: int = 5,
        source_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve top-k MITRE ATT&CK techniques and/or CVE descriptions from ChromaDB."""
        if not query or not query.strip():
            return []

        where_filter = {"source_type": source_type} if source_type in ("mitre_attack", "cve") else None
        res = self.collection.query(
            query_texts=[query.strip()],
            n_results=min(top_k, len(self._all_documents)),
            where=where_filter,
        )

        hits: List[Dict[str, Any]] = []
        ids = res.get("ids", [[]])[0]
        distances = res.get("distances", [[]])[0]
        docs = res.get("documents", [[]])[0]
        metas = res.get("metadatas", [[]])[0]

        for doc_id, dist, doc_text, meta in zip(ids, distances, docs, metas):
            similarity = round(max(0.0, 1.0 - float(dist)), 4)
            raw = self._records_by_id.get(doc_id, {}).get("raw", {})
            hits.append(
                {
                    "doc_id": doc_id,
                    "source_type": meta.get("source_type", "unknown"),
                    "title": meta.get("title", doc_id),
                    "tactic": meta.get("tactic", ""),
                    "severity": meta.get("severity", "info"),
                    "similarity_score": similarity,
                    "snippet": doc_text[:480],
                    "details": raw,
                }
            )
        return hits

    def lookup_by_id(self, doc_id: str) -> Optional[Dict[str, Any]]:
        """Direct exact lookup for a known MITRE technique ID or CVE ID."""
        rec = self._records_by_id.get(doc_id.upper())
        if not rec:
            return None
        return {
            "doc_id": rec["doc_id"],
            "source_type": rec["source_type"],
            "title": rec["title"],
            "tactic": rec["tactic"],
            "severity": rec["severity"],
            "similarity_score": 1.0,
            "snippet": rec["text"][:480],
            "details": rec["raw"],
        }

    def get_stats(self) -> Dict[str, Any]:
        return {
            "collection_name": self.collection.name,
            "persist_dir": self.persist_dir,
            "embedding_backend": self.embedding_backend,
            "total_documents": self.collection.count(),
            "mitre_techniques_count": len(MITRE_ATTACK_TECHNIQUES),
            "cve_records_count": len(CVE_DESCRIPTIONS),
            "valid_doc_ids": sorted(self._records_by_id.keys()),
        }


_kb_instance: Optional[SecurityKnowledgeBase] = None


def get_knowledge_base(allow_model_download: bool = False) -> SecurityKnowledgeBase:
    """Singleton accessor for the ChromaDB SecurityKnowledgeBase."""
    global _kb_instance
    if _kb_instance is None:
        _kb_instance = SecurityKnowledgeBase(allow_model_download=allow_model_download)
    return _kb_instance


def reset_knowledge_base(allow_model_download: bool = False) -> SecurityKnowledgeBase:
    """Force re-initialization (e.g., after downloading SentenceTransformer weights)."""
    global _kb_instance
    _kb_instance = SecurityKnowledgeBase(allow_model_download=allow_model_download)
    return _kb_instance
