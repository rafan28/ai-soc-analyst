import re
from pathlib import Path
from typing import Dict, List, Optional

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

KNOWLEDGE_BASE_DIR = Path(__file__).resolve().parents[2] / "knowledge_base"
MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


class PlaybookRetriever:
    """
    Lightweight offline RAG retriever over Markdown security playbooks in `knowledge_base/`.
    Uses TF-IDF cosine similarity for instant deterministic retrieval with zero heavy GPU/Torch deps.
    """

    def __init__(self, kb_dir: Path = KNOWLEDGE_BASE_DIR):
        self.kb_dir = kb_dir
        self.chunks: List[Dict] = []
        self.vectorizer: Optional[TfidfVectorizer] = None
        self.matrix = None
        self._load_and_index()

    def _load_and_index(self) -> None:
        if not self.kb_dir.exists():
            return

        for md_path in sorted(self.kb_dir.glob("*.md")):
            text = md_path.read_text(encoding="utf-8", errors="replace").strip()
            if not text:
                continue

            title_match = re.search(r"^#\s+(.+)$", text, flags=re.MULTILINE)
            doc_title = title_match.group(1).strip() if title_match else md_path.stem
            mitre_match = MITRE_ID_RE.search(doc_title) or MITRE_ID_RE.search(text)
            mitre_id = mitre_match.group(0) if mitre_match else None

            # Split on level-2 headings while keeping metadata intact
            sections = re.split(r"(?=^##\s+)", text, flags=re.MULTILINE)
            for idx, sec in enumerate(sections):
                sec = sec.strip()
                if len(sec) < 40:
                    continue
                sec_heading_match = re.search(r"^##\s+(.+)$", sec, flags=re.MULTILINE)
                section_name = sec_heading_match.group(1).strip() if sec_heading_match else "Overview"
                self.chunks.append({
                    "id": f"{md_path.stem}-{idx}",
                    "source_file": md_path.name,
                    "title": f"{doc_title} — {section_name}",
                    "mitre_id": mitre_id,
                    "content": sec,
                })

        if self.chunks:
            corpus = [f"{c['title']}\n{c['content']}" for c in self.chunks]
            self.vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
            self.matrix = self.vectorizer.fit_transform(corpus)

    def retrieve(self, query: str, top_k: int = 4, min_score: float = 0.05) -> List[Dict]:
        if not self.chunks or self.vectorizer is None or self.matrix is None or not query.strip():
            return []

        q_vec = self.vectorizer.transform([query])
        sims = cosine_similarity(q_vec, self.matrix).ravel()
        ranked_indices = sims.argsort()[::-1]

        results: List[Dict] = []
        seen_files = set()
        for idx in ranked_indices:
            score = float(sims[idx])
            if score < min_score:
                continue
            chunk = self.chunks[int(idx)]
            # Encourage diverse playbook citations across techniques
            if chunk["source_file"] in seen_files and len(results) < top_k:
                continue
            seen_files.add(chunk["source_file"])
            results.append({
                "source_file": chunk["source_file"],
                "title": chunk["title"],
                "mitre_id": chunk["mitre_id"],
                "relevance_score": round(score, 3),
                "excerpt": chunk["content"][:420].strip(),
            })
            if len(results) >= top_k:
                break

        return results


_RETRIEVER_CACHE: Optional[PlaybookRetriever] = None


def get_retriever() -> PlaybookRetriever:
    global _RETRIEVER_CACHE
    if _RETRIEVER_CACHE is None:
        _RETRIEVER_CACHE = PlaybookRetriever()
    return _RETRIEVER_CACHE


def retrieve_playbooks(threats: List[dict], top_k: int = 5) -> List[Dict]:
    """
    Retrieve the most relevant IR playbook excerpts for detected threats.
    Only includes technique-specific playbooks whose MITRE technique actually matches
    a detected threat (always allowing general triage playbooks).
    """
    if not threats:
        return []

    detected_mitre = {
        t.get("mitre_id")
        for t in threats
        if t.get("mitre_id") and t.get("mitre_id") != "Unknown"
    }
    has_compromise_or_travel = "T1078" in detected_mitre
    query_parts = []
    for t in threats:
        for field in ("threat", "mitre_id", "mitre_name", "mitre_tactic", "details"):
            val = t.get(field)
            if val and val != "Unknown":
                query_parts.append(str(val))
    query = " ".join(query_parts)

    retriever = get_retriever()
    candidates = retriever.retrieve(query, top_k=top_k + 4)

    filtered: List[Dict] = []
    for src in candidates:
        src_mid = src.get("mitre_id")
        # Always allow general NIST triage playbook or matching MITRE ID / parent technique
        is_general = src_mid is None
        matches_mitre = bool(
            src_mid
            and (
                src_mid in detected_mitre
                or any(dm.startswith(src_mid) or src_mid.startswith(dm) for dm in detected_mitre)
            )
        )
        # Never cite t1595_002 vulnerability scanning unless T1595.002 was actually detected
        if src.get("source_file") == "t1595_002_vuln_scanning.md" and "T1595.002" not in detected_mitre:
            continue
        if is_general or matches_mitre or (has_compromise_or_travel and src_mid == "T1078"):
            filtered.append(src)
        if len(filtered) >= top_k:
            break

    return filtered
