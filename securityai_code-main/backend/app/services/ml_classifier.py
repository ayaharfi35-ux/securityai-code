from collections import Counter
from dataclasses import dataclass
import math
import re
from typing import Dict, List, Tuple

from app.services.dataset_service import BenchmarkCase, load_benchmark_dataset

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False


_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[=<>!]+|\+|\(|\)|\{|\}|\?|%s")


def tokenize_code(code: str, language: str = "python") -> List[str]:
    """Extract unigram and bigram code tokens with language prefix for ML CWE classification."""
    raw_tokens = _TOKEN_RE.findall(code)
    unigrams = [f"lang:{language.lower()}"] + [t.lower() for t in raw_tokens]
    bigrams = [f"{unigrams[i]}_{unigrams[i + 1]}" for i in range(len(unigrams) - 1)]
    return unigrams + bigrams


@dataclass
class MLPrediction:
    predicted_label: str  # CWE-89 | CWE-78 | CWE-79 | SAFE
    is_vulnerable: bool
    confidence: float
    probabilities: Dict[str, float]
    engine: str
    top_features: List[str]


class _PurePythonTfidfNB:
    """Pure-Python TF-IDF + Multinomial Naive Bayes fallback when scikit-learn binary is unavailable."""

    def __init__(self) -> None:
        self.idf: Dict[str, float] = {}
        self.class_log_priors: Dict[str, float] = {}
        self.feature_log_probs: Dict[str, Dict[str, float]] = {}
        self.default_log_prob: Dict[str, float] = {}
        self.classes: List[str] = []

    def fit(self, docs: List[Tuple[str, str]], labels: List[str]) -> None:
        tokenized = [tokenize_code(code, lang) for code, lang in docs]
        n_docs = len(tokenized)
        df: Counter[str] = Counter()
        for toks in tokenized:
            df.update(set(toks))

        self.idf = {tok: math.log((1.0 + n_docs) / (1.0 + freq)) + 1.0 for tok, freq in df.items()}
        vocab_size = max(1, len(self.idf))

        self.classes = sorted(set(labels))
        class_counts = Counter(labels)
        class_tfidf_sums: Dict[str, Counter[str]] = {c: Counter() for c in self.classes}
        class_totals: Dict[str, float] = {c: 0.0 for c in self.classes}

        for toks, label in zip(tokenized, labels):
            tf = Counter(toks)
            total_toks = max(1, len(toks))
            vec = {tok: (cnt / total_toks) * self.idf[tok] for tok, cnt in tf.items() if tok in self.idf}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            for tok, val in vec.items():
                weighted = val / norm
                class_tfidf_sums[label][tok] += weighted
                class_totals[label] += weighted

        alpha = 0.5
        for c in self.classes:
            self.class_log_priors[c] = math.log(class_counts[c] / n_docs)
            denom = class_totals[c] + alpha * vocab_size
            self.default_log_prob[c] = math.log(alpha / denom)
            self.feature_log_probs[c] = {
                tok: math.log((class_tfidf_sums[c][tok] + alpha) / denom)
                for tok in self.idf
            }

    def predict_proba(self, code: str, language: str) -> tuple[Dict[str, float], List[str]]:
        toks = tokenize_code(code, language)
        tf = Counter(toks)
        total_toks = max(1, len(toks))
        vec = {tok: (cnt / total_toks) * self.idf[tok] for tok, cnt in tf.items() if tok in self.idf}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        norm_vec = {tok: val / norm for tok, val in vec.items()}

        scores: Dict[str, float] = {}
        for c in self.classes:
            score = self.class_log_priors[c]
            f_probs = self.feature_log_probs[c]
            d_prob = self.default_log_prob[c]
            for tok, weight in norm_vec.items():
                score += weight * f_probs.get(tok, d_prob)
            scores[c] = score

        max_s = max(scores.values())
        exp_scores = {c: math.exp(s - max_s) for c, s in scores.items()}
        sum_exp = sum(exp_scores.values()) or 1.0
        probs = {c: round(v / sum_exp, 4) for c, v in exp_scores.items()}
        top_feats = [tok for tok, _ in sorted(norm_vec.items(), key=lambda x: x[1], reverse=True)[:6]]
        return probs, top_feats


class CWEMLClassifier:
    """TF-IDF / token-feature ML classifier for CWE categorization (scikit-learn + pure-Python fallback)."""

    def __init__(self) -> None:
        self._trained = False
        self._sklearn_vec = None
        self._sklearn_clf = None
        self._fallback_clf = None
        self.engine_name = "scikit-learn (TfidfVectorizer + LogisticRegression)" if HAS_SKLEARN else "TF-IDF + MultinomialNB (Pure-Python sklearn-compatible)"

    def fit(self, cases: List[BenchmarkCase]) -> None:
        train_cases = [c for c in cases if c.split == "train"] or cases
        docs = [(c.code, c.language) for c in train_cases]
        labels = [c.cwe_id for c in train_cases]

        if HAS_SKLEARN:
            joined = [" ".join(tokenize_code(code, lang)) for code, lang in docs]
            self._sklearn_vec = TfidfVectorizer(ngram_range=(1, 2), lowercase=False, sublinear_tf=True)
            x_train = self._sklearn_vec.fit_transform(joined)
            self._sklearn_clf = LogisticRegression(max_iter=1000, C=3.0)
            self._sklearn_clf.fit(x_train, labels)
        else:
            self._fallback_clf = _PurePythonTfidfNB()
            self._fallback_clf.fit(docs, labels)
        self._trained = True

    def ensure_trained(self) -> None:
        if not self._trained:
            _, cases = load_benchmark_dataset()
            self.fit(cases)

    def predict(self, code: str, language: str = "python") -> MLPrediction:
        self.ensure_trained()
        if HAS_SKLEARN and self._sklearn_vec is not None and self._sklearn_clf is not None:
            tokens = tokenize_code(code, language)
            vec = self._sklearn_vec.transform([" ".join(tokens)])
            raw_probs = self._sklearn_clf.predict_proba(vec)[0]
            classes = list(self._sklearn_clf.classes_)
            probs = {cls: round(float(p), 4) for cls, p in zip(classes, raw_probs)}
            feature_names = self._sklearn_vec.get_feature_names_out()
            coo = vec.tocoo()
            top_pairs = sorted(zip(coo.col, coo.data), key=lambda x: x[1], reverse=True)[:6]
            top_features = [str(feature_names[idx]) for idx, _ in top_pairs]
        else:
            assert self._fallback_clf is not None
            probs, top_features = self._fallback_clf.predict_proba(code, language)

        best_label = max(probs.items(), key=lambda item: item[1])[0]
        return MLPrediction(
            predicted_label=best_label,
            is_vulnerable=best_label != "SAFE",
            confidence=probs[best_label],
            probabilities=probs,
            engine=self.engine_name,
            top_features=top_features,
        )


_shared_classifier = CWEMLClassifier()


def get_ml_classifier() -> CWEMLClassifier:
    _shared_classifier.ensure_trained()
    return _shared_classifier
