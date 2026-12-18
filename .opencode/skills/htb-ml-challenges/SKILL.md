---
name: HTB ML Challenges
description: Solve HTB ML/algorithmic challenges involving multidimensional scaling, embeddings/analogies (GloVe/word2vec), Hopfield networks/attractors, clustering, and data reconstruction from distance/feature matrices.
metadata:
  category: htb
  triggers: ml challenge, machine learning, mds, embedding, glove, word2vec, hopfield, attractor, distance matrix, htb ml
---

# HTB ML Challenges

## When to use
Use when the challenge ships `.npy`/`.csv`/matrices/model weights and asks to reconstruct coordinates, solve analogies, classify, or recover an encoded image/string.

## Technique map

| Evidence | Method |
|---|---|
| Symmetric pairwise distance matrix | Classical MDS: `B = -0.5 * H @ (D**2) @ H` where `H = I - 1/n`, eigendecompose `B = V diag(lam) V^T`, take top-k components (`X = V_k * sqrt(lam_k)`) -> coordinates; plot scatter to read flag |
| Only 2–3 significant eigenvalues | Data dimensionality = count of significant eigenvalues; plot scatter -> read flag |
| Word analogy ("A is to B as C is to D") | GloVe/word2vec: `D = B - A + C`, nearest by cosine; try `gensim.downloader` `glove-twitter-25` / `glove-wiki-gigaword` and pick model that contains all words |
| Unicode/fullwidth digit tokens | Normalize fullwidth Unicode to ASCII before output (`unicodedata.normalize('NFKC', s)`) |
| Hopfield / spin-glass dynamics | Recover weight matrix/pattern transitions (`W = sum p_i p_i^T` or from provided weights); simulate settling to attractors (`s = sign(W @ s)`), render/read flag |
| Model weights / embeddings | Inspect array shapes; project (PCA/UMAP) or decode specific indices; check dtype and normalization |
| Constellation/orbital data | Convert coordinates/time to sky positions (RA/Dec), render stars to image |

## Workflow
1. Load data (`numpy`) and print shape/dtype/range/symmetry.
2. Match to algorithm (MDS, embedding analogy, dynamics).
3. Implement in Python; visualize or extract discrete answer.
4. Validate: e.g., reconstructed distances match input matrix, or recovered vector re-encodes correctly.
5. Save solver under `exploit/`.

## Reference implementations

```python
import numpy as np
def classical_mds(D, k=2):
    n = len(D); H = np.eye(n) - np.ones((n, n)) / n
    B = -0.5 * H @ (D ** 2) @ H
    w, v = np.linalg.eigh(B)
    idx = np.argsort(w)[::-1][:k]
    return v[:, idx] * np.sqrt(np.maximum(w[idx], 0))
```

```python
# GloVe analogy
import gensim.downloader as api
m = api.load("glove-twitter-25")
res = m.most_similar(positive=["king", "woman"], negative=["man"], topn=5)
```

```python
# Hopfield settle
s = np.sign(W @ state)  # iterate until fixed point
```

## Pitfalls
- Matrix orientation/ordering; verify `allclose(dm, dm.T)`.
- Centering/`H` formula sign errors; eigenvalues should be descending with small negatives.
- GloVe model size ~200MB; cache/download before timeboxed runs.
- Fullwidth Unicode analog outputs must be converted to ASCII.
- Embedding case/word variants ("Htb" vs "htb") change nearest neighbors.
- MDS coordinates are sign/rotation ambiguous; try all 4 flips when rendering.

## Output
Data shape, algorithm used, plot/answer artifact path, solver path, observed flag, confidence.

## Cross-links
`htb-crypto-challenges` (matrix math), `htb-forensics-challenges` (stego), `evidence-management`.
