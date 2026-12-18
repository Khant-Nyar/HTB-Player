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
| Symmetric pairwise distance matrix | Classical MDS: `B=-0.5 H D² H`, eigendecompose, take top-k components -> coordinates (`AI SPACE`) |
| Only 2–3 significant eigenvalues | Data dimensionality = count of significant eigenvalues; plot scatter -> read flag |
| Word analogy ("A is to B as C is to D") | GloVe/word2vec: `D = B - A + C`, nearest by cosine (`Like a Glove`, `glove-twitter-25`) |
| Unicode/fullwidth digit tokens | Normalize fullwidth Unicode to ASCII before output |
| Hopfield / spin-glass dynamics | Recover weight matrix/pattern transitions, simulate settling to attractors, render/read flag (`Spin Glass Brain`) |
| Model weights / embeddings | Inspect array shapes; project (PCA/UMAP) or decode specific indices |
| Constellation/orbital data | Convert coordinates/time to sky positions, render (`Full of Stars`) |

## Workflow
1. Load data (`numpy`) and print shape/dtype/range/symmetry.
2. Match to algorithm (MDS, embedding analogy, dynamics).
3. Implement in Python; visualize or extract discrete answer.
4. Validate: e.g., reconstructed distances match input matrix, or recovered vector re-encodes correctly.
5. Save solver under `exploit/`.

## Pitfalls
- Matrix orientation/ordering; verify `allclose(dm, dm.T)`.
- Centering/`H` formula sign errors; eigenvalues should be descending with small negatives.
- GloVe model size ~200MB; cache/download before timeboxed runs.
- Fullwidth Unicode analog outputs must be converted to ASCII.
- Embedding case/word variants ("Htb" vs "htb") change nearest neighbors.

## Output
Data shape, algorithm used, plot/answer artifact path, solver path, observed flag, confidence.

## Cross-links
`htb-crypto-challenges` (matrix math), `htb-forensics-challenges` (stego), `evidence-management`.
