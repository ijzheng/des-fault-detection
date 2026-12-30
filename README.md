# Differential Fault Analysis of DES (2022.03)

M1 coursework project in Secure Computation (*Projet Calcul Sécurisé*),
Master MINT, Université Paris-Saclay.

**Problem.** The attacker can inject a single-bit fault into the output
$R_{15}$ of the 15th round of a DES encryption. Given the plaintext, the
correct ciphertext and 32 faulty ciphertexts, recover the DES key.

**Result.** The last-round subkey is recovered first,
$K_{16} = \texttt{ac31ed13dc46}$, by differential analysis of the S-boxes:
for each of the 8 blocks, the correct value of $E(R_{15}) \oplus K_{16}$
is the one compatible with the observed input/output differences
$(\Delta_i, E(c)_i)$ for every faulty ciphertext (exhaustive search over
$2^6$ per block, keeping the most frequent candidate). Inverting the key
schedule then leaves only the 8 bits dropped by $PC2$ unknown; testing
the $2^8$ candidates against the known plaintext/ciphertext pair gives
the full key $K = \texttt{c70d51b9ad51d6ce}$ (parity bits restored).

The report also analyses faults injected in earlier rounds (14th, 13th,
12th), where the search complexity grows from $3 \times 2^{10}$ to
$3 \times 2^{20}$, $3 \times 2^{40}$ and $3 \times 2^{80}$ — the attack
remains feasible up to the 13th round — and discusses countermeasures:
redundant encryption / verification by decryption, key-dependent
S-boxes, and physical protections (optical fault detectors, clock and
power-supply smoothing, active shields).

## Contents

- [`reports/DES-Differential-Fault-Analysis-EN-FR.pdf`](reports/DES-Differential-Fault-Analysis-EN-FR.pdf)
  — full report: English translation first, original French report
  appended. All equations, complexity estimates and recovered key
  values are preserved.
- [`reports/DES-EN.tex`](reports/DES-EN.tex) — LaTeX source of the
  English translation.
- [`code/`](code/) — Python implementation (notebook and runnable
  script) with the 32 faulty ciphertexts; see
  [`code/README.md`](code/README.md). Running it reproduces
  $K_{16}$ and $K$ above.
