# Code — Differential Fault Analysis of DES

Python implementation of the attack described in the report
(Questions 2 and 3): from one correct ciphertext and 32 faulty
ciphertexts (single-bit fault injected into $R_{15}$ in the 15th
round), recover the last-round subkey $K_{16}$, then the full
64-bit DES key $K$.

## Files

| File | Content |
| --- | --- |
| `des_dfa.ipynb` | Jupyter notebook, the original working version |
| `des_dfa.py` | The same code as a runnable script |
| `chiffre.txt` | The 32 faulty ciphertexts (hex) used in the attack |

## Run

```sh
cd code
python3 des_dfa.py
```

Expected output ends with

```
K16 = ac31ed13dc46
K (before parity) = c60c50b8ac50d6ce
K (with parity)   = c70d51b9ad51d6ce
```

The last line restores the odd-parity bit of each byte, giving the
key of the report. The plaintext/ciphertext pair used for the final
check is `2319c7614c23c838` -> `7669ae88f4184d48`.

## Method in brief

1. Apply $IP$ to the correct and faulty ciphertexts to obtain
   $L_{16}, R_{16}$ and $L'_{16}, R'_{16}$; the fault is
   $c = R'_{16} \oplus R_{16}$ (since $R_{16} = R_{15}$).
2. For each S-box block $i$, collect the pairs
   $(\Delta_i, E(c)_i)$ with
   $\Delta = P^{-1}(L_{16} \oplus L'_{16})$, and keep every $B$ with
   $B \oplus B' = E(c)_i$ and $S_i(B) \oplus S_i(B') = \Delta_i$
   (exhaustive search over $2^6$).
3. The most frequent $B$ in each block gives
   $E(R_{15}) \oplus K_{16}$ block by block; XOR with $E(R_{15})$
   yields $K_{16}$.
4. Invert the key schedule ($PC2^{-1}$, then $PC1^{-1}$; the 16th
   round halves have made a full 28-position rotation), brute-force
   the 8 bits dropped by $PC2$ ($2^8$ candidates), and test each
   candidate key against the known plaintext/ciphertext pair.

Note: the DES encryption routine used for the final key check was
adapted from a public blog implementation, as credited in the report.
