# Fault Detection and Physical Countermeasures in DES Implementations (2022.04)
On supposera que l’attaquant est capable d’effectuer une faute sur la valeur de sortie R15 du 15ème tour d'un chiffrement DES.<br>
On a: le message, le chiffré, 32 chiffré fauté.<br>
Problème: retrouver la clé de DES.


## Implementation security · April 2022

**Abstract**

A device can implement DES correctly and still produce an incorrect result if a fault occurs during execution. This report examines how repeated encryption and verification by decryption can help detect such errors before a device releases its output. It also discusses the cost of these checks and the role of physical safeguards.

[English excerpts and course context](Implementation-Security-EN.md) · [PDF](DES-Implementation-Security-EN.pdf)
