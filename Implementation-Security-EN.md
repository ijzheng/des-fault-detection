# Fault Detection in DES Implementations

**Yijie Zheng** · M1 MINT · *Calcul sécurisé* (Secure Computation) · **April 2022**

[English report excerpts (PDF)](DES-Implementation-Security-EN.pdf)

## Abstract

A cryptographic device can implement an algorithm correctly and still return an incorrect result if a fault occurs during execution. This project uses the Data Encryption Standard (DES) to examine how a device can check its output before releasing it. The report compares two consistency checks, repeated encryption and verification by decryption, and discusses the time each requires. It also considers how sensors, clock stabilization and power filtering can complement these checks by detecting or limiting disturbances in the device.

## Course context and motivation

This April 2022 project formed part of the first-year master’s course *Calcul sécurisé* (Secure Computation) in the MINT programme. The defensive part of the assignment asks what a device can verify when it has no trusted copy of the expected ciphertext. The original message provides one possible reference for such a check.

## Countermeasures

### Checking the result

One direct method is to encrypt the same message twice and compare the results. Another is to decrypt the ciphertext and check that the original message is recovered. The reverse check applies to decryption as well. The report estimates that a full second computation approximately doubles the computation time.

### Choosing substitution tables

The report also considers substitution tables that depend on the key. It cautions that choosing tables at random can produce poor differential and linear properties, even when the tables remain secret. This proposal would change the cipher itself.

### Protecting the device

Optical sensors can detect laser exposure. A phase-locked loop can stabilize the clock, and capacitors can smooth fluctuations in the power supply. An active shield can help detect physical probing or attempts to open the device.

---

Yijie Zheng, *Projet Calcul Sécurisé*, Question 5, “Contre-mesures,” p. 12. The abstract and course context were written for this English edition. The three extracts are condensed translations.
