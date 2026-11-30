# References

Research papers that support the design and implementation of the CS401 Secure Voice Messaging
project. Each entry notes which part of the project it backs, with the IEEE citation, a link to
the paper, and a direct PDF download. A copy-paste IEEE reference list is at the end.

> Links and metadata were gathered from authoritative hosts (arXiv, author pages, NIST, IACR
> ePrint, IEEE Xplore, ACM, Crossref). Verify final formatting against the publisher's version.

---

## Core cryptography — the DES + AES + RSA + signature layers

1. **R. Rivest, A. Shamir, L. Adleman — "A Method for Obtaining Digital Signatures and
   Public-Key Cryptosystems."**
   *Supports:* the RSA-256 key-wrap and the RSA signature in full mode.
   - Cite (IEEE): R. L. Rivest, A. Shamir, and L. Adleman, "A method for obtaining digital
     signatures and public-key cryptosystems," *Commun. ACM*, vol. 21, no. 2, pp. 120–126,
     Feb. 1978, doi: 10.1145/359340.359342.
   - Paper: <https://doi.org/10.1145/359340.359342>
   - PDF: <https://people.csail.mit.edu/vinodv/COURSES/MAT302-S13/RSApaper.pdf>

2. **W. Diffie, M. Hellman — "New Directions in Cryptography."**
   *Supports:* the one-time public-key exchange and the digital-signature / authentication model
   (pinning the sender's key).
   - Cite (IEEE): W. Diffie and M. E. Hellman, "New directions in cryptography," *IEEE Trans.
     Inf. Theory*, vol. 22, no. 6, pp. 644–654, Nov. 1976, doi: 10.1109/TIT.1976.1055638.
   - Paper / PDF: <https://ee.stanford.edu/~hellman/publications/24.pdf>
   - Mirror: <https://www.cs.columbia.edu/~tal/4261/F14/diffie_1976_new_directions.pdf>

3. **J. Daemen, V. Rijmen — "AES Proposal: Rijndael."**
   *Supports:* the AES-CBC layer.
   - Cite (IEEE): J. Daemen and V. Rijmen, "AES proposal: Rijndael," AES algorithm submission
     (document version 2), Nat. Inst. Standards Technol. (NIST), Gaithersburg, MD, USA,
     Sep. 1999. [Online]. Available:
     https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/aes-development/Rijndael-ammended.pdf
   - Paper (NIST, PDF): <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/aes-development/Rijndael-ammended.pdf>
   - Mirror: <https://users-cs.au.dk/~ivan/rijndael.pdf>

4. **A. Kumar, P. Singh, D. P. Kamble, I. Singh — "Hybrid Cryptographic Approach for
   Strengthening IoT and 5G/B5G Network Security"** (integrates AES, DES, and RSA).
   *Supports:* the layered design of this project — symmetric ciphers (DES, AES) for bulk
   encryption and RSA for key wrap / authentication.
   - Cite (IEEE): A. Kumar, P. Singh, D. P. Kamble, and I. Singh, "Hybrid cryptographic approach
     for strengthening IoT and 5G/B5G network security," *Sci. Rep.*, vol. 15, art. no. 37971,
     2025, doi: 10.1038/s41598-025-21861-2.
   - Paper: <https://doi.org/10.1038/s41598-025-21861-2>
   - PDF: <https://www.nature.com/articles/s41598-025-21861-2.pdf>

## Why RSA-256 falls to yafu — integer factoring

5. **C. Pomerance — "A Tale of Two Sieves."**
   *Supports:* the Quadratic Sieve, the sub-exponential method yafu uses to factor the 256-bit
   modulus.
   - Cite (IEEE): C. Pomerance, "A tale of two sieves," *Notices Amer. Math. Soc.*, vol. 43,
     no. 12, pp. 1473–1485, Dec. 1996.
   - PDF: <https://math.dartmouth.edu/~carlp/PDF/paper109.pdf>
   - Companion ("Smooth numbers and the quadratic sieve"): <https://library.slmath.org/books/Book44/files/03carl.pdf>

6. **T. Kleinjung et al. — "Factorization of a 768-bit RSA Modulus."**
   *Supports:* the key-size security boundary — why a 256-bit modulus falls on a laptop while a
   2048-bit one resists the same algorithms.
   - Cite (IEEE): T. Kleinjung et al., "Factorization of a 768-bit RSA modulus," in *Advances in
     Cryptology — CRYPTO 2010* (Lecture Notes in Computer Science), vol. 6223, T. Rabin, Ed.
     Berlin, Germany: Springer, 2010, pp. 333–350, doi: 10.1007/978-3-642-14623-7_18.
   - Paper (IACR ePrint 2010/006): <https://eprint.iacr.org/2010/006>
   - PDF: <https://ir.cwi.nl/pub/16870/16870D.pdf>

## The attack surface — MITM / ARP spoofing / secure voice channel

7. **S. M. Morsy, D. Nashat — "D-ARP: An Efficient Scheme to Detect and Prevent ARP Spoofing."**
   *Supports:* the ARP-spoofing man-in-the-middle, and the Dynamic ARP Inspection-style defense
   the project notes defeats it.
   - Cite (IEEE): S. M. Morsy and D. Nashat, "D-ARP: An efficient scheme to detect and prevent
     ARP spoofing," *IEEE Access*, vol. 10, pp. 49142–49153, 2022,
     doi: 10.1109/ACCESS.2022.3172329.
   - Paper: <https://ieeexplore.ieee.org/document/9766351>
   - PDF (open access): <https://ieeexplore.ieee.org/stamp/stamp.jsp?arnumber=9766351>

8. **A. D. Keromytis — "A Comprehensive Survey of Voice over IP Security Research."**
   *Supports:* the threat model for voice over a network (eavesdropping, tampering, spoofing)
   that the whole project demonstrates.
   - Cite (IEEE): A. D. Keromytis, "A comprehensive survey of voice over IP security research,"
     *IEEE Commun. Surveys Tuts.*, vol. 14, no. 2, pp. 514–537, 2nd Quart., 2012,
     doi: 10.1109/SURV.2011.031611.00112.
   - PDF: <https://www.cs.columbia.edu/~angelos/Papers/2011/cst.pdf>
   - Short version (ICISS 2009): <https://www.cs.columbia.edu/~angelos/Papers/2009/iciss.pdf>

## The AI voice-forge and transcription

9. **A. Radford et al. — "Robust Speech Recognition via Large-Scale Weak Supervision" (Whisper).**
   *Supports:* the Record → text step (Whisper speech-to-text) in the MITM's record-and-forge
   feature.
   - Cite (IEEE): A. Radford, J. W. Kim, T. Xu, G. Brockman, C. McLeavey, and I. Sutskever,
     "Robust speech recognition via large-scale weak supervision," in *Proc. 40th Int. Conf.
     Mach. Learn. (ICML)*, Honolulu, HI, USA, Jul. 2023, pp. 28492–28518. [Online]. Available:
     https://proceedings.mlr.press/v202/radford23a.html
   - Paper: <https://arxiv.org/abs/2212.04356>
   - PDF: <https://arxiv.org/pdf/2212.04356>

10. **M. Yuan, Z. Duan — "Spoofing Speaker Verification Systems with Deep Multi-speaker
    Text-to-Speech Synthesis."**
    *Supports:* the thesis that a synthesized / cloned voice can impersonate a speaker — why the
    autokey mode (no signature) is forgeable, while full mode's signature still catches the forgery.
    - Cite (IEEE): M. Yuan and Z. Duan, "Spoofing speaker verification systems with deep
      multi-speaker text-to-speech synthesis," *arXiv:1910.13054*, 2019,
      doi: 10.48550/arXiv.1910.13054.
    - Paper: <https://arxiv.org/abs/1910.13054>
    - PDF: <https://arxiv.org/pdf/1910.13054>

---

## IEEE reference list (copy-paste)

[1] R. L. Rivest, A. Shamir, and L. Adleman, "A method for obtaining digital signatures and
public-key cryptosystems," *Commun. ACM*, vol. 21, no. 2, pp. 120–126, Feb. 1978,
doi: 10.1145/359340.359342.

[2] W. Diffie and M. E. Hellman, "New directions in cryptography," *IEEE Trans. Inf. Theory*,
vol. 22, no. 6, pp. 644–654, Nov. 1976, doi: 10.1109/TIT.1976.1055638.

[3] J. Daemen and V. Rijmen, "AES proposal: Rijndael," AES algorithm submission (document
version 2), Nat. Inst. Standards Technol. (NIST), Gaithersburg, MD, USA, Sep. 1999.

[4] A. Kumar, P. Singh, D. P. Kamble, and I. Singh, "Hybrid cryptographic approach for
strengthening IoT and 5G/B5G network security," *Sci. Rep.*, vol. 15, art. no. 37971, 2025,
doi: 10.1038/s41598-025-21861-2.

[5] C. Pomerance, "A tale of two sieves," *Notices Amer. Math. Soc.*, vol. 43, no. 12,
pp. 1473–1485, Dec. 1996.

[6] T. Kleinjung et al., "Factorization of a 768-bit RSA modulus," in *Advances in Cryptology —
CRYPTO 2010* (Lecture Notes in Computer Science), vol. 6223, T. Rabin, Ed. Berlin, Germany:
Springer, 2010, pp. 333–350, doi: 10.1007/978-3-642-14623-7_18.

[7] S. M. Morsy and D. Nashat, "D-ARP: An efficient scheme to detect and prevent ARP spoofing,"
*IEEE Access*, vol. 10, pp. 49142–49153, 2022, doi: 10.1109/ACCESS.2022.3172329.

[8] A. D. Keromytis, "A comprehensive survey of voice over IP security research," *IEEE Commun.
Surveys Tuts.*, vol. 14, no. 2, pp. 514–537, 2nd Quart., 2012,
doi: 10.1109/SURV.2011.031611.00112.

[9] A. Radford, J. W. Kim, T. Xu, G. Brockman, C. McLeavey, and I. Sutskever, "Robust speech
recognition via large-scale weak supervision," in *Proc. 40th Int. Conf. Mach. Learn. (ICML)*,
Honolulu, HI, USA, Jul. 2023, pp. 28492–28518.

[10] M. Yuan and Z. Duan, "Spoofing speaker verification systems with deep multi-speaker
text-to-speech synthesis," *arXiv:1910.13054*, 2019, doi: 10.48550/arXiv.1910.13054.
