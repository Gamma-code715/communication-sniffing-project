# References

Research papers that support the design and implementation of the CS401 Secure Voice Messaging
project. Every entry is from **2021 or newer** and notes which part of the project it backs, with the
IEEE citation, a link to the paper, and (where openly available) a direct PDF. A copy-paste IEEE
reference list is at the end; its numbering matches the citations in `security paper.pdf`.

> Links and metadata were verified against authoritative hosts (arXiv, NIST, IEEE Xplore, Nature,
> Crossref/OpenAlex). Verify final formatting against the publisher's version.

---

## Core cryptography — the DES + AES + RSA + signature layers

1. **A. Kumar, P. Singh, D. P. Kamble, I. Singh — "Hybrid Cryptographic Approach for Strengthening
   IoT and 5G/B5G Network Security"** (integrates AES, DES, and RSA).
   *Supports:* the layered design of this project — symmetric ciphers (DES, AES) for bulk encryption
   and RSA for key wrap / authentication.
   - Cite (IEEE): A. Kumar, P. Singh, D. P. Kamble, and I. Singh, "Hybrid cryptographic approach for
     strengthening IoT and 5G/B5G network security," *Sci. Rep.*, vol. 15, Art. no. 37971, 2025,
     doi: 10.1038/s41598-025-21861-2.
   - Paper: <https://doi.org/10.1038/s41598-025-21861-2>
   - PDF: <https://www.nature.com/articles/s41598-025-21861-2.pdf>

2. **N. Mouha — "Review of the Advanced Encryption Standard" (NIST IR 8319).**
   *Supports:* the AES-CBC layer — NIST's recent formal review of the AES design and its security.
   - Cite (IEEE): N. Mouha, "Review of the Advanced Encryption Standard," National Institute of
     Standards and Technology, Gaithersburg, MD, USA, NIST IR 8319, Jul. 2021,
     doi: 10.6028/NIST.IR.8319.
   - Paper: <https://csrc.nist.gov/pubs/ir/8319/final>
   - PDF: <https://nvlpubs.nist.gov/nistpubs/ir/2021/NIST.IR.8319.pdf>

3. **National Institute of Standards and Technology — "Digital Signature Standard (DSS)" (FIPS 186-5).**
   *Supports:* the RSA digital-signature role in full mode (pinning the sender's key and verifying
   authenticity); the current U.S. federal standard for digital signatures.
   - Cite (IEEE): National Institute of Standards and Technology, "Digital Signature Standard (DSS),"
     Gaithersburg, MD, USA, FIPS 186-5, Feb. 2023, doi: 10.6028/NIST.FIPS.186-5.
   - Paper: <https://csrc.nist.gov/pubs/fips/186-5/final>
   - PDF: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf>

## Why RSA-256 falls to yafu — integer factoring and key size

4. **F. Boudot, P. Gaudry, A. Guillevic, N. Heninger, E. Thomé, P. Zimmermann — "The State of the Art
   in Integer Factoring and Breaking Public-Key Cryptography."**
   *Supports:* the quadratic sieve / number field sieve used to factor the 256-bit modulus, **and**
   the key-size security boundary — why a 256-bit modulus falls on a laptop while a 2048-bit one
   resists the same algorithms.
   - Cite (IEEE): F. Boudot, P. Gaudry, A. Guillevic, N. Heninger, E. Thomé, and P. Zimmermann, "The
     state of the art in integer factoring and breaking public-key cryptography," *IEEE Secur.
     Privacy*, vol. 20, no. 2, pp. 80–86, Mar.–Apr. 2022, doi: 10.1109/MSEC.2022.3141918.
   - Paper: <https://doi.org/10.1109/MSEC.2022.3141918>
   - IEEE Xplore: <https://ieeexplore.ieee.org/document/9740707>

## The attack surface — MITM / ARP spoofing / secure voice channel

5. **A. Mohd Ramly, Z. W. Ng, Y. Khamayseh, C. S. C. Kwan, A. Amphawan, T.-K. Neo — "Review and
   Enhancement of VoIP Security: Identifying Vulnerabilities and Proposing Integrated Solutions."**
   *Supports:* the threat model for voice over a network (eavesdropping, tampering, spoofing,
   man-in-the-middle, denial of service) that the whole project demonstrates.
   - Cite (IEEE): A. Mohd Ramly, Z. W. Ng, Y. Khamayseh, C. S. C. Kwan, A. Amphawan, and T.-K. Neo,
     "Review and enhancement of VoIP security: Identifying vulnerabilities and proposing integrated
     solutions," *J. Telecommun. Digit. Econ.*, vol. 12, no. 4, pp. 109–136, Dec. 2024,
     doi: 10.18080/jtde.v12n4.1022.
   - Paper (open access): <https://doi.org/10.18080/jtde.v12n4.1022>
   - Article page: <https://jtde.telsoc.org/index.php/jtde/article/view/1022>

6. **S. M. Morsy, D. Nashat — "D-ARP: An Efficient Scheme to Detect and Prevent ARP Spoofing."**
   *Supports:* the ARP-spoofing man-in-the-middle, and the Dynamic ARP Inspection-style defense the
   project notes defeats it.
   - Cite (IEEE): S. M. Morsy and D. Nashat, "D-ARP: An efficient scheme to detect and prevent ARP
     spoofing," *IEEE Access*, vol. 10, pp. 49142–49153, 2022, doi: 10.1109/ACCESS.2022.3172329.
   - Paper (open access): <https://doi.org/10.1109/ACCESS.2022.3172329>
   - IEEE Xplore: <https://ieeexplore.ieee.org/document/9766351>

## The AI voice-forge and transcription

7. **J. Yi, C. Wang, J. Tao, X. Zhang, C. Y. Zhang, Y. Zhao — "Audio Deepfake Detection: A Survey."**
   *Supports:* the thesis that a synthesized / cloned voice can impersonate a speaker — the basis of
   the MITM's voice-forge attack, and the detection landscape that it sits against.
   - Cite (IEEE): J. Yi, C. Wang, J. Tao, X. Zhang, C. Y. Zhang, and Y. Zhao, "Audio deepfake
     detection: A survey," 2023, arXiv:2308.14970, doi: 10.48550/arXiv.2308.14970.
   - Paper: <https://arxiv.org/abs/2308.14970>
   - PDF: <https://arxiv.org/pdf/2308.14970>

8. **X. Liu et al. — "ASVspoof 2021: Towards Spoofed and Deepfake Speech Detection in the Wild."**
   *Supports:* that cloned / synthetic voices spoof automatic speaker-verification systems — why the
   MITM's AI voice forgery is convincing, and why authenticity must rest on the signature (which the
   receiver still catches) rather than on the voice sounding right.
   - Cite (IEEE): X. Liu et al., "ASVspoof 2021: Towards spoofed and deepfake speech detection in the
     wild," *IEEE/ACM Trans. Audio, Speech, Language Process.*, vol. 31, pp. 2507–2522, 2023,
     doi: 10.1109/TASLP.2023.3285283.
   - Paper: <https://doi.org/10.1109/TASLP.2023.3285283>
   - Preprint (open): <https://arxiv.org/abs/2210.02437>

9. **A. Radford et al. — "Robust Speech Recognition via Large-Scale Weak Supervision" (Whisper).**
   *Supports:* the Record → text step (Whisper speech-to-text) in the MITM's record-and-forge feature.
   - Cite (IEEE): A. Radford, J. W. Kim, T. Xu, G. Brockman, C. McLeavey, and I. Sutskever, "Robust
     speech recognition via large-scale weak supervision," in *Proc. 40th Int. Conf. Mach. Learn.
     (ICML)*, Honolulu, HI, USA, 2023, pp. 28492–28518, arXiv:2212.04356.
   - Paper (PMLR): <https://proceedings.mlr.press/v202/radford23a.html>
   - PDF: <https://arxiv.org/pdf/2212.04356>

---

## IEEE reference list (copy-paste)

[1] A. Mohd Ramly, Z. W. Ng, Y. Khamayseh, C. S. C. Kwan, A. Amphawan, and T.-K. Neo, "Review and
enhancement of VoIP security: Identifying vulnerabilities and proposing integrated solutions," *J.
Telecommun. Digit. Econ.*, vol. 12, no. 4, pp. 109–136, Dec. 2024, doi: 10.18080/jtde.v12n4.1022.

[2] A. Kumar, P. Singh, D. P. Kamble, and I. Singh, "Hybrid cryptographic approach for strengthening
IoT and 5G/B5G network security," *Sci. Rep.*, vol. 15, Art. no. 37971, 2025,
doi: 10.1038/s41598-025-21861-2.

[3] National Institute of Standards and Technology, "Digital Signature Standard (DSS)," Gaithersburg,
MD, USA, FIPS 186-5, Feb. 2023, doi: 10.6028/NIST.FIPS.186-5.

[4] F. Boudot, P. Gaudry, A. Guillevic, N. Heninger, E. Thomé, and P. Zimmermann, "The state of the
art in integer factoring and breaking public-key cryptography," *IEEE Secur. Privacy*, vol. 20,
no. 2, pp. 80–86, Mar.–Apr. 2022, doi: 10.1109/MSEC.2022.3141918.

[5] N. Mouha, "Review of the Advanced Encryption Standard," National Institute of Standards and
Technology, Gaithersburg, MD, USA, NIST IR 8319, Jul. 2021, doi: 10.6028/NIST.IR.8319.

[6] S. M. Morsy and D. Nashat, "D-ARP: An efficient scheme to detect and prevent ARP spoofing,"
*IEEE Access*, vol. 10, pp. 49142–49153, 2022, doi: 10.1109/ACCESS.2022.3172329.

[7] J. Yi, C. Wang, J. Tao, X. Zhang, C. Y. Zhang, and Y. Zhao, "Audio deepfake detection: A survey,"
2023, arXiv:2308.14970, doi: 10.48550/arXiv.2308.14970.

[8] X. Liu et al., "ASVspoof 2021: Towards spoofed and deepfake speech detection in the wild,"
*IEEE/ACM Trans. Audio, Speech, Language Process.*, vol. 31, pp. 2507–2522, 2023,
doi: 10.1109/TASLP.2023.3285283.

[9] A. Radford, J. W. Kim, T. Xu, G. Brockman, C. McLeavey, and I. Sutskever, "Robust speech
recognition via large-scale weak supervision," in *Proc. 40th Int. Conf. Mach. Learn. (ICML)*,
Honolulu, HI, USA, 2023, pp. 28492–28518, arXiv:2212.04356.
