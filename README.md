# FSEdit
This repository contains the implementation and experimental evaluation for the paper "FSEdit: Privacy-Preserving and Security-Enhanced
Controllable Editing Framework for Cloud Storage", proposing the fsedit scheme for secure data editing in cloud storage systems.

Implemented based on Java Pairing-Based Cryptography Library (JPBC)[11].

# Implemented Schemes
This project implements and compares the following schemes:

    fsedit: Our proposed scheme.
    fceds: Fine-Grained and Controllably Editable Data Sharing With Accountability in Cloud Storage [0].
    iuss: Efficient Invisible and Unlinkable Sanitizable Signatures [2].
    p3s: Policy-Based Sanitizable Signatures [8].

# Implementation Details
Dependencies
+ JDK 1.8+: Required for Java compilation and execution.
+ Maven: Used for dependency management.
+ JPBC Library: Cryptographic operations are implemented using the JPBC Library [1].

Setup Instructions

1. Install JDK 1.8 and set the JAVA_HOME environment variable.

2. Install Maven and ensure it is added to your system path.

3. To use JPBC, include the following jars:

+ jpbc-2.0.0-api.jar

+ jpbc-2.0.0-plaf.jar

+ jpbc-2.0.0-crypto.jar

or add the JPBC dependency to your pom.xml:
```
    <!-- https://mvnrepository.com/artifact/com.github.emilianobonassi.jpbc/jpbc-plaf -->
    <dependency>
      <groupId>com.github.emilianobonassi.jpbc</groupId>
      <artifactId>jpbc-plaf</artifactId>
      <version>2.0.0</version>
    </dependency>
    <!-- https://mvnrepository.com/artifact/com.github.emilianobonassi.jpbc/jpbc-crypto -->
    <dependency>
      <groupId>com.github.emilianobonassi.jpbc</groupId>
      <artifactId>jpbc-crypto</artifactId>
      <version>2.0.0</version>
    </dependency>
    <!-- https://mvnrepository.com/artifact/com.github.emilianobonassi.jpbc/jpbc-api -->
    <dependency>
      <groupId>com.github.emilianobonassi.jpbc</groupId>
      <artifactId>jpbc-api</artifactId>
      <version>2.0.0</version>
    </dependency>
```

## Reference
### TDSC related
[0] Huiying Hou, Jianting Ning, Yunlei Zhao, Robert H. Deng."Fine-Grained and Controllably Editable Data Sharing with Accountability in Cloud Storage".2021. [https://ieeexplore.ieee.org/document/9497757](https://ieeexplore.ieee.org/document/9497757)

+ CPABE

[1] S. Agrawal and M. Chase, “FAME: Fast attribute-based message encryption,” Proc. ACM Conf. Comput. Commun. Secur., pp. 665–682, 2017. [https://eprint.iacr.org/2017/807.pdf](https://eprint.iacr.org/2017/807.pdf)
+ TABS

[2] Alex Escala and Javier Herranz and Paz Morillo,"Revocable Attribute-Based Signatures with Adaptive Security in the Standard Model".2011.[https://eprint.iacr.org/2011/052](https://eprint.iacr.org/2011/052)
+ TABS-automorphic signature

[3] Abe, Masayuki and Fuchsbauer, Georg and Groth, Jens and Haralambiev, Kristiyan and Ohkubo, Miyako,"Structure-Preserving Signatures and Commitments to Group Elements".2016 [https://doi.org/10.1007/s00145-014-9196-7](https://github.com/junwei-wang/cpabe/), 2012
+ TABS-NIZK

[4] Groth, Jens and Sahai, Amit, "Efficient Noninteractive Proof Systems for Bilinear Groups".2012. [https://doi.org/10.1137/080725386](http://gas.dia.unisa.it/projects/jpbc/)
### IUSS related
[5] Xavier Bultel and Pascal Lafourcade and Russell W.  F.  Lai and Giulio Malavolta and Dominique Schröder and Sri Aravinda Krishnan Thyagarajan,"Efficient Invisible and Unlinkable Sanitizable Signatures".2019.[https://eprint.iacr.org/2019/648](https://eprint.iacr.org/2019/648)
+ IUSS-VRS

[6] Xavier Bultel and Pascal Lafourcade."Unlinkable and Strongly Accountable Sanitizable Signatures from Verifiable Ring Signatures".2017.[https://eprint.iacr.org/2017/605](https://eprint.iacr.org/2017/605)

+ IUSS-EQS

[7] Fuchsbauer, Georg and Hanser, Christian and Slamanig, Daniel,"Structure-Preserving Signatures on Equivalence Classes and Constant-Size Anonymous Credentials".2019.[https://doi.org/10.1007/s00145-018-9281-4](https://doi.org/10.1007/s00145-018-9281-4)

### P3S related

[8] K. Samelin and D. Slamanig, “Policy-Based Sanitizable Signatures,” in
Topics in Cryptology – CT-RSA 2020, 2020, pp. 538–563.

### EQS related
+ EQS

[9] G. Fuchsbauer, C. Hanser, and D. Slamanig, “Structure-Preserving
  Signatures on Equivalence Classes and Constant-Size Anonymous Cre-
  dentials,” Journal of Cryptology, vol. 32, no. 2, pp. 498–546, Apr. 2019.

+ AAEQ

[10] Hanzlik and D. Slamanig, “With a Little Help from My Friends:
  Constructing Practical Anonymous Credentials,” in Proceedings of the
  2021 ACM SIGSAC Conference on Computer and Communications
  Security, Nov. 2021, pp. 2004–2023.

[11] “JPBC Library,” http://gas.dia.unisa.it/projects/jpbc/

