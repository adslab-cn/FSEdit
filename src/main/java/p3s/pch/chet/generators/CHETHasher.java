package p3s.pch.chet.generators;

import p3s.pch.chet.ch_rsa.Parameters.KeyPair_CH_RSA;
import p3s.pch.chet.ch_rsa.Parameters.PublicKey_CH_RSA;
import p3s.pch.chet.ch_rsa.Parameters.SecretKey_CH_RSA;
import p3s.pch.chet.ch_rsa.generator.CH_RSAHasher;
import p3s.pch.chet.parameters.*;

import java.math.BigInteger;

public class CHETHasher {
    private CH_RSAHasher ch_rsaHasher = null;
    protected PublicKey_CHET pk_chet = null;
    public PublicParameter_CHET pp_chet = null;

    public void genPublicParameter(int SecurityParameter_K) {
        ch_rsaHasher = new CH_RSAHasher();
        ch_rsaHasher.genPublicParameter(SecurityParameter_K);
        pp_chet = new PublicParameter_CHET();
        pp_chet.setK(ch_rsaHasher.getPp_ch().getK());
    }

    public KeyPair_CHET genKeyPair() {
        KeyPair_CH_RSA keyPair_ch_rsa = ch_rsaHasher.genKeyPair();
        PublicKey_CH_RSA pk_ch_rsa = keyPair_ch_rsa.getPk_ch_rsa();
        SecretKey_CH_RSA sk_ch_rsa = keyPair_ch_rsa.getSk_ch_rsa();
        pk_chet = new PublicKey_CHET(pk_ch_rsa.getN(), pk_ch_rsa.getH());

        return new KeyPair_CHET(pk_chet, new SecretKey_CHET(sk_ch_rsa));
    }

    public HashResult_CHET computeHash(byte[] message) {
        KeyPair_CH_RSA keyPair_ch_rsa = ch_rsaHasher.genKeyPair();
        SecretKey_CH_RSA etd = keyPair_ch_rsa.getSk_ch_rsa();
        PublicKey_CH_RSA pk_ch_rsa2 = keyPair_ch_rsa.getPk_ch_rsa();
        BigInteger[] hashResult1 = ch_rsaHasher.computeHash(pk_chet, message);
        BigInteger[] hashResult2 = ch_rsaHasher.computeHash(pk_ch_rsa2, message);
        return new HashResult_CHET(hashResult1[0], hashResult2[0], hashResult1[1], hashResult2[1], pk_chet, pk_ch_rsa2,etd);
    }

    public boolean verify(byte[] m, HashResult_CHET hashResult) {
        BigInteger[] HR1 = new BigInteger[]{hashResult.getH1(), hashResult.getR1()};
        BigInteger[] HR2 = new BigInteger[]{hashResult.getH2(), hashResult.getR2()};
        return ch_rsaHasher.verify(hashResult.getPk1(), m, HR1) && ch_rsaHasher.verify(hashResult.getPk2(), m, HR2);
    }

    public BigInteger[] adapt(SecretKey_CHET sk_chet, SecretKey_CH_RSA etd, byte[] m, byte[] mChg, HashResult_CHET hashResult) {
        PublicKey_CH_RSA pk1 = hashResult.getPk1();
        PublicKey_CH_RSA pk2 = hashResult.getPk2();
        BigInteger[] HR1 = new BigInteger[]{hashResult.getH1(), hashResult.getR1()};
        BigInteger[] HR2 = new BigInteger[]{hashResult.getH2(), hashResult.getR2()};

        BigInteger r1_p = ch_rsaHasher.adapt(pk1, sk_chet, m, mChg, HR1);
        BigInteger r2_p = ch_rsaHasher.adapt(pk2, etd, m, mChg, HR2);

        return new BigInteger[]{r1_p, r2_p};
    }

}
