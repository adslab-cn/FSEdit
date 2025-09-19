package p3s.pch.chet.parameters;

import p3s.pch.chet.ch_rsa.Parameters.PublicKey_CH_RSA;

import java.math.BigInteger;


public class PublicKey_CHET extends PublicKey_CH_RSA {
    public PublicKey_CHET(BigInteger n, String h) {
        super(n, h);
    }
}
