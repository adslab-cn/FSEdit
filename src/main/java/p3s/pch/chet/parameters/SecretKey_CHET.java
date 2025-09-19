package p3s.pch.chet.parameters;

import p3s.pch.chet.ch_rsa.Parameters.SecretKey_CH_RSA;

import java.math.BigInteger;

public class SecretKey_CHET extends SecretKey_CH_RSA {

    public SecretKey_CHET(BigInteger d ) {
        super(d);
    }
}
