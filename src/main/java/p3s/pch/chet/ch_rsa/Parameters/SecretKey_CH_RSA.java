package p3s.pch.chet.ch_rsa.Parameters;

import java.math.BigInteger;

public class SecretKey_CH_RSA extends BigInteger {
    public SecretKey_CH_RSA(BigInteger d) {
        super(d.toByteArray());
    }
}
