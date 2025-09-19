package p3s.pch.chet.ch_rsa.Parameters;

import java.math.BigInteger;

public class PublicParameters_CH {
    private int K ;
    private BigInteger e ;

    public void setK(int k) {
        K = k;
    }

    public void setE(BigInteger e) {
        this.e = e;
    }

    public int getK() {
        return K;
    }

    public BigInteger getE() {
        return e;
    }
}
