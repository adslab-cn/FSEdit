package p3s.pch.chet.ch_rsa.Parameters;

import java.io.Serializable;
import java.math.BigInteger;

public class PublicKey_CH_RSA implements Serializable {
    protected BigInteger N;
//    byte[] NByte;
    private String H;

    public PublicKey_CH_RSA(BigInteger n, String h) {
        N = n;
//        NByte = N.toByteArray();
        H = h;
    }

    public void setN(BigInteger n) {
        N = n;
    }

    public void setH(String h) {
        H = h;
    }

    public BigInteger getN() {
        return N;
    }

    public String getH() {
        return H;
    }

    public int getLen(){
        int len = H.getBytes().length+N.toByteArray().length;
        return len;
    }
}
